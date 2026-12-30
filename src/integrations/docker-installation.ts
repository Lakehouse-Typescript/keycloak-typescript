import { X509Certificate } from 'node:crypto';
import { strToU8, zipSync, type Zippable } from 'fflate';
import { generate } from 'selfsigned';
import { stringify } from 'yaml';
import type { FastifyReply } from 'fastify';
import { dockerInstallations, dockerSettings } from './docker-config.js';
import { fail } from '../http.js';
import type { Directory, Client } from '../model.js';
import { selectKey } from '../realm/realm-keys.js';

function shellValue(value: string) {
  return /^[a-zA-Z0-9_./:@%-]+$/.test(value) ? value : "'" + value.replaceAll("'", "'\\''") + "'";
}

export async function registryInstallation(
  dir: Directory,
  client: Client,
  issuer: string,
  reply: FastifyReply,
  provider: string,
) {
  const format = dockerInstallations.find((item) => item.id === provider);
  if (!dockerSettings(dir.db) || !format) fail(404, 'Unknown registry installation provider');
  const token = { realm: issuer + '/protocol/docker-v2/auth', service: client.clientId, issuer };
  const environment = Object.fromEntries(
    Object.entries(token).map(([name, value]) => ['REGISTRY_AUTH_TOKEN_' + name.toUpperCase(), value]),
  );
  reply.header('Cache-Control', 'no-store').type(format.mediaType);
  if (provider === 'docker-v2-registry-config-file') return reply.send(stringify({ auth: { token } }));
  if (provider === 'docker-v2-variable-override')
    return reply.send(
      Object.entries(environment)
        .map(([name, value]) => '-e ' + name + '=' + shellValue(value) + ' ' + String.fromCharCode(92) + '\n')
        .join(''),
    );
  const { certificate } = await selectKey(dir.db, dir.realm, 'RS256');
  if (!certificate) fail(400, 'Configure an RS256 signing certificate for this realm');
  const trust = new X509Certificate(Buffer.from(certificate, 'base64')).toString();
  // A fresh development key keeps registry TLS separate from realm signing.
  const tls = await generate([{ name: 'commonName', value: 'localhost' }], {
    algorithm: 'sha256',
    keySize: 2048,
    extensions: [
      {
        name: 'subjectAltName',
        altNames: [
          { type: 2, value: 'localhost' },
          { type: 7, ip: '127.0.0.1' },
        ],
      },
    ],
    notBeforeDate: new Date(Date.now() - 60000),
    notAfterDate: new Date(Date.now() + 365 * 86400000),
  });
  const services = {
    registry: {
      image: 'registry:2',
      ports: ['127.0.0.1:5000:5000'],
      environment: {
        REGISTRY_STORAGE_FILESYSTEM_ROOTDIRECTORY: '/data',
        REGISTRY_HTTP_TLS_CERTIFICATE: '/opt/certs/localhost.crt',
        REGISTRY_HTTP_TLS_KEY: '/opt/certs/localhost.key',
        REGISTRY_AUTH: 'token',
        ...Object.fromEntries(
          Object.entries(environment).map(([name, value]) => [name, value.replaceAll('$', () => '$$')]),
        ),
        REGISTRY_AUTH_TOKEN_ROOTCERTBUNDLE: '/opt/certs/localhost_trust_chain.pem',
      },
      volumes: ['./data:/data:z', './certs:/opt/certs:ro,z'],
    },
  };
  const files = {
    'compose.yaml': stringify({ services }),
    'docker-compose.yaml': stringify(services),
    'certs/localhost.crt': tls.cert,
    'certs/localhost.key': tls.private,
    'certs/localhost_trust_chain.pem': trust + '\n',
    'data/.gitignore': '*\n',
    'README.md':
      '# Local development registry\n\nKeep certs/localhost.key private. Trust certs/localhost.crt on your development host. Start the registry with docker compose -f compose.yaml up and sign in with docker login localhost:5000. Refresh the trust bundle when the realm signing certificate changes.\n',
  };
  const root = 'keycloak-docker-compose-yaml/';
  const entries: Zippable = {};
  for (const [path, data] of Object.entries(files)) {
    entries[root + path] = [
      strToU8(data),
      { os: 3, attrs: (path.endsWith('.key') ? 0o100600 : 0o100644) << 16 },
    ];
  }
  const zip = zipSync(entries, { level: 0 });
  return reply
    .header('Content-Disposition', 'attachment; filename="' + format.filename + '"')
    .send(Buffer.from(zip));
}
