import { encodeJavaStore, readJavaCertificate } from '../certificates/java-keystore.js';
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import type { FastifyRequest } from 'fastify';
import { generate } from 'selfsigned';
import { readClientKeys } from './client-keys.js';
import { fail, object, string } from '../http.js';
import { publicKeyPem, selectKey } from '../realm/realm-keys.js';
import type { Client, Directory } from '../model.js';

export interface CertificateInfo {
  certificate?: string;
  publicKey?: string;
  kid?: string;
  jwks?: string;
}
function infoFromKeys(value: string): CertificateInfo {
  const keys = readClientKeys(value);
  const key = keys.find((k) => k.use === 'sig') ?? keys.find((k) => !k.use);
  if (!key) fail(400, 'Missing client signature key');
  return {
    publicKey: publicKeyPem(key),
    ...(key.kid ? { kid: key.kid } : {}),
    jwks: JSON.stringify({ keys }),
  };
}
function read(client: Client, attr: string): CertificateInfo {
  const a = client.attributes;
  if (client.protocol === 'openid-connect' && a['use.jwks.string'] === 'true')
    return infoFromKeys(a['jwks.string'] ?? '');
  const certificate = a[attr + '.certificate'],
    publicKey = a[attr + '.public.key'],
    kid = a[attr + '.kid'];
  return {
    ...(certificate ? { certificate } : {}),
    ...(publicKey ? { publicKey } : {}),
    ...(kid ? { kid } : {}),
  };
}
async function save(dir: Directory, client: Client, attr: string, info: CertificateInfo) {
  const a = { ...client.attributes };
  for (const suffix of ['.private.key', '.certificate', '.public.key', '.kid']) delete a[attr + suffix];
  if (client.protocol === 'openid-connect') {
    delete a['use.jwks.string'];
    delete a['jwks.string'];
  }
  if (info.jwks && client.protocol === 'openid-connect') {
    a['jwks.string'] = info.jwks;
    a['use.jwks.string'] = 'true';
  } else {
    if (info.certificate) a[attr + '.certificate'] = info.certificate;
    if (info.publicKey) a[attr + '.public.key'] = info.publicKey;
    if (info.kid) a[attr + '.kid'] = info.kid;
  }
  await dir.update('client', { ...client, attributes: a }, client.clientId);
}
export async function uploadPublicCertificate(dir: Directory, body: unknown): Promise<CertificateInfo> {
  if (!(body instanceof FormData)) fail(400, 'Expected a certificate form');
  for (const k of new Set(body.keys()))
    if (body.getAll(k).length !== 1) fail(400, 'Duplicate certificate field');
  const format = body.get('keystoreFormat'),
    file = body.get('file');
  if (!file) fail(400, 'Missing certificate file');
  const bytes = typeof file === 'string' ? Buffer.from(file) : Buffer.from(await file.arrayBuffer());
  if (format === 'JKS' || format === 'BCFKS') {
    const alias = string(body.get('keyAlias'), 'key alias');
    const password = string(body.get('storePassword'), 'store password', 1024);
    return { certificate: await readJavaCertificate(dir.db, format, bytes, alias, password) };
  }
  if (format === 'PKCS12') {
    const { readCertificate } = await import('../certificates/keystore.js');
    return {
      certificate: await readCertificate(
        bytes,
        string(body.get('keyAlias'), 'key alias'),
        string(body.get('storePassword'), 'store password', 1024),
      ),
    };
  }
  const text = bytes.toString('utf8').trim();
  if (format === 'JSON Web Key Set') return infoFromKeys(text);
  if (/-----BEGIN [^-]*PRIVATE KEY-----/.test(text)) fail(400, 'Expected a public certificate or key');
  try {
    if (format === 'Certificate PEM') {
      const cert = new X509Certificate(text.includes('-----BEGIN') ? text : Buffer.from(text, 'base64'));
      return { certificate: cert.raw.toString('base64') };
    }
    if (format === 'Public Key PEM') {
      const pem = text.startsWith('-----BEGIN PUBLIC KEY-----');
      const key = pem
        ? createPublicKey(text)
        : createPublicKey({ key: Buffer.from(text, 'base64'), format: 'der', type: 'spki' });
      return {
        publicKey: pem
          ? key.export({ type: 'spki', format: 'pem' }).toString()
          : key.export({ type: 'spki', format: 'der' }).toString('base64'),
      };
    }
  } catch {
    return fail(400, 'Invalid public certificate or key');
  }
  return fail(400, 'Unsupported certificate format');
}
async function generateClientKey(client: Client, keySize: unknown = 4096, validity: unknown = 10) {
  // The admin console serializes a size picked from its dropdown as a decimal string.
  if (typeof keySize === 'string' && /^[0-9]{4}$/.test(keySize)) keySize = Number(keySize);
  if (typeof validity === 'string' && /^[0-9]{1,3}$/.test(validity)) validity = Number(validity);
  if (
    typeof keySize !== 'number' ||
    ![2048, 3072, 4096].includes(keySize) ||
    typeof validity !== 'number' ||
    !Number.isInteger(validity) ||
    validity < 1 ||
    validity > 100
  )
    fail(400, 'Invalid key size or validity');
  const end = new Date();
  end.setUTCFullYear(end.getUTCFullYear() + validity);
  const pair = await generate([{ name: 'commonName', value: client.clientId }], {
    keySize,
    algorithm: 'sha256',
    notAfterDate: end,
    extensions: [
      { name: 'basicConstraints', cA: false },
      { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
    ],
  });
  return {
    key: createPrivateKey(pair.private),
    certificate: new X509Certificate(pair.cert).raw.toString('base64'),
  };
}
export async function clientCertificates(
  dir: Directory,
  client: Client,
  req: FastifyRequest,
  attr: string,
  op?: string,
) {
  if (!/^[a-zA-Z0-9_.-]{1,128}$/.test(attr)) fail(400, 'Invalid certificate attribute');
  if (req.method === 'GET' && !op) return read(client, attr);
  if (req.method !== 'POST') fail(405, 'Unsupported certificate operation');
  if (op === 'upload' || op === 'upload-certificate') {
    const result = await uploadPublicCertificate(dir, req.body);
    await save(dir, client, attr, result);
    return result;
  }
  if (op === 'generate') {
    const { certificate, key } = await generateClientKey(client);
    await save(dir, client, attr, { certificate });
    return { certificate, privateKey: key.export({ type: 'pkcs1', format: 'der' }).toString('base64') };
  }
  if (op === 'generate-and-download' || op === 'download') {
    const cfg = object(req.body);
    const format = cfg.format;
    if (format !== 'PKCS12' && format !== 'JKS' && format !== 'BCFKS')
      fail(406, 'Supported keystore formats are PKCS12, JKS and BCFKS');
    const storePassword = string(cfg.storePassword, 'store password', 1024);
    const alias = string(cfg.keyAlias ?? client.clientId, 'key alias');
    const includeRealm = cfg.realmCertificate !== false;
    const realmAlias = string(cfg.realmAlias ?? dir.realm.realm, 'realm alias');
    if (includeRealm && alias.toLowerCase() === realmAlias.toLowerCase())
      fail(400, 'Certificate aliases must be distinct');
    const password =
      op === 'generate-and-download' ? string(cfg.keyPassword, 'key password', 1024) : undefined;
    const generated = password ? await generateClientKey(client, cfg.keySize, cfg.validity) : undefined;
    const certificate = generated?.certificate ?? read(client, attr).certificate;
    if (!certificate) fail(404, 'Client certificate not found');
    const realmCert = includeRealm ? (await selectKey(dir.db, dir.realm, 'RS256')).certificate : undefined;
    const { encodeStore } = await import('../certificates/keystore.js');
    const args: Parameters<typeof encodeStore> = [
      format === 'PKCS12' ? storePassword : storePassword.trim(),
      { alias, certificate },
      realmCert ? { alias: realmAlias, certificate: realmCert } : undefined,
      generated && password
        ? {
            der: generated.key.export({ type: 'pkcs8', format: 'der' }),
            password: format === 'PKCS12' ? password : password.trim(),
          }
        : undefined,
    ];
    const store =
      format === 'PKCS12' ? await encodeStore(...args) : await encodeJavaStore(dir.db, format, ...args);
    if (generated) await save(dir, client, attr, { certificate });
    // The admin route sends the buffer after the certificate and audit event commit.
    return store;
  }
  fail(404, 'Unknown certificate endpoint');
}
