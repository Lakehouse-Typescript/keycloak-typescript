import { before, after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, X509Certificate } from 'node:crypto';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { Agent } from 'node:https';
import { decodeJwt } from 'jose';
import { createKeycloakServer } from '../dist/index.js';
import { certificates, fingerprint, tlsRequest } from './mtls-fixture.mjs';
import { fixture, post, tenant } from './fixture.mjs';
import { binding, certificateSettings } from './mtls-contract.mjs';
import { encodeProxy, lookupOptions } from './x509-proxy-contract.mjs';
import { execution } from './post-broker-contract.mjs';
import { revocationFixture } from './x509-revocation.mjs';
import { certificateConfig } from './x509-browser-contract.mjs';

let certs;
before(async () => {
  certs = await certificates();
});
after(async () => {
  await certs?.cleanup();
});
const discovery = '/realms/master/.well-known/openid-configuration';
const token = '/realms/master/protocol/openid-connect/token';
const client_id = 'edge';
const service = {
  clientId: client_id,
  clientAuthenticatorType: 'client-x509',
  serviceAccountsEnabled: true,
  attributes: { ...certificateSettings, [binding]: 'true' },
};
const body = { grant_type: 'client_credentials', client_id };
const leaf = (pair) => new X509Certificate(pair.cert);
const headers = (pair, provider = 'rfc9440') => encodeProxy(provider, [leaf(pair)]);
const bootstrapAdmin = { username: 'local-check', password: randomUUID() };
const address = () => ({ provider: 'rfc9440', ca: certs.ca, trustedAddresses: ['127.0.0.1'] });

test('Proxy configuration requires an explicit trusted peer, frontend CAs and distinct header names', async () => {
  for (const [options, why] of [
    [{ provider: 'rfc9440', ca: certs.ca }, /trusted proxy/],
    [{ provider: 'rfc9440', trustedAddresses: ['127.0.0.1'] }, /trusted CAs/],
    [{ ...address(), trustedAddresses: ['localhost'] }, /IP addresses/],
    [{ ...address(), trustedAddresses: ['10.0.0.1/65'] }, /range|prefix/i],
    [{ ...address(), trustedProxyCertificates: [certs.client.cert] }, /HTTPS/],
    [{ ...address(), provider: 'unrecognized' }, /Unsupported/],
    [{ ...address(), certificateChainLength: -1 }, /chain length/],
    [{ ...address(), sslCertChain: 'Client-Cert' }, /distinct/],
  ])
    await assert.rejects(createKeycloakServer({ x509CertificateLookup: options }), why);
});

test('RFC 9440 accepts ordered issuers and checks the client purpose, boundaries and supplied chain', async (t) => {
  const { baseUrl, admin } = await fixture(t, {
    x509CertificateLookup: { ...address(), certificateChainLength: 2 },
  });
  await admin.clients.create(service);
  const grant = (h) => post(baseUrl + token, body, h);
  const intermediate = new X509Certificate(await readFile(join(certs.folder, 'intermediate.pem')));
  const root = new X509Certificate(certs.ca);
  const item = (c) => ':' + c.raw.toString('base64') + ':';
  const h = headers(certs.client);
  const chain = {
    'Client-Cert': item(leaf(certs.chain)),
    'Client-Cert-Chain': item(intermediate) + ', ' + item(root),
  };
  for (const [fields, pair] of [
    [h, certs.client],
    [chain, certs.chain],
    [{ ...h, 'Client-Cert-Chain': item(root) }, certs.client],
  ]) {
    const res = await grant(fields);
    assert.equal(res.status, 200);
    assert.deepEqual(decodeJwt((await res.json()).access_token).cnf, { 'x5t#S256': fingerprint(pair) });
    assert.equal(res.headers.get('cache-control'), 'no-store');
  }
  assert.equal((await grant({})).status, 401);
  for (const fields of [
    { 'Client-Cert-Chain': item(root) },
    { 'Client-Cert': h['Client-Cert'] + ', ' + h['Client-Cert'] },
    { 'Client-Cert': '::' },
    { 'Client-Cert': item(root).slice(1, -1) },
    {
      'Client-Cert': ':' + Buffer.concat([leaf(certs.client).raw, Buffer.alloc(1)]).toString('base64') + ':',
    },
    { ...chain, 'Client-Cert-Chain': [item(intermediate), item(root), item(root)].join(',') },
  ])
    assert.equal((await grant(fields)).status, 400);
  for (const fields of [
    headers(certs.foreign),
    headers(certs.server),
    headers(certs.chain),
    { 'Client-Cert': item(root) },
    { ...chain, 'Client-Cert-Chain': item(root) + ', ' + item(intermediate) },
    { ...h, 'Client-Cert-Chain': item(leaf(certs.client)) },
  ])
    assert.equal((await grant(fields)).status, 403);
});

test('Proxy address checks use the socket and leave direct TLS lookup disabled on HTTP', async (t) => {
  const { baseUrl, admin } = await fixture(t, {
    x509CertificateLookup: { ...address(), trustedAddresses: ['192.0.2.0/24'] },
  });
  await admin.clients.create(service);
  assert.equal(
    (
      await post(baseUrl + token, body, {
        ...headers(certs.client),
        'x-forwarded-for': '192.0.2.4',
        forwarded: 'for=192.0.2.4',
      })
    ).status,
    403,
  );
  const direct = await fixture(t);
  await direct.admin.clients.create(service);
  assert.equal((await post(direct.baseUrl + token, body, headers(certs.client))).status, 401);
});

async function backend(t, options, https = {}) {
  const server = await createKeycloakServer({
    port: 0,
    bootstrapAdmin,
    https: { ...certs.server, ca: certs.ca, ...https },
    x509CertificateLookup: options,
  });
  t.after(() => server.close());
  const origin = await server.listen();
  return (peer, fields) => tlsRequest(certs.ca, origin + discovery, peer, undefined, fields);
}
test('Pinned TLS transport authenticates the immediate proxy and supports rotation', async (t) => {
  const options = {
    provider: 'rfc9440',
    trustedProxyCertificates: [certs.client.cert, certs.renewed.cert],
    certificateChainLength: 2,
  };
  const send = await backend(t, options);
  for (const peer of [certs.client, certs.renewed])
    assert.equal((await send(peer, headers(certs.alice))).status, 200);
  for (const peer of [undefined, certs.other])
    assert.equal((await send(peer, headers(certs.alice))).status, 403);
  assert.equal(
    (
      await send(certs.client, {
        'Client-Cert': [headers(certs.alice)['Client-Cert'], headers(certs.client)['Client-Cert']],
      })
    ).status,
    400,
  );
  const issuer = new X509Certificate(await readFile(join(certs.folder, 'intermediate.pem')));
  const item = (c) => ':' + c.raw.toString('base64') + ':';
  assert.equal(
    (
      await send(certs.client, {
        ...headers(certs.chain),
        'Client-Cert-Chain': [item(issuer), item(new X509Certificate(certs.ca))],
      })
    ).status,
    200,
  );
  const pinnedOptions = { ...options, trustedAddresses: ['192.0.2.0/24'] };
  const pinned = await backend(t, pinnedOptions);
  pinnedOptions.trustedAddresses.length = 0;
  assert.equal((await pinned(certs.client, headers(certs.alice))).status, 403);
  const restricted = await backend(t, { ...options, trustedAddresses: ['192.0.2.0/24'] });
  assert.equal((await restricted(certs.client, headers(certs.alice))).status, 403);
  const separate = await backend(t, { ...options, ca: certs.second });
  assert.equal((await separate(certs.client, headers(certs.foreign))).status, 200);
  assert.equal((await separate(certs.client, headers(certs.alice))).status, 403);
});

test('Provider-specific chain limits and verification fields apply before identity selection', async (t) => {
  for (const provider of ['nginx', 'apache', 'haproxy', 'envoy', 'traefik']) {
    const send = await backend(t, {
      ...lookupOptions(provider, certs),
      certificateChainLength: 0,
      trustProxyVerification: true,
    });
    const fields = headers(certs.alice, provider);
    assert.equal((await send(certs.client, fields)).status, 200, provider);
    const extra = new X509Certificate(certs.ca);
    if (provider === 'nginx') {
      assert.equal((await send(certs.client, { ...fields, 'SSL-Client-Verify': 'FAILED' })).status, 400);
      continue;
    }
    const both = encodeProxy(provider, [leaf(certs.alice), extra]);
    assert.ok([400, 403].includes((await send(certs.client, both)).status), provider);
    if (provider === 'envoy') {
      const key = 'X-Forwarded-Client-Cert';
      const other = headers(certs.other, provider)[key];
      assert.equal((await send(certs.client, { [key]: fields[key] + ',' + other })).status, 400);
      assert.equal(
        (
          await send(certs.client, {
            [key]: fields[key].split(';Chain=')[0] + ';Chain=' + other.split(';Chain=')[1],
          })
        ).status,
        400,
      );
    }
  }
});

test('Forwarded user certificates use the verified intermediate issuer for revocation', async (t) => {
  const status = await revocationFixture(certs);
  t.after(status.close);
  const { admin, baseUrl } = await fixture(t, {
    x509CertificateLookup: { ...address(), revocationOrigins: [status.origin] },
  });
  const realm = 'edge-' + randomUUID();
  await tenant(admin, realm);
  await admin.users.create({
    username: 'worker',
    enabled: true,
    firstName: 'Worker',
    lastName: 'Example',
    email: 'worker@example.org',
  });
  const flow = 'Employee';
  const { id } = await admin.authenticationManagement.createFlow({
    alias: flow,
    topLevel: true,
    builtIn: false,
    providerId: 'basic-flow',
  });
  await execution(admin, flow, 'direct-grant-auth-x509-username', 'REQUIRED', {
    ...certificateConfig,
    'x509-cert-auth.mapping-source-selection': "Subject's Common Name",
    'x509-cert-auth.crl-checking-enabled': 'true',
    'x509-cert-auth.crl-relative-path': status.origin + '/intermediate.crl',
  });
  await admin.clients.create({
    clientId: client_id,
    publicClient: true,
    directAccessGrantsEnabled: true,
    authenticationFlowBindingOverrides: { direct_grant: id },
  });
  const grant = (h) =>
    post(
      baseUrl + '/realms/' + realm + '/protocol/openid-connect/token',
      { client_id, grant_type: 'password', scope: 'openid' },
      h,
    );
  const chain = encodeProxy('rfc9440', [
    leaf(certs.chain),
    new X509Certificate(await readFile(join(certs.folder, 'intermediate.pem'))),
  ]);
  assert.equal((await grant(chain)).status, 200);
  assert.equal((await grant(headers(certs.client))).status, 401);
});

test('CLI uses custom certificate header names and isolates identities on a persistent proxy connection', async (t) => {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('KC_')));
  const child = spawn(process.execPath, ['dist/cli.js'], {
    env: {
      ...env,
      KC_DB_URL: ':memory:',
      KC_BOOTSTRAP_ADMIN_USERNAME: bootstrapAdmin.username,
      KC_BOOTSTRAP_ADMIN_PASSWORD: bootstrapAdmin.password,
      KC_HTTPS_PORT: '0',
      KC_HTTPS_CERTIFICATE_FILE: join(certs.folder, 'server.pem'),
      KC_HTTPS_CERTIFICATE_KEY_FILE: join(certs.folder, 'server.key'),
      KC_HTTPS_CLIENT_AUTH: 'required',
      KC_TRUSTSTORE_PATHS: join(certs.folder, 'ca.pem'),
      KC_SPI_X509CERT_LOOKUP__PROVIDER: 'rfc9440',
      KC_SPI_X509CERT_LOOKUP__RFC9440__SSL_CLIENT_CERT: 'X-Edge-Cert',
      KC_PROXY_TRUSTED_ADDRESSES: '127.0.0.1',
      KC_X509_PROXY_CERTIFICATE_FILES: join(certs.folder, 'client.pem'),
    },
  });
  const exit = once(child, 'exit');
  const pool = new Agent({ keepAlive: true, maxSockets: 1, ca: certs.ca, ...certs.client });
  t.after(async () => {
    pool.destroy();
    child.kill();
    await exit;
  });
  const [data] = await Promise.race([
    once(child.stdout, 'data', { signal: AbortSignal.timeout(30000) }),
    exit.then(() => {
      throw Error('CLI ended before listening');
    }),
  ]);
  const base = data
    .toString()
    .trim()
    .replace(/^Listening on /, '');
  const send = (path, form, fields) =>
    tlsRequest(certs.ca, base + path, { agent: pool, ...certs.client }, form, fields);
  const admin = await send(token, { ...bootstrapAdmin, client_id: 'admin-cli', grant_type: 'password' });
  assert.equal(admin.status, 200);
  assert.equal(
    (
      await send('/admin/realms/master/clients', JSON.stringify(service), {
        authorization: 'Bearer ' + admin.json().access_token,
        'content-type': 'application/json',
      })
    ).status,
    201,
  );
  const grant = (pair) => send(token, body, pair ? { 'X-Edge-Cert': headers(pair)['Client-Cert'] } : {});
  for (const pair of [certs.client, undefined, certs.renewed, certs.other, certs.client]) {
    const res = await grant(pair);
    if (!pair || pair === certs.other) assert.equal(res.status, 401);
    else {
      assert.equal(res.status, 200);
      assert.deepEqual(decodeJwt(res.json().access_token).cnf, { 'x5t#S256': fingerprint(pair) });
    }
  }
  assert.equal((await send(token, body, headers(certs.client))).status, 401);
});
