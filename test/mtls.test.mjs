import { test, before, after } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { Agent } from 'node:https';
import { join } from 'node:path';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { decodeJwt } from 'jose';
import { createKeycloakServer } from '../dist/index.js';
import { certificates, tlsRequest, fingerprint } from './mtls-fixture.mjs';
import { binding, certificateSettings } from './mtls-contract.mjs';
import { fixture, post } from './fixture.mjs';
import { signer } from './dpop-contract.mjs';

let certs;
before(async () => {
  certs = await certificates();
});
after(async () => {
  await certs?.cleanup();
});
const bootstrapAdmin = { username: 'admin', password: randomUUID() };
const discovery = '/realms/master/.well-known/openid-configuration',
  token = '/realms/master/protocol/openid-connect/token';
async function start(t, options = {}) {
  const app = await createKeycloakServer({
    port: 0,
    https: { ...certs.server, ca: certs.ca, ...options },
    bootstrapAdmin,
  });
  t.after(() => app.close());
  const base = await app.listen();
  const request = (path, ...args) => tlsRequest(certs.ca, base + path, ...args);
  return { base, request };
}
async function manage(request) {
  const login = await request(token, undefined, {
    ...bootstrapAdmin,
    grant_type: 'password',
    client_id: 'admin-cli',
  });
  assert.equal(login.status, 200);
  const headers = {
    authorization: 'Bearer ' + login.json().access_token,
    'content-type': 'application/json',
  };
  const path = '/admin/realms/master/clients';
  const client = async (id, body) => {
    const result = await request(path + id, undefined, JSON.stringify(body), headers, id ? 'PUT' : 'POST');
    assert.equal(result.status, id ? 204 : 201);
    return result.headers.location?.split('/').at(-1);
  };
  return { headers, path, client };
}
test('Shared HTTPS workflow with server trust scoped to the child process', async () => {
  const { stdout } = await promisify(execFile)(process.execPath, ['scripts/mtls.mjs'], {
    env: {
      ...process.env,
      TEST_TLS_DIR: certs.folder,
      NODE_EXTRA_CA_CERTS: join(certs.folder, 'ca.pem'),
      TEST_DB_TYPE: '',
      TEST_DB_URL: '',
      REFERENCE_URL: '',
    },
  });
  assert.match(stdout, /policies passed/);
});
test('Optional TLS accepts browsers and verifies each client certificate', async (t) => {
  const { base, request } = await start(t);
  assert.equal((await request(discovery)).json().issuer, base + '/realms/master');
  assert.equal((await request(discovery, certs.client)).status, 200);
  assert.equal((await request(discovery, certs.foreign)).status, 403);
});
test('Required TLS authenticates the peer before serving discovery', async (t) => {
  const { request } = await start(t, { clientAuth: 'required' });
  await assert.rejects(request(discovery));
  await assert.rejects(request(discovery, certs.foreign));
  assert.equal((await request(discovery, certs.chain)).status, 200);
});
test('HTTPS configuration errors fail before database initialization', async () => {
  for (const [options, reason] of [
    [{ clientAuth: 'required' }, /trusted CA/],
    [{ clientAuth: 'invalid' }, /client authentication/],
    [{ ca: certs.client.cert }, /CA certificate/],
    [{ ca: 'invalid PEM' }, /PEM/],
    [{ key: '' }, /private key/],
  ])
    await assert.rejects(createKeycloakServer({ https: { ...certs.server, ...options } }), reason);
  await assert.rejects(
    createKeycloakServer({ https: certs.server, hostname: 'http://localhost' }),
    /HTTPS hostname/,
  );
});
const service = {
  clientId: 'tls-service',
  clientAuthenticatorType: 'client-x509',
  serviceAccountsEnabled: true,
  attributes: certificateSettings,
};
const body = { client_id: service.clientId, grant_type: 'client_credentials' };
const forwarded = () => ({
  'x-forwarded-client-cert': encodeURIComponent(certs.client.cert.toString()),
  'ssl-client-verify': 'SUCCESS',
  'ssl-client-cert': encodeURIComponent(certs.client.cert.toString()),
});
test('A certificate client created before secret storage loads without a write and supports rotation', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'kc-tls-upgrade-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'auth.db') };
  const first = await fixture(null, { storage });
  let ref;
  try {
    ref = await first.admin.clients.create(service);
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    assert.equal(db.prepare('UPDATE entities SET credential=NULL WHERE id=?').run(ref.id).changes, 1);
    const { admin, baseUrl } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
    assert.deepEqual(await admin.clients.getClientSecret(ref), { type: 'secret' });
    assert.ok(
      db.prepare('SELECT credential IS NULL AS missing FROM entities WHERE id=?').get(ref.id).missing,
    );
    const { value } = await admin.clients.generateNewClientSecret(ref);
    assert.ok(value && (await admin.clients.getClientSecret(ref)).value === value);
    assert.equal((await post(baseUrl + token, { ...body, client_secret: value })).status, 401);
    assert.equal((await admin.clients.findOne(ref)).clientAuthenticatorType, 'client-x509');
  } finally {
    db.close();
  }
});
test('Client certificate headers provide no identity on plain HTTP', async (t) => {
  const { baseUrl, admin } = await fixture(t);
  await admin.clients.create(service);
  const res = await post(baseUrl + token, body, forwarded());
  assert.equal(res.status, 401);
  assert.equal((await res.json()).error, 'invalid_client');
});
test('TLS checks the leaf name, the trusted root and optional regex independently', async (t) => {
  const { request } = await start(t, { ca: Buffer.concat([certs.ca, certs.second]) });
  const { client } = await manage(request);
  const id = await client('', service);
  const grant = (identity, extra = {}, headers = {}) =>
    request(token, identity, { ...body, ...extra }, headers);
  assert.equal((await grant(undefined, {}, forwarded())).status, 401);
  assert.equal((await grant(certs.client, { client_secret: 'unused' })).status, 401);
  assert.equal((await grant(certs.foreign)).status, 401);
  assert.equal((await grant(certs.chain)).status, 200);
  assert.equal(
    (
      await request(token + '?client_id=' + service.clientId, certs.client, {
        grant_type: 'client_credentials',
      })
    ).status,
    200,
  );
  const update = (dn, regex = 'false') =>
    client('/' + id, {
      attributes: {
        ...certificateSettings,
        'x509.subjectdn': dn,
        'x509.allow.regex.pattern.comparison': regex,
      },
    });
  for (const name of [
    'CN=Lee\\, Kim, O=Example',
    'CN="Lee, Kim",O=Example',
    '2.5.4.3=Lee\\2C Kim,O=Example',
  ]) {
    await update(name);
    assert.equal((await grant(certs.escaped)).status, 200);
  }
  await update('CN=worker,OU=Services,O=Example');
  assert.equal((await grant(certs.client)).status, 401);
  await update('CN=W.*, OU=Services, O=Example', 'true');
  assert.equal((await grant(certs.client)).status, 200);
  assert.equal((await grant(certs.other)).status, 401);
  await update('CN=[', 'true');
  assert.equal((await grant(certs.client)).status, 401);
});
test('Repeated connections preserve intermediate CA checks on TLS 1.2 and 1.3', async (t) => {
  const { request } = await start(t);
  const { client } = await manage(request);
  await client('', service);
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    const agent = new Agent({
      keepAlive: false,
      maxCachedSessions: 10,
      minVersion: version,
      maxVersion: version,
      ca: certs.ca,
      ...certs.chain,
    });
    try {
      for (let i = 0; i < 3; i++) {
        const response = await request(token, { agent, ...certs.chain }, body);
        assert.equal(response.status, 200, version + ' connection ' + (i + 1));
      }
    } finally {
      agent.destroy();
    }
  }
});
test('Administrative access and public refresh preserve both DPoP and certificate proof', async (t) => {
  const { base, request } = await start(t);
  const { client, path, headers } = await manage(request);
  const [cli] = (await request(path + '?clientId=admin-cli', undefined, undefined, headers)).json();
  await client('/' + cli.id, { attributes: { [binding]: 'true' } });
  const key = await signer();
  const login = await request(
    token,
    certs.client,
    { ...bootstrapAdmin, grant_type: 'password', client_id: 'admin-cli' },
    { dpop: await key.proof(base + token) },
  );
  assert.equal(login.status, 200);
  const pair = login.json();
  for (const jwt of [pair.access_token, pair.refresh_token]) {
    const { cnf } = decodeJwt(jwt);
    assert.equal(cnf.jkt, key.thumbprint);
    assert.equal(cnf['x5t#S256'], fingerprint(certs.client));
  }
  const read = async (identity) =>
    request(path, identity, undefined, {
      authorization: 'DPoP ' + pair.access_token,
      dpop: await key.proof(base + path, 'GET', pair.access_token),
    });
  assert.equal((await read(undefined)).status, 401);
  assert.equal((await read(certs.renewed)).status, 401);
  assert.equal((await read(certs.client)).status, 200);
  const refresh = async (identity) =>
    request(
      token,
      identity,
      { client_id: 'admin-cli', grant_type: 'refresh_token', refresh_token: pair.refresh_token },
      { dpop: await key.proof(base + token) },
    );
  assert.equal((await refresh(certs.renewed)).status, 401);
  assert.equal((await refresh(certs.client)).status, 200);
});
test('CLI reads PEM keys, trust paths and HTTPS port', async (t) => {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KC_')));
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
    },
  });
  const exit = once(child, 'exit');
  t.after(async () => {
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
  assert.match(base, /^https:\/\/127\.0\.0\.1:\d+$/);
  await assert.rejects(tlsRequest(certs.ca, base + discovery));
  assert.equal((await tlsRequest(certs.ca, base + discovery, certs.client)).status, 200);
});
