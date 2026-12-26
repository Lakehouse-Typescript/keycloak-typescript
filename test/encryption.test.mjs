import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { generateKeyPair, exportJWK, compactDecrypt, createLocalJWKSet, jwtVerify } from 'jose';
import Admin from '@keycloak/keycloak-admin-client';
import { fixture, post, tenant } from './fixture.mjs';
import { uploadForm } from './encryption-contract.mjs';

async function setup(t, options = {}) {
  const server = await fixture(t, options);
  const { admin, baseUrl } = server;
  const alice = await tenant(admin);
  const clientId = 'documents',
    secret = randomUUID();
  const { id } = await admin.clients.create({ clientId, secret, directAccessGrantsEnabled: true });
  const issuer = baseUrl + '/realms/teams',
    oidc = issuer + '/protocol/openid-connect';
  const update = (attributes) => admin.clients.update({ id }, { attributes });
  const login = () =>
    post(oidc + '/token', {
      client_id: clientId,
      client_secret: secret,
      grant_type: 'password',
      scope: 'openid',
      username: 'alice',
      password: alice.password,
    });
  const keyInfo = { id, attr: 'jwt.credential' };
  return { ...server, issuer, oidc, clientId, secret, id, alice, update, login, keyInfo };
}
async function pair(alg = 'RSA-OAEP-256') {
  const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
  const jwk = { ...(await exportJWK(publicKey)), kid: randomUUID(), alg, use: 'enc' };
  return { privateKey, jwk };
}
async function check(tokens, key, enc, app) {
  const { plaintext, protectedHeader } = await compactDecrypt(tokens.id_token, key.privateKey, {
    keyManagementAlgorithms: [key.jwk.alg],
    contentEncryptionAlgorithms: [enc],
  });
  assert.equal(protectedHeader.kid, key.jwk.kid);
  assert.equal(protectedHeader.cty, 'JWT');
  const jwks = createLocalJWKSet(await (await fetch(app.oidc + '/certs')).json());
  const { payload } = await jwtVerify(new TextDecoder().decode(plaintext), jwks, {
    issuer: app.issuer,
    audience: app.clientId,
  });
  assert.equal(payload.sub, app.alice.id);
  return new TextDecoder().decode(plaintext);
}
const local = (...keys) => ({ 'use.jwks.string': 'true', 'jwks.string': JSON.stringify({ keys }) });
test('Every advertised key management and content encryption algorithm produces a decryptable signed ID token', async (t) => {
  const app = await setup(t);
  const doc = await (await fetch(app.issuer + '/.well-known/openid-configuration')).json();
  const algorithms = doc.id_token_encryption_alg_values_supported;
  const contents = doc.id_token_encryption_enc_values_supported;
  assert.equal(algorithms.length, 6);
  assert.equal(contents.length, 6);
  for (const alg of algorithms) {
    const key = await pair(alg);
    let grant, hint;
    for (const enc of contents) {
      await app.update({
        ...local(key.jwk),
        'id.token.encrypted.response.alg': alg,
        'id.token.encrypted.response.enc': enc,
      });
      const response = grant
        ? await post(app.oidc + '/token', {
            client_id: app.clientId,
            client_secret: app.secret,
            grant_type: 'refresh_token',
            refresh_token: grant.refresh_token,
          })
        : await app.login();
      assert.equal(response.status, 200, alg + ' ' + enc);
      grant = await response.json();
      hint = await check(grant, key, enc, app);
    }
    const logout = await post(app.oidc + '/logout', { client_id: app.clientId, id_token_hint: hint });
    assert.equal(logout.status, 200);
    assert.match(await logout.text(), /You are logged out/);
    assert.equal((await app.admin.users.listSessions({ id: app.alice.id })).length, 0);
  }
});
test('Remote client keys are restricted to approved origins, rotate by key ID and reject redirects', async (t) => {
  let recipient = await pair(),
    requests = 0,
    followed = false,
    redirect = false;
  const remote = createServer((req, res) => {
    requests++;
    if (req.url === '/other') followed = true;
    if (req.url === '/keys' && redirect) {
      res.writeHead(302, { location: '/other' });
      return res.end();
    }
    res.setHeader('content-type', 'application/jwk-set+json');
    res.end(JSON.stringify({ keys: [recipient.jwk] }));
  });
  remote.listen(0, '127.0.0.1');
  await once(remote, 'listening');
  t.after(() => new Promise((resolve) => remote.close(resolve)));
  const origin = 'http://127.0.0.1:' + remote.address().port;
  const attributes = {
    'use.jwks.url': 'true',
    'jwks.url': origin + '/keys',
    'id.token.encrypted.response.alg': recipient.jwk.alg,
    'id.token.encrypted.response.enc': 'A256GCM',
  };
  const blocked = await setup(t);
  await blocked.update(attributes);
  assert.equal((await blocked.login()).status, 500);
  assert.equal(requests, 0);
  const app = await setup(t, { clientJwksOrigins: [origin] });
  await app.update(attributes);
  await check(await (await app.login()).json(), recipient, 'A256GCM', app);
  recipient = await pair();
  await check(await (await app.login()).json(), recipient, 'A256GCM', app);
  redirect = true;
  const failed = await app.login();
  assert.equal(failed.status, 500);
  assert.equal((await failed.json()).error, 'unknown_error');
  assert.equal(followed, false);
  assert.equal(requests, 3);
  assert.equal((await app.admin.users.listSessions({ id: app.alice.id })).length, 2);
});
test('Unmatched encryption settings leave no new session and preserve a usable refresh grant', async (t) => {
  const app = await setup(t);
  const { jwk, privateKey } = await pair();
  const recipient = { jwk, privateKey };
  const attributes = {
    'id.token.encrypted.response.alg': jwk.alg,
    'id.token.encrypted.response.enc': 'A128GCM',
  };
  const session = await (await app.login()).json();
  const refresh = () =>
    post(app.oidc + '/token', {
      client_id: app.clientId,
      client_secret: app.secret,
      grant_type: 'refresh_token',
      refresh_token: session.refresh_token,
    });
  for (const invalid of [
    { ...jwk, use: 'sig' },
    { ...jwk, alg: 'RSA-OAEP' },
    { ...jwk, key_ops: ['verify'] },
  ]) {
    await app.update({ ...local(invalid), ...attributes });
    const failed = await app.login();
    assert.equal(failed.status, 500);
    assert.equal((await failed.json()).id_token, undefined);
  }
  assert.equal((await app.admin.users.listSessions({ id: app.alice.id })).length, 1);
  assert.equal((await refresh()).status, 500);
  await app.update(local(jwk));
  const renewed = await refresh();
  assert.equal(renewed.status, 200);
  await check(await renewed.json(), recipient, 'A128GCM', app);
});
test('Client key upload stores public values only and rejects malformed replacements atomically', async (t) => {
  const { admin, keyInfo, id, update } = await setup(t);
  await admin.realms.updateConfigEvents(
    { realm: 'teams' },
    { adminEventsEnabled: true, adminEventsDetailsEnabled: true },
  );
  const { privateKey } = await pair();
  const full = await exportJWK(privateKey);
  const json = JSON.stringify({ keys: [{ ...full, use: 'sig', alg: 'RS256', kid: 'verification' }] });
  const imported = await admin.clients.uploadCertificate(keyInfo, uploadForm('JSON Web Key Set', json));
  const before = await admin.clients.getKeyInfo(keyInfo);
  const data = JSON.stringify([
    imported,
    before,
    await admin.clients.findOne({ id }),
    await admin.realms.findAdminEvents({ realm: 'teams' }),
  ]);
  assert.ok(!data.includes(full.d) && !data.includes(full.p));
  assert.deepEqual(Object.keys(JSON.parse(before.jwks).keys[0]).sort(), [
    'alg',
    'e',
    'kid',
    'kty',
    'n',
    'use',
  ]);
  const invalid = (e) => e.response?.status === 400;
  for (const [type, value] of [
    ['Certificate PEM', 'invalid'],
    ['JSON Web Key Set', '{}'],
    ['Public Key PEM', 'invalid'],
    ['JSON Web Key Set', JSON.stringify({ keys: [{ kty: 'oct', k: 'c2VjcmV0' }] })],
  ]) {
    await assert.rejects(admin.clients.uploadCertificate(keyInfo, uploadForm(type, value)), invalid);
  }
  await assert.rejects(update({ 'jwt.credential.private.key': 'invalid' }), invalid);
  await assert.rejects(update({ 'id.token.encrypted.response.alg': 'none' }), invalid);
  await assert.rejects(update({ 'user.info.response.signature.alg': 'none' }), invalid);
  await assert.rejects(
    admin.clients.generateAndDownloadKey(keyInfo, { format: 'PKCS12', storePassword: randomUUID() }),
    invalid,
  );
  assert.deepEqual(await admin.clients.getKeyInfo(keyInfo), before);
});
test('View and management roles distinguish reading a certificate from replacing it', async (t) => {
  const { baseUrl, admin, alice, keyInfo } = await setup(t);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const actor = new Admin({ baseUrl, realmName: 'teams' });
  const { jwk } = await pair();
  const upload = () =>
    actor.clients.uploadCertificate(
      keyInfo,
      uploadForm('JSON Web Key Set', JSON.stringify({ keys: [{ ...jwk, use: 'sig', alg: 'RS256' }] })),
    );
  for (const roleName of ['view-clients', 'manage-clients']) {
    const role = await admin.clients.findRole({ id: management.id, roleName });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: management.id, roles: [role] });
    await actor.auth({
      clientId: 'admin-cli',
      grantType: 'password',
      username: 'alice',
      password: alice.password,
    });
    assert.deepEqual(await actor.clients.getKeyInfo(keyInfo), {});
    if (roleName === 'view-clients') await assert.rejects(upload(), (e) => e.response?.status === 403);
    else assert.equal((await upload()).kid, jwk.kid);
  }
});

test('A rolled back certificate replacement never sends a generated keystore', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'keystore-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'identity.db') };
  const errors = [];
  const { admin, baseUrl, id, keyInfo } = await setup(t, { storage, onError: (e) => errors.push(e.code) });
  await admin.realms.update({ realm: 'teams' }, { adminEventsEnabled: true });
  const db = new Database(storage.filename);
  t.after(() => db.close());
  db.exec(
    "CREATE TRIGGER reject_audit BEFORE INSERT ON event_log WHEN NEW.admin = 1 BEGIN SELECT RAISE(ABORT,'audit unavailable'); END",
  );
  const url =
    baseUrl + '/admin/realms/teams/clients/' + id + '/certificates/jwt.credential/generate-and-download';
  const submit = async () =>
    fetch(url, {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + (await admin.getAccessToken()),
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        format: 'PKCS12',
        keySize: 2048,
        storePassword: randomUUID(),
        keyPassword: randomUUID(),
        realmCertificate: false,
      }),
    });
  const rolledBack = await submit();
  assert.equal(rolledBack.status, 500);
  assert.deepEqual(await rolledBack.json(), { errorMessage: 'Internal server error' });
  assert.deepEqual(errors, ['SQLITE_CONSTRAINT_TRIGGER']);
  assert.deepEqual(await admin.clients.getKeyInfo(keyInfo), {});
  db.exec('DROP TRIGGER reject_audit');
  const successful = await submit();
  assert.equal(successful.status, 200);
  assert.equal(successful.headers.get('content-type'), 'application/octet-stream');
  assert.ok((await successful.arrayBuffer()).byteLength);
  assert.ok((await admin.clients.getKeyInfo(keyInfo)).certificate);
});
