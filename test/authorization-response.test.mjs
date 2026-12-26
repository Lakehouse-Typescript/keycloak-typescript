import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { setup, realm, redirect_uri } from './session-fixture.mjs';
import { post } from './fixture.mjs';
import { submit } from './forms.mjs';
import { recipient, unpack } from './authorization-response-contract.mjs';

async function application(t, options = {}) {
  const app = await setup(t, options);
  const id = app.clients.one,
    client_id = 'one';
  const meta = await (await fetch(app.issuer + '/.well-known/openid-configuration')).json();
  const update = (attributes) => app.admin.clients.update({ id }, { attributes });
  const params = {
    client_id,
    redirect_uri,
    response_type: 'code',
    scope: 'openid email',
    response_mode: 'jwt',
    state: 'expected',
  };
  const visit = (fields = {}) => post(meta.authorization_endpoint, { ...params, ...fields });
  const login = (page) => submit(page, { username: 'alice', password: app.password });
  const read = async (result, alg = 'RS256', key) => {
    assert.equal(result.status, 302);
    const url = new URL(result.headers.get('location'));
    assert.ok(!url.hash);
    assert.deepEqual([...url.searchParams.keys()], ['response']);
    const claims = await unpack(meta, url.searchParams.get('response'), client_id, alg, key);
    assert.equal(claims.state, params.state);
    return claims;
  };
  return { ...app, meta, update, visit, login, read, params };
}

test('Authorization responses use every advertised signing algorithm and the live realm or client preference', async (t) => {
  const { admin, meta, read, visit, update, sessions } = await application(t);
  const silent = () => visit({ prompt: 'none' });
  for (const alg of meta.authorization_signing_alg_values_supported) {
    await update({ 'authorization.signed.response.alg': alg });
    assert.equal((await read(await silent(), alg)).error, 'login_required');
  }
  await admin.realms.update({ realm }, { defaultSignatureAlgorithm: 'PS384' });
  await update({ 'authorization.signed.response.alg': '', 'id.token.signed.response.alg': 'ES256' });
  assert.equal((await read(await silent(), 'PS384')).error, 'login_required');
  assert.equal((await sessions()).length, 0);
});

test('All advertised authorization encryption combinations protect errors and leave plain modes available', async (t) => {
  const { meta, read, visit, update } = await application(t);
  for (const alg of meta.authorization_encryption_alg_values_supported) {
    const key = await recipient(alg);
    for (const enc of meta.authorization_encryption_enc_values_supported) {
      key.attributes['authorization.encrypted.response.enc'] = enc;
      await update(key.attributes);
      const result = await visit({ prompt: 'none' });
      assert.equal((await read(result, 'RS256', key)).error, 'login_required');
    }
  }
  const plain = await visit({ prompt: 'none', response_mode: 'query' });
  const params = new URL(plain.headers.get('location')).searchParams;
  assert.equal(params.get('error'), 'login_required');
  assert.equal(params.get('state'), 'expected');
  assert.equal(params.get('iss'), meta.issuer);
  assert.ok(!params.has('response'));
});
test('A pending sign-in uses current encryption keys, fails closed and can restart after rotation', async (t) => {
  const { update, meta, login, visit, sessions, read } = await application(t);
  const key = await recipient();
  await update(key.attributes);
  const page = await visit();
  await update({ 'authorization.encrypted.response.alg': 'ECDH-ES' });
  const denied = await login(page);
  assert.equal(denied.status, 500);
  assert.equal(denied.headers.get('location'), null);
  assert.ok(!denied.headers.getSetCookie().some((v) => v.startsWith('KEYCLOAK_IDENTITY=')));
  assert.equal((await sessions()).length, 0);
  const next = await recipient('ECDH-ES');
  const opened = await visit();
  await update(next.attributes);
  const payload = await read(await login(opened), 'RS256', next);
  assert.ok(payload.code && payload.session_state);
  assert.equal(payload.iss, meta.issuer);
  assert.equal((await sessions()).length, 1);
});
test('Failed code creation rolls back both the session and pushed URI consumption', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'authorization-response-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const filename = join(folder, 'server.db');
  const errors = [];
  const { admin, clients, params, meta, read, login, sessions } = await application(t, {
    storage: { type: 'sqlite', filename },
    onError: (e) => errors.push(e.code),
  });
  const db = new Database(filename);
  t.after(() => db.close());
  const client_secret = (await admin.clients.getClientSecret({ id: clients.one })).value;
  const pushed = await post(meta.pushed_authorization_request_endpoint, { ...params, client_secret });
  assert.equal(pushed.status, 201);
  const { request_uri } = await pushed.json();
  const open = () => post(meta.authorization_endpoint, { client_id: params.client_id, request_uri });
  const count = (kind) => db.prepare('SELECT COUNT(*) AS n FROM tickets WHERE kind=?').get(kind).n;
  db.exec(
    "CREATE TRIGGER reject_code BEFORE INSERT ON tickets WHEN new.kind='code' BEGIN SELECT RAISE(ABORT,'code storage unavailable'); END",
  );
  const failed = await login(await open());
  assert.equal(failed.status, 500);
  assert.equal(failed.headers.get('location'), null);
  assert.equal(errors.length, 1);
  assert.equal(count('code'), 0);
  assert.equal(count('par'), 1);
  assert.equal((await sessions()).length, 0);
  db.exec('DROP TRIGGER reject_code');
  const claims = await read(await login(await open()));
  assert.ok(claims.code);
  assert.equal(count('code'), 1);
  assert.equal(count('par'), 0);
  assert.equal((await sessions()).length, 1);
  assert.equal((await open()).status, 400);
});
test('Client validation preserves the working algorithm after invalid updates and signs a consent refusal', async (t) => {
  const { admin, clients, login, update, visit, read, sessions } = await application(t);
  await admin.clients.update(
    { id: clients.one },
    { consentRequired: true, attributes: { 'authorization.signed.response.alg': 'ES256' } },
  );
  for (const attributes of [
    { 'authorization.signed.response.alg': 'none' },
    { 'authorization.encrypted.response.alg': 'unsupported' },
    { 'authorization.encrypted.response.enc': 'A256GCM' },
  ]) {
    await assert.rejects(update(attributes), (e) => e.response?.status === 400);
  }
  const consent = await login(await visit({ prompt: 'consent' }));
  assert.equal(consent.status, 200);
  const rejected = await submit(consent, { cancel: 'Cancel' });
  assert.equal((await read(rejected, 'ES256')).error, 'access_denied');
  assert.equal((await sessions()).length, 0);
});
