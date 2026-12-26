import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { fixture, tenant } from './fixture.mjs';
import { realm, setup, success } from './session-fixture.mjs';
import { offlineClient } from './offline-contract.mjs';
import { connect } from '../dist/database.js';

async function storageFor(t) {
  const folder = await mkdtemp(join(tmpdir(), 'account-state-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(folder, 'realm.sqlite') };
}

test('suspension persists across restart and preserves independent rotation and revocation', async (t) => {
  const storage = await storageFor(t);
  const initial = await fixture(null, { storage });
  const { baseUrl, bootstrapAdmin, admin } = initial;
  let user, online, offline, revoked, form, info, refresh;
  try {
    user = await tenant(admin, realm);
    const api = await offlineClient(admin, baseUrl, realm, user);
    ({ form, info, refresh } = api);
    await admin.realms.update({ realm }, { revokeRefreshToken: true, refreshTokenMaxReuse: 0 });
    online = await api.login('openid');
    revoked = await api.login('openid');
    offline = await api.login();
    await admin.users.update({ id: user.id }, { enabled: false });
    const result = await form('revoke', { token: revoked.access_token });
    assert.equal(result.status, 200);
    assert.equal(await info(online), 401);
  } finally {
    await initial.server.close();
  }
  const second = await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) });
  second.admin.setConfig({ realmName: realm });
  const ref = { id: user.id };
  assert.equal((await second.admin.users.findOne(ref)).enabled, false);
  assert.equal((await second.admin.users.listSessions(ref)).length, 2);
  for (const grant of [online, offline]) {
    assert.equal(await info(grant), 401);
    assert.equal((await refresh(grant, 400)).error_description, 'User disabled');
  }
  await second.admin.users.update(ref, { enabled: true });
  assert.equal(await info(revoked), 401);
  for (const grant of [online, offline]) {
    assert.equal(await info(grant), 200);
    assert.equal((await refresh(grant)).session_state, grant.session_state);
    assert.equal((await refresh(grant, 400)).error, 'invalid_grant');
  }
});

test('account suspension blocks account APIs and sign-in and keeps token errors scoped to the issuing client', async (t) => {
  const app = await setup(t);
  const user = { id: app.id };
  const grant = await success(await app.grant());
  const account = () =>
    fetch(app.issuer + '/account/sessions/devices', {
      headers: { authorization: 'Bearer ' + grant.access_token, accept: 'application/json' },
    });
  assert.equal((await account()).status, 200);
  await app.admin.users.update(user, { enabled: false });
  assert.equal((await account()).status, 401);
  const other = await app.refresh('two', grant);
  assert.equal(other.status, 400);
  assert.equal((await other.json()).error_description, 'Invalid refresh token');
  assert.equal((await app.grant('two')).status, 400);
  await app.admin.users.update(user, { enabled: true });
  assert.equal((await account()).status, 200);
  assert.equal((await app.refresh('one', grant)).status, 200);
});

test('explicit enablement clears temporary lockout in the same transaction as the user and event updates', async (t) => {
  const storage = await storageFor(t);
  const { admin } = await fixture(t, { storage });
  const { id } = await tenant(admin, realm);
  await admin.realms.update({ realm }, { bruteForceProtected: true, adminEventsEnabled: true });
  const db = await connect(storage);
  t.after(() => db.destroy());
  const now = Math.floor(Date.now() / 1000);
  const failure = { user_id: id, ip: '127.0.0.1', count: 1, last_failure: now, until_time: now + 120 };
  const pending = () => db('login_failures').where({ user_id: id }).first();
  const history = async () =>
    (await admin.realms.findAdminEvents({ realm })).filter((e) => e.resourcePath === 'users/' + id);
  await db('login_failures').insert(failure);
  await assert.rejects(
    admin.users.update({ id }, { enabled: true, email: 'invalid' }),
    (e) => e.response?.status === 400,
  );
  assert.ok(await pending());
  assert.deepEqual(await history(), []);
  await admin.users.update({ id }, { firstName: 'Alice' });
  assert.ok(await pending());
  await admin.users.update({ id }, { enabled: true });
  assert.equal(await pending(), undefined);
  const actions = await history();
  assert.deepEqual(
    actions.map((e) => [e.operationType, e.resourceType]),
    [
      ['UPDATE', 'USER'],
      ['DELETE', 'USER_LOGIN_FAILURE'],
      ['UPDATE', 'USER'],
    ],
  );
  assert.ok(actions.every((e) => !e.details));
  await db('login_failures').insert({ ...failure, until_time: 0 });
  await admin.users.update({ id }, { enabled: true });
  assert.ok(await pending());
  await admin.users.update({ id }, { enabled: false });
  await admin.users.update({ id }, { enabled: true });
  assert.equal(await pending(), undefined);
});

test('a credential change during suspension keeps the existing password replacement revocation policy', async (t) => {
  const app = await setup(t);
  const grant = await success(await app.grant());
  const user = { id: app.id };
  await app.admin.users.update(user, { enabled: false });
  await app.admin.users.update(user, {
    credentials: [{ type: 'password', value: randomUUID(), temporary: false }],
  });
  await app.admin.users.update(user, { enabled: true });
  assert.equal((await app.refresh('one', grant)).status, 400);
  assert.equal((await app.sessions()).length, 0);
});
