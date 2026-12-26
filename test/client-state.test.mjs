import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { realm, setup, success } from './session-fixture.mjs';
import { fixture, post, tenant } from './fixture.mjs';
import { offlineClient } from './offline-contract.mjs';

test('suspension keeps the original idle clock and applies shorter online and offline lifetimes', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { admin, clients, grant, refresh, sessions } = await setup(t);
  const online = await success(await grant()),
    offline = await success(await grant('one', 'openid offline_access'));
  const ref = { id: clients.one };
  const config = await admin.clients.findOne(ref);
  await admin.clients.update(ref, {
    enabled: false,
    attributes: { ...config.attributes, 'client.offline.session.idle.timeout': '60' },
  });
  await admin.realms.update(
    { realm },
    { enabled: false, ssoSessionIdleTimeout: 30, ssoSessionMaxLifespan: 45 },
  );
  t.mock.timers.tick(29000);
  assert.equal((await sessions()).length, 1);
  assert.equal((await admin.clients.getOfflineSessionCount(ref)).count, 1);
  t.mock.timers.tick(2000);
  assert.equal((await sessions()).length, 0);
  await admin.realms.update(
    { realm },
    { enabled: true, ssoSessionIdleTimeout: 300, ssoSessionMaxLifespan: 600 },
  );
  await admin.clients.update(ref, { enabled: true });
  assert.equal((await refresh('one', online)).status, 400);
  assert.equal((await admin.clients.getOfflineSessionCount(ref)).count, 1);
  t.mock.timers.tick(30000);
  assert.equal((await refresh('one', offline)).status, 400);
  assert.equal((await admin.clients.getOfflineSessionCount(ref)).count, 0);
});

test('an updated maximum uses the original start time even after an idle renewal', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { admin, grant, refresh, sessions } = await setup(t);
  const initial = await success(await grant());
  t.mock.timers.tick(25000);
  const current = await success(await refresh('one', initial));
  await admin.realms.update({ realm }, { enabled: false, ssoSessionMaxLifespan: 30 });
  t.mock.timers.tick(6000);
  await admin.realms.update({ realm }, { enabled: true });
  assert.deepEqual(await sessions(), []);
  assert.equal((await refresh('one', current)).status, 400);
});

test('a suspended application can be disconnected independently and its other browser app keeps working', async (t) => {
  const { admin, clients, login, refresh, sessions, issuer } = await setup(t);
  const a = await login('one'),
    b = await login('two', a.identity);
  await admin.clients.update({ id: clients.one }, { enabled: false });
  assert.equal((await refresh('one', a.tokens)).status, 401);
  const r = await fetch(issuer + '/account/applications/one/sessions', {
    method: 'DELETE',
    headers: { authorization: 'Bearer ' + b.tokens.access_token, accept: 'application/json' },
  });
  assert.equal(r.status, 204);
  await admin.clients.update({ id: clients.one }, { enabled: true });
  assert.equal((await refresh('one', a.tokens)).status, 400);
  const renewed = await success(await refresh('two', b.tokens));
  assert.equal(renewed.session_state, a.tokens.session_state);
  assert.deepEqual(
    (await sessions()).map((s) => Object.values(s.clients)),
    [['two']],
  );
});

test('client and realm suspension survive a restart, retain rotation state and honor explicit session removal', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'client-state-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'realm.sqlite') };
  const first = await fixture(null, { storage });
  const { admin, baseUrl, bootstrapAdmin } = first;
  let api, live, offline;
  try {
    const alice = await tenant(admin, realm);
    api = await offlineClient(admin, baseUrl, realm, alice);
    await admin.realms.update({ realm }, { revokeRefreshToken: true, refreshTokenMaxReuse: 0 });
    live = await api.login('openid');
    offline = await api.login();
    await admin.clients.update({ id: api.id }, { enabled: false });
    await admin.realms.update({ realm }, { enabled: false });
  } finally {
    await first.server.close();
  }
  const second = await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) });
  const manager = second.admin;
  manager.setConfig({ realmName: realm });
  assert.equal((await manager.realms.findOne({ realm })).enabled, false);
  assert.equal((await manager.clients.findOne({ id: api.id })).enabled, false);
  assert.equal((await api.refresh(live, 403)).error, 'access_denied');
  await manager.realms.update({ realm }, { enabled: true });
  assert.equal((await api.refresh(live, 401)).error, 'invalid_client');
  await manager.realms.deleteSession({ realm, session: offline.session_state, isOffline: true });
  await manager.clients.update({ id: api.id }, { enabled: true });
  assert.equal((await api.refresh(live)).session_state, live.session_state);
  assert.equal((await api.refresh(live, 400)).error, 'invalid_grant');
  assert.equal((await api.refresh(offline, 400)).error, 'invalid_grant');
});

test('disabled realm keeps metadata available and enforces live access checks on existing requests', async (t) => {
  const { admin, grant, clients, issuer } = await setup(t);
  const original = await success(await grant());
  const headers = { authorization: 'Bearer ' + original.access_token, accept: 'application/json' };
  const profile = () => fetch(issuer + '/protocol/openid-connect/userinfo', { headers });
  await admin.realms.update({ realm }, { enabled: false });
  assert.equal((await profile()).status, 200);
  assert.equal((await fetch(issuer + '/protocol/openid-connect/userinfo')).status, 401);
  assert.equal((await fetch(issuer + '/account/sessions/devices', { headers })).status, 200);
  assert.equal((await fetch(issuer + '/account/sessions/devices')).status, 401);
  assert.equal((await grant()).status, 403);
  assert.equal(
    (await post(issuer + '/protocol/openid-connect/auth/device', { client_id: 'one' })).status,
    403,
  );
  assert.equal(
    (
      await fetch(issuer + '/account/', {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: '{}',
      })
    ).status,
    403,
  );
  await admin.clients.update({ id: clients.one }, { enabled: false });
  assert.equal((await profile()).status, 401);
  await admin.clients.update({ id: clients.one }, { enabled: true });
  await admin.realms.deleteSession({ realm, session: original.session_state, isOffline: false });
  assert.equal((await profile()).status, 401);
  await assert.rejects(
    admin.realms.update({ realm: 'master' }, { enabled: false }),
    (e) => e.response?.status === 400,
  );
});
