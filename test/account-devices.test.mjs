import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import Database from 'better-sqlite3';
import { fixture, tenant, post } from './fixture.mjs';
import { deviceActivityContract, desktop, mobile } from './account-devices-contract.mjs';
import { deviceInfo } from '../dist/account/device-activity.js';
const realm = 'teams';
async function login(app, password, header = desktop, scope = 'openid') {
  const result = await post(
    app.baseUrl + '/realms/teams/protocol/openid-connect/token',
    { username: 'alice', password, client_id: 'admin-cli', grant_type: 'password', scope },
    { 'user-agent': header },
  );
  assert.equal(result.status, 200);
  return result.json();
}
const api = (app, grant, path = '', method = 'GET') =>
  fetch(app.baseUrl + '/realms/teams/account/sessions' + path, {
    method,
    headers: { accept: 'application/json', authorization: 'Bearer ' + grant.access_token },
  });
test('Device and session views follow the Java account contract', async (t) => {
  const { admin } = await fixture(t);
  await deviceActivityContract(admin);
});
test('Device labels use a bounded user agent, Safari OS version compatibility and mobile detection', () => {
  assert.equal(deviceInfo(undefined), null);
  assert.equal(deviceInfo('x'.repeat(513)), null);
  assert.deepEqual(JSON.parse(deviceInfo('x'.repeat(512))), {
    os: 'Other',
    osVersion: 'Unknown',
    device: 'Other',
    browser: 'Other/Unknown',
    mobile: false,
  });
  assert.equal(JSON.parse(deviceInfo(mobile)).osVersion, '18.2');
  assert.equal(JSON.parse(deviceInfo(mobile.replace('18.2', '16.5'))).osVersion, '17.5.1');
  const tablet = JSON.parse(
    deviceInfo(
      'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36',
    ),
  );
  assert.deepEqual(
    [tablet.os, tablet.osVersion, tablet.mobile, tablet.browser],
    ['Android', '13', true, 'Chrome Mobile/130.0.0'],
  );
});
test('The account views enforce realm membership and live account roles for reads and sign-out', async (t) => {
  const app = await fixture(t);
  const { admin, baseUrl } = app;
  const { id, password } = await tenant(admin);
  const current = await login(app, password);
  const { password: other } = await tenant(admin, 'other');
  const cross = await post(baseUrl + '/realms/other/protocol/openid-connect/token', {
    grant_type: 'password',
    client_id: 'admin-cli',
    username: 'alice',
    password: other,
  });
  assert.equal((await api(app, await cross.json())).status, 401);
  admin.setConfig({ realmName: realm });
  const roles = await admin.users.listRealmRoleMappings({ id });
  await admin.users.delRealmRoleMappings({ id, roles });
  for (const suffix of ['', '/devices']) assert.equal((await api(app, current, suffix)).status, 401);
  const [account] = await admin.clients.find({ clientId: 'account' });
  const view = await admin.clients.findRole({ id: account.id, roleName: 'view-profile' });
  await admin.users.addClientRoleMappings({ id, clientUniqueId: account.id, roles: [view] });
  assert.equal((await api(app, current)).status, 200);
  assert.equal((await api(app, current, '/devices')).status, 200);
  assert.equal((await api(app, current, '', 'DELETE')).status, 403);
  assert.equal((await api(app, current, '/' + current.session_state, 'DELETE')).status, 403);
  assert.equal((await api(app, current)).status, 200);
});
test('The account session endpoints allow credentialed GET preflights for approved client origins', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  await tenant(admin);
  const origin = 'https://dashboard.example';
  await admin.clients.create({ clientId: 'dashboard', webOrigins: [origin] });
  for (const [suffix, methods] of [
    ['', 'GET, DELETE, OPTIONS'],
    ['/', 'GET, DELETE, OPTIONS'],
    ['/devices', 'GET, OPTIONS'],
    ['/devices/', 'GET, OPTIONS'],
    ['/' + randomUUID(), 'DELETE, OPTIONS'],
  ]) {
    const url = baseUrl + '/realms/teams/account/sessions' + suffix;
    const r = await fetch(url, {
      method: 'OPTIONS',
      headers: { origin, 'access-control-request-method': 'GET' },
    });
    assert.equal(r.status, 204);
    assert.equal(r.headers.get('access-control-allow-methods'), methods);
    assert.equal(r.headers.get('access-control-allow-origin'), origin);
    assert.equal(
      (await fetch(url, { method: 'OPTIONS', headers: { origin: 'https://other.example' } })).status,
      403,
    );
  }
});
test('Device details persist without the raw header and upgrades preserve sessions and custom names', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'activity-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'realm.sqlite') };
  const first = await fixture(null, { storage });
  const marker = randomUUID();
  let alice, grant;
  try {
    alice = await tenant(first.admin);
    grant = await login(first, alice.password, desktop + ' ' + marker);
    const [account] = await first.admin.clients.find({ clientId: 'account' });
    await first.admin.clients.update({ id: account.id }, { name: 'Profile pages' });
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    const info = db.prepare('select device_info from sessions where user_id=?').get(alice.id).device_info;
    assert.equal(JSON.parse(info).browser, 'Chrome/130.0.6723');
    assert.ok(!info.includes(marker));
    db.exec(
      "ALTER TABLE sessions DROP COLUMN device_info; DELETE FROM knex_migrations WHERE name='066-device-activity'; UPDATE entities SET data=json_remove(data,'$.name') WHERE kind='client' AND name='account-console'",
    );
  } finally {
    db.close();
  }
  const app = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  app.admin.setConfig({ realmName: realm });
  const name = async (clientId) => (await app.admin.clients.find({ clientId }))[0].name;
  assert.equal(await name('account'), 'Profile pages');
  assert.equal(await name('account-console'), '${client_account-console}');
  const next = await login(app, alice.password, mobile);
  const groups = await (await api(app, next, '/devices')).json();
  const prior = groups.find((g) => g.os === 'Other');
  assert.equal(prior.sessions[0].id, grant.session_state);
  assert.equal(prior.sessions[0].browser, undefined);
  assert.ok(groups.find((g) => g.os === 'iOS').current);
});
test('Browser and offline sessions share the application list without sharing the current flag', async (t) => {
  const { setup, success, redirect_uri } = await import('./session-fixture.mjs');
  const app = await setup(t);
  const { tokens, identity } = await app.login('one');
  const consent = await fetch(
    app.issuer +
      '/protocol/openid-connect/auth?' +
      new URLSearchParams({
        client_id: 'two',
        response_type: 'code',
        scope: 'openid offline_access',
        redirect_uri,
      }),
    { redirect: 'manual', headers: { cookie: identity } },
  );
  assert.equal(consent.status, 302);
  const code = new URL(consent.headers.get('location')).searchParams.get('code');
  assert.ok(code);
  const grant = await success(
    await app.token('two', { grant_type: 'authorization_code', code, redirect_uri }),
  );
  assert.equal(tokens.session_state, grant.session_state);
  for (const caller of [tokens, grant]) {
    const list = await (await api(app, caller)).json();
    assert.equal(list.length, 1);
    assert.deepEqual(list[0].clients.map((c) => c.clientId).sort(), ['one', 'two']);
    assert.equal(!!list[0].current, caller === tokens);
    const devices = await (await api(app, caller, '/devices')).json();
    assert.equal(devices.length, 1);
    const sessions = devices[0].sessions;
    assert.equal(sessions.length, 2);
    assert.equal(sessions.filter((s) => s.current).length, 1);
    assert.equal(sessions.find((s) => s.current).clients.length, caller === grant ? 1 : 2);
  }
});
