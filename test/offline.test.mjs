import Admin from '@keycloak/keycloak-admin-client';
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import Database from 'better-sqlite3';
import { authenticateMaster, fixture, tenant, post } from './fixture.mjs';
import { offlineClient } from './offline-contract.mjs';

const realm = 'teams';
async function setup(t, options) {
  const local = await fixture(t, options);
  const alice = await tenant(local.admin);
  const app = await offlineClient(local.admin, local.baseUrl, realm, alice);
  return { ...local, ...app, alice };
}

test('Offline renewals extend the idle deadline up to the absolute maximum and leave browser sessions separate', async (t) => {
  const { admin, id, login, refresh, info } = await setup(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  await admin.realms.update(
    { realm },
    {
      offlineSessionIdleTimeout: 30,
      offlineSessionMaxLifespanEnabled: true,
      offlineSessionMaxLifespan: 75,
      ssoSessionIdleTimeout: 10,
      ssoSessionMaxLifespan: 20,
    },
  );
  const first = await login(),
    idle = await login(),
    online = await login('openid');
  assert.equal(first.refresh_expires_in, 30);
  assert.equal(first.expires_in, 75);
  t.mock.timers.tick(25000);
  assert.equal(await info(online), 401);
  const second = await refresh(first);
  assert.equal(second.refresh_expires_in, 30);
  t.mock.timers.tick(25000);
  assert.equal((await refresh(idle, 400)).error, 'invalid_grant');
  const third = await refresh(second);
  assert.equal(third.refresh_expires_in, 25);
  assert.equal(third.expires_in, 25);
  const [row] = await admin.clients.listOfflineSessions({ id });
  assert.equal(row.lastAccess - row.start, 50000);
  t.mock.timers.tick(25000);
  assert.equal((await refresh(third, 400)).error, 'invalid_grant');
  assert.equal((await admin.clients.getOfflineSessionCount({ id })).count, 0);
});

test('Concurrent offline renewal uses the realm rotation limit and refresh tokens stay bound to the original client', async (t) => {
  const { admin, form, login, refresh, issuer, info } = await setup(t);
  await admin.realms.update({ realm }, { revokeRefreshToken: true, refreshTokenMaxReuse: 0 });
  const original = await login();
  const client_id = 'other',
    client_secret = randomUUID();
  await admin.clients.create({ clientId: client_id, secret: client_secret });
  const another = (fields) =>
    post(issuer + '/protocol/openid-connect/token' + (fields.token ? '/introspect' : ''), {
      client_id,
      client_secret,
      ...fields,
    });
  const fields = { grant_type: 'refresh_token', refresh_token: original.refresh_token };
  assert.equal((await another(fields)).status, 400);
  assert.equal((await (await another({ token: original.refresh_token })).json()).active, false);
  const results = await Promise.all([form('token', fields), form('token', fields)]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 400]);
  const current = await results.find((r) => r.ok).json();
  assert.equal(decodeJwt(current.refresh_token).typ, 'Offline');
  assert.equal((await refresh(original, 400)).error, 'invalid_grant');
  assert.equal(
    (await (await form('token/introspect', { token: original.refresh_token })).json()).active,
    false,
  );
  assert.equal((await form('logout', { refresh_token: current.refresh_token })).status, 400);
  const active = await refresh(await login());
  assert.equal(await info(active), 200);
  assert.equal((await form('logout', { refresh_token: active.refresh_token })).status, 204);
  assert.equal(await info(active), 401);
  assert.equal(await info(current), 401);
  assert.equal((await refresh(current, 400)).error, 'invalid_grant');
});

test('Role and scope changes are checked before issuing or renewing an offline grant', async (t) => {
  const { admin, id, login, refresh } = await setup(t);
  const granted = await login();
  await admin.roles.delByName({ name: 'offline_access' });
  assert.equal((await refresh(granted, 400)).error, 'not_allowed');
  assert.equal((await login('openid offline_access', 400)).error, 'not_allowed');
  assert.equal((await admin.clients.getOfflineSessionCount({ id })).count, 1);
  assert.equal((await admin.clients.getSessionCount({ id })).count, 0);
  const scope = (await admin.clients.listOptionalClientScopes({ id })).find(
    (s) => s.name === 'offline_access',
  );
  await admin.clientScopes.del({ id: scope.id });
  assert.equal((await admin.clients.getOfflineSessionCount({ id })).count, 0);
  assert.equal((await refresh(granted, 400)).error, 'invalid_grant');
});

test('Account management distinguishes offline-only access and revokes it independently', async (t) => {
  const { admin, alice, issuer, id, clientId, login, refresh, info } = await setup(t);
  const offline = await login();
  const a = await post(issuer + '/protocol/openid-connect/token', {
    client_id: 'admin-cli',
    username: 'alice',
    password: alice.password,
    grant_type: 'password',
  });
  const headers = { authorization: 'Bearer ' + (await a.json()).access_token, accept: 'application/json' };
  const api = (path, method = 'GET') => fetch(issuer + '/account/' + path, { headers, method });
  const app = async () => (await (await api('applications')).json()).find((c) => c.clientId === clientId);
  assert.equal((await app()).offlineAccess, true);
  assert.equal((await app()).inUse, false);
  const devices = await (await api('sessions/devices')).json();
  assert.ok(devices.some((d) => d.sessions.some((s) => s.id === offline.session_state && !s.current)));
  const active = await login('openid');
  assert.equal((await app()).inUse, true);
  assert.equal((await api('applications/sync/consent', 'DELETE')).status, 204);
  assert.equal((await app()).offlineAccess, false);
  assert.equal(await info(active), 200);
  assert.equal((await refresh(offline, 400)).error, 'invalid_grant');
  await login();
  assert.equal((await api('applications/sync/sessions', 'DELETE')).status, 204);
  assert.equal((await admin.clients.getOfflineSessionCount({ id })).count, 0);
  assert.equal(await app(), undefined);
});

test('A persistent offline grant survives a server restart and expires independently of SSO', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'offline-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'auth.sqlite') };
  const first = await setup(null, { storage });
  let grant;
  try {
    await first.admin.realms.update({ realm }, { ssoSessionIdleTimeout: 15, ssoSessionMaxLifespan: 30 });
    grant = await first.login();
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename, { readonly: true });
  try {
    const row = db.prepare('select * from sessions where id=?').get(grant.session_state);
    assert.equal(row.sso, null);
    assert.ok(row.offline_scope_id);
    assert.equal(row.refresh, createHash('sha256').update(grant.refresh_token).digest('base64url'));
    assert.ok(!JSON.stringify(row).includes(grant.refresh_token));
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, {
    storage,
    bootstrapAdmin: first.bootstrapAdmin,
    port: Number(new URL(first.baseUrl).port),
  });
  admin.setConfig({ realmName: realm });
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 60000 });
  const renewed = await first.refresh(grant);
  assert.equal(renewed.session_state, grant.session_state);
  assert.equal(await first.info(renewed), 200);
  assert.equal((await admin.clients.getOfflineSessionCount({ id: first.id })).count, 1);
});

test('Reduced realm and client limits update published session counts without reviving old grants', async (t) => {
  const { admin, id, login, refresh } = await setup(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const count = async () => (await admin.clients.getOfflineSessionCount({ id })).count;
  const first = await login();
  t.mock.timers.tick(20000);
  await admin.realms.update({ realm }, { offlineSessionIdleTimeout: 10 });
  assert.equal(await count(), 0);
  await admin.realms.update(
    { realm },
    { offlineSessionIdleTimeout: 300, offlineSessionMaxLifespanEnabled: true },
  );
  assert.equal((await refresh(first, 400)).error, 'invalid_grant');
  const second = await login();
  t.mock.timers.tick(20000);
  await admin.clients.update({ id }, { attributes: { 'client.offline.session.max.lifespan': '15' } });
  assert.equal(await count(), 0);
  assert.equal((await refresh(second, 400)).error, 'invalid_grant');
});

test('Session details require user visibility and session deletion requires user management', async (t) => {
  const { admin, id, alice, login, baseUrl } = await setup(t);
  const grant = await login();
  const actor = new Admin({ baseUrl, realmName: realm });
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const remove = () => actor.realms.deleteSession({ realm, session: grant.session_state, isOffline: true });
  for (const roleName of ['view-realm', 'view-clients', 'view-users', 'manage-users']) {
    const role = await admin.clients.findRole({ id: management.id, roleName });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: management.id, roles: [role] });
    await actor.auth({
      username: 'alice',
      password: alice.password,
      clientId: 'admin-cli',
      grantType: 'password',
    });
    const stats = await actor.realms.getClientSessionStats({ realm });
    if (roleName === 'view-realm') assert.deepEqual(stats, []);
    else {
      assert.equal(stats.find((row) => row.id === id).offline, '1');
      assert.equal((await actor.clients.getOfflineSessionCount({ id })).count, 1);
      assert.equal(
        (await actor.clients.listOfflineSessions({ id })).length,
        roleName === 'view-clients' ? 0 : 1,
      );
    }
    if (roleName === 'manage-users') await remove();
    else await assert.rejects(remove, (e) => e.response?.status === 403);
  }
  assert.equal((await admin.clients.getOfflineSessionCount({ id })).count, 0);
});

test('The session upgrade retains online grants and makes offline access optional for new clients', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'upgrade-sessions-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'identity.sqlite') };
  const first = await setup(null, { storage });
  let issued;
  try {
    issued = await first.login('openid');
    const scope = (await first.admin.clientScopes.find()).find((s) => s.name === 'offline_access');
    await first.admin.clientScopes.del({ id: scope.id });
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      'DROP INDEX sessions_client_status; DROP INDEX sessions_user_status; ALTER TABLE sessions DROP COLUMN last_access; ALTER TABLE sessions DROP COLUMN offline_scope_id; ALTER TABLE sessions DROP COLUMN ip_address; ALTER TABLE sessions DROP COLUMN notes',
    );
    assert.equal(db.prepare('delete from knex_migrations where name=?').run('036-session-notes').changes, 1);
    assert.equal(
      db.prepare('delete from knex_migrations where name=?').run('027-offline-sessions').changes,
      1,
    );
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, {
    storage,
    bootstrapAdmin: first.bootstrapAdmin,
    port: Number(new URL(first.baseUrl).port),
  });
  admin.setConfig({ realmName: realm });
  const current = await first.refresh(issued);
  assert.equal(current.session_state, issued.session_state);
  assert.equal(decodeJwt(current.refresh_token).typ, 'Refresh');
  const assigned = async (id) =>
    (await admin.clients.listOptionalClientScopes({ id })).find((s) => s.name === 'offline_access');
  assert.equal(await assigned(first.id), undefined);
  const created = await admin.clients.create({ clientId: 'new-client' });
  const off = await assigned(created.id);
  assert.ok(off);
  assert.equal((await first.login('openid offline_access', 400)).error, 'invalid_scope');
  await admin.clients.addOptionalClientScope({ id: first.id, clientScopeId: off.id });
  assert.equal(decodeJwt((await first.login()).refresh_token).typ, 'Offline');
});

test('Administrative browser checks renew at the issuing realm after switching to a tenant', async (t) => {
  const { baseUrl, bootstrapAdmin } = await fixture(t);
  const admin = new Admin({ baseUrl, realmName: 'master' });
  await authenticateMaster(admin, { ...bootstrapAdmin, clientId: 'admin-cli', grantType: 'password' });
  const alice = await tenant(admin, realm);
  const initial = decodeJwt(await admin.getAccessToken());
  t.mock.timers.enable({ apis: ['Date'], now: (initial.exp + 1) * 1000 });
  const found = await admin.users.findOne({ id: alice.id });
  assert.equal(found.username, 'alice');
  const current = decodeJwt(await admin.getAccessToken());
  assert.equal(current.iss, baseUrl + '/realms/master');
  assert.equal(current.sid, initial.sid);
  assert.ok(current.exp > initial.exp);
});
