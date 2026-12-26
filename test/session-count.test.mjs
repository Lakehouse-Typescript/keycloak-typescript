import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { fixture, post } from './fixture.mjs';
import { submit } from './forms.mjs';
import { bindLimit, limits, evict, deny, provider } from './session-count.mjs';
import { deviceClient, pendingDevice } from './device.mjs';
import { reviewFixture } from './broker-review-contract.mjs';
import { postFlow } from './post-broker-contract.mjs';

import { realm, redirect_uri, setup, success } from './session-fixture.mjs';
test('concurrent sign-ins compete for one slot and denial does not retire the successful session', async (t) => {
  const { admin, id, grant, sessions, direct, token } = await setup(t);
  const change = await direct(limits(1, 0));
  const results = await Promise.all([grant(), grant('two'), grant()]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 403, 403]);
  const [active] = await sessions();
  assert.equal(active.userId, id);
  for (const r of results.filter((r) => r.status === 403))
    assert.ok((await r.text()).includes('There are too many sessions'));
  await change(limits(1, 0, deny, 'Check with <support>'));
  const refusal = await grant();
  assert.equal(refusal.status, 403);
  assert.ok((await refusal.text()).includes('Check with &lt;support&gt;'));
  const password = randomUUID();
  await admin.users.create({
    username: 'bob',
    enabled: true,
    email: 'bob@example.org',
    emailVerified: true,
    firstName: 'B',
    lastName: 'C',
    credentials: [{ type: 'password', value: password, temporary: false }],
  });
  assert.equal((await token('one', { grant_type: 'password', username: 'bob', password })).status, 200);
  assert.equal((await token('one', { grant_type: 'client_credentials' })).status, 200);
  assert.deepEqual(
    (await sessions()).map((s) => s.id),
    [active.id],
  );
  await change(limits(0, -2));
  assert.equal((await grant()).status, 200);
});
test('eviction orders sign-ins by last activity, counts a client first and preserves offline grants', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { grant, refresh, direct, sessions } = await setup(t);
  const offline = await success(await grant('one', 'openid offline_access'));
  const change = await direct(limits(2, 0, evict));
  const first = await success(await grant());
  t.mock.timers.tick(2000);
  const second = await success(await grant('two'));
  t.mock.timers.tick(2000);
  const renewed = await success(await refresh('one', first));
  t.mock.timers.tick(2000);
  const third = await success(await grant('two'));
  assert.equal((await refresh('two', second)).status, 400);
  assert.deepEqual(
    new Set((await sessions()).map((s) => s.id)),
    new Set([renewed.session_state, third.session_state]),
  );
  await change(limits(2, 1, evict));
  await success(await grant('two'));
  assert.equal((await refresh('two', third)).status, 400);
  assert.equal((await refresh('one', renewed)).status, 200);
  assert.equal((await refresh('one', offline)).status, 200);
});
test('a timed out sign-in frees a slot before the periodic cleanup runs', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { admin, grant, direct, sessions } = await setup(t);
  await admin.realms.update({ realm }, { ssoSessionIdleTimeout: 30 });
  await direct(limits(1, 0));
  await success(await grant());
  t.mock.timers.tick(30000);
  const next = await success(await grant());
  assert.deepEqual(
    (await sessions()).map((s) => s.id),
    [next.session_state],
  );
});
test('one browser appears once across client pages, account devices, stats and sign-out', async (t) => {
  const { admin, clients, issuer, login, refresh, sessions } = await setup(t);
  const one = await login('one');
  const two = await login('two', one.identity);
  const again = await login('one', one.identity);
  const [shared] = await sessions();
  assert.equal(shared.id, one.tokens.session_state);
  assert.deepEqual(Object.values(shared.clients).sort(), ['one', 'two']);
  assert.equal((await admin.clients.getSessionCount({ id: clients.one })).count, 1);
  assert.equal((await admin.clients.listSessions({ id: clients.one, first: 1, max: 1 })).length, 0);
  const stats = await admin.realms.getClientSessionStats({ realm });
  assert.equal(stats.find((c) => c.id === clients.one).active, '1');
  const api = (path, method = 'GET') =>
    fetch(issuer + '/account/sessions/' + path, {
      method,
      headers: { authorization: 'Bearer ' + two.tokens.access_token, accept: 'application/json' },
    });
  const devices = await (await api('devices')).json();
  assert.equal(devices.length, 1);
  assert.ok(devices[0].current);
  const [device] = devices[0].sessions;
  assert.equal(device.id, shared.id);
  assert.deepEqual(device.clients.map((c) => c.clientId).sort(), ['one', 'two']);
  assert.equal((await api(device.id, 'DELETE')).status, 204);
  assert.equal((await refresh('two', two.tokens)).status, 400);
  assert.equal((await refresh('one', again.tokens)).status, 400);
  assert.deepEqual(await sessions(), []);
});
test('upgrade joins legacy browser rows and preserves independent grants and flow settings', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'session-count-'));
  t.after(() => rm(dir, { force: true, recursive: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'db.sqlite') };
  const before = await setup(null, { storage });
  const { bootstrapAdmin, id } = before;
  try {
    await before.direct(limits(2, 0));
    const first = await before.login('one');
    await before.login('two', first.identity);
    await success(await before.grant());
  } finally {
    await before.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      "DROP INDEX sessions_sign_in_index; ALTER TABLE sessions DROP COLUMN sign_in; DELETE FROM knex_migrations WHERE name='041-session-groups'",
    );
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(before.baseUrl).port) });
  admin.setConfig({ realmName: realm });
  const rows = await admin.users.listSessions({ id });
  assert.deepEqual(rows.map((s) => Object.keys(s.clients).length).sort(), [1, 2]);
  assert.equal((await before.grant()).status, 403);
  const shared = rows.find((s) => Object.keys(s.clients).length === 2);
  await admin.realms.deleteSession({ realm, session: shared.id, isOffline: false });
  assert.equal((await admin.users.listSessions({ id })).length, 1);
  await success(await before.grant());
});
test('external sign-ins enforce a provider post-login limit for each linked user', async (t) => {
  const { admin, provider: source, begin, find } = await reviewFixture(t);
  const { id } = await postFlow(admin, source, 'School sessions', provider);
  await admin.authenticationManagement.createConfig({ id, alias: 'School limit', config: limits(1, 0) });
  assert.equal((await begin()).status, 302);
  const second = await begin();
  assert.equal(second.status, 403);
  assert.ok((await second.text()).includes('There are too many sessions'));
  assert.equal((await begin('sky')).status, 302);
  assert.equal((await admin.users.listSessions({ id: (await find('alice')).id })).length, 1);
});

test('a forced password prompt binds the existing sign-in only to the same account', async (t) => {
  const { admin, issuer, login, sessions, password } = await setup(t);
  await bindLimit(admin, realm, 'browser', limits(1, 0));
  const other = randomUUID();
  const bob = await admin.users.create({
    username: 'bob',
    firstName: 'B',
    lastName: 'C',
    email: 'bob@example.org',
    emailVerified: true,
    enabled: true,
    credentials: [{ type: 'password', value: other, temporary: false }],
  });
  const first = await login('one');
  const start = async (username, value) => {
    const page = await fetch(
      issuer +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({
          client_id: 'one',
          redirect_uri,
          response_type: 'code',
          scope: 'openid',
          prompt: 'login',
        }),
      { headers: { cookie: first.identity }, redirect: 'manual' },
    );
    return submit(page, { username, password: value }, first.identity);
  };
  assert.equal((await start('alice', password)).status, 302);
  assert.equal((await start('bob', other)).status, 302);
  assert.deepEqual(
    (await sessions()).map((s) => s.id),
    [first.tokens.session_state],
  );
  const [separate] = await admin.users.listSessions({ id: bob.id });
  assert.notEqual(separate.id, first.tokens.session_state);
  await admin.realms.deleteSession({ realm, session: separate.id, isOffline: false });
  assert.equal((await sessions()).length, 1);
});

test('device authorization checks availability before approval and again at token issuance', async (t) => {
  const { admin, issuer, password, grant, sessions } = await setup(t);
  await bindLimit(admin, realm, 'browser', limits(1, 0));
  const client = await deviceClient(admin, issuer);
  const open = async (pending) =>
    submit(await fetch(pending.verification_uri_complete), { username: 'alice', password });
  const pending = await pendingDevice(client);
  const approved = await submit(await open(pending), { decision: 'approve' });
  assert.equal(approved.status, 200);
  await success(await grant());
  assert.equal((await open(await pendingDevice(client))).status, 403);
  await new Promise((resolve) => setTimeout(resolve, 1100));
  const failed = await post(issuer + '/protocol/openid-connect/token', {
    client_id: 'terminal-device',
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    device_code: pending.device_code,
  });
  assert.equal((await failed.json()).error, 'access_denied');
  assert.equal((await sessions()).length, 1);
});

test('realm transfer rebinds each session limiter and keeps overrides local to the new realm', async (t) => {
  const { admin, grant, direct, baseUrl } = await setup(t);
  const config = limits(1, 0, deny, 'Try another time');
  await direct(config);
  await bindLimit(admin, realm, 'browser', limits(3, 1, evict));
  const snapshot = await admin.realms.export({ realm, exportClients: false, exportGroupsAndRoles: false });
  const api = admin.authenticationManagement;
  const limiter = async (flow) =>
    (await api.getExecutions({ flow })).find((row) => row.providerId === provider);
  const original = await limiter(snapshot.directGrantFlow);
  const copy = 'limited-copy';
  await admin.realms.create({ ...snapshot, realm: copy, enabled: true });
  admin.setConfig({ realmName: copy });
  const step = await limiter(snapshot.directGrantFlow);
  assert.notEqual(step.authenticationConfig, original.authenticationConfig);
  assert.deepEqual((await api.getConfig({ id: step.authenticationConfig })).config, config);
  const browser = await limiter(snapshot.browserFlow);
  assert.deepEqual((await api.getConfig({ id: browser.authenticationConfig })).config, limits(3, 1, evict));
  const password = randomUUID();
  await admin.users.create({
    username: 'alice',
    firstName: 'A',
    lastName: 'B',
    email: 'alice@example.org',
    emailVerified: true,
    enabled: true,
    credentials: [{ type: 'password', value: password, temporary: false }],
  });
  const login = () =>
    post(baseUrl + '/realms/' + copy + '/protocol/openid-connect/token', {
      username: 'alice',
      password,
      grant_type: 'password',
      client_id: 'admin-cli',
    });
  await success(await login());
  assert.equal((await login()).status, 403);
  await api.updateExecution({ flow: snapshot.directGrantFlow }, { ...step, requirement: 'DISABLED' });
  await success(await login());
  await success(await grant());
  assert.equal((await grant()).status, 403);
});
