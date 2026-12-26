import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { decodeJwt } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';

const realm = 'teams',
  alias = 'UPDATE_PASSWORD',
  action = { kc_action: alias };
const redirect_uri = 'https://app.example/finish';
const cancel = { 'cancel-aia': 'true' };
const params = (response) => new URL(response.headers.get('location')).searchParams;
async function setup(t, options = {}) {
  const app = await fixture(t, options);
  const { admin, baseUrl } = app;
  const { id, password } = await tenant(admin);
  const client_id = 'portal',
    client_secret = randomUUID();
  await admin.clients.create({ clientId: client_id, secret: client_secret, redirectUris: [redirect_uri] });
  const root = baseUrl + '/realms/teams/protocol/openid-connect/';
  async function begin(identity = '', fields = {}) {
    const query = new URLSearchParams({
      client_id,
      redirect_uri,
      scope: 'openid profile',
      response_type: 'code',
      ...fields,
    });
    return fetch(root + 'auth?' + query, { redirect: 'manual', headers: { cookie: identity } });
  }
  async function login(value = password) {
    const done = await submit(await begin(), { username: 'alice', password: value });
    assert.equal(done.status, 302);
    return { identity: cookie(done), done };
  }
  async function redeem(done) {
    assert.equal(done.status, 302);
    const code = params(done).get('code');
    assert.ok(code);
    const res = await post(root + 'token', {
      client_id,
      client_secret,
      grant_type: 'authorization_code',
      redirect_uri,
      code,
    });
    assert.equal(res.status, 200);
    return res.json();
  }
  async function refresh(refresh_token) {
    const response = await post(root + 'token', {
      client_id,
      client_secret,
      grant_type: 'refresh_token',
      refresh_token,
    });
    assert.equal(response.status, 200);
    return response.json();
  }
  const age = (seconds) =>
    admin.authenticationManagement.updateRequiredActionConfig(
      { alias },
      { config: { max_auth_age: String(seconds) } },
    );
  return { ...app, id, password, begin, login, redeem, refresh, age };
}
async function has(page, field) {
  assert.equal(page.status, 200);
  assert.ok((await page.clone().text()).includes('id="' + field + '"'), field);
}

test('SSO preserves authentication time across grants, refresh and browser action cancellation', async (t) => {
  const { begin, login, redeem, refresh } = await setup(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { identity, done } = await login();
  const initial = decodeJwt((await redeem(done)).id_token);
  assert.equal(initial.auth_time, Math.floor(Date.now() / 1000));
  t.mock.timers.tick(290000);
  const second = await begin(identity, { prompt: 'none' });
  const grant = await redeem(second);
  for (const jwt of [grant.access_token, grant.id_token])
    assert.equal(decodeJwt(jwt).auth_time, initial.auth_time);
  assert.equal(
    params(await begin(identity, { ...action, prompt: 'none' })).get('error'),
    'interaction_required',
  );
  const update = await begin(identity, action);
  await has(update, 'password-new');
  const cancelled = await submit(update, cancel, identity);
  assert.equal(params(cancelled).get('kc_action_status'), 'cancelled');
  assert.equal(decodeJwt((await redeem(cancelled)).id_token).auth_time, initial.auth_time);
  t.mock.timers.tick(10000);
  await has(await begin(identity, action), 'password-new');
  t.mock.timers.tick(1000);
  await has(await begin(identity, action), 'password');
  assert.equal(params(await begin(identity, { ...action, prompt: 'none' })).get('error'), 'login_required');
  assert.ok(params(await begin(identity, { prompt: 'none' })).has('code'));
  const renewed = await refresh(grant.refresh_token);
  assert.equal(decodeJwt(renewed.id_token).auth_time, initial.auth_time);
  assert.equal(decodeJwt(renewed.access_token).auth_time, initial.auth_time);
});
test('explicit limits, password policy overrides and action configuration apply independently', async (t) => {
  const { admin, begin, login, age } = await setup(t);
  const api = admin.authenticationManagement;
  const { identity } = await login();
  for (const fields of [
    { max_age: '0' },
    { prompt: 'login' },
    { ...action, max_age: '0' },
    { ...action, prompt: 'login' },
  ])
    await has(await begin(identity, fields), 'password');
  await age(0);
  await has(await begin(identity, action), 'password');
  await has(await begin(identity, { kc_action: 'CONFIGURE_TOTP' }), 'saveTOTPBtn');
  await admin.realms.update({ realm }, { passwordPolicy: 'length(12) and maxAuthAge(7200)' });
  await has(await begin(identity, action), 'password-new');
  await admin.realms.update({ realm }, { passwordPolicy: 'maxAuthAge(0)' });
  await age(300);
  await has(await begin(identity, action), 'password');
  await admin.realms.update({ realm }, { passwordPolicy: '' });
  await api.removeRequiredActionConfig({ alias });
  await has(await begin(identity, action), 'password-new');
  for (const value of ['-1', '1.5', 'Infinity', '2147483648']) {
    assert.equal(params(await begin(identity, { max_age: value })).get('error'), 'invalid_request');
    await assert.rejects(age(value), (e) => e.response?.status === 400);
  }
  const original = await api.getRequiredActionForAlias({ alias });
  await assert.rejects(
    api.updateRequiredAction({ alias }, { ...original, config: { max_auth_age: '-1' } }),
    (e) => e.response.status === 400,
  );
  await assert.rejects(
    admin.realms.create({
      realm: 'bad-age',
      enabled: true,
      requiredActions: [{ alias, config: { max_auth_age: '1e3' } }],
    }),
    (e) => e.response.status === 400,
  );
});
test('a pending application form requires a current session and respects a tightened authentication policy', async (t) => {
  const { admin, begin, login, age, id } = await setup(t);
  const { identity } = await login();
  const next = randomUUID(),
    fields = { 'password-new': next, 'password-confirm': next };
  const pending = await begin(identity, action);
  await age(0);
  assert.equal((await submit(pending, fields, identity)).status, 400);
  await age(300);
  const profile = await begin(identity, { kc_action: 'UPDATE_PROFILE' });
  await has(profile, 'kc-update-profile-form');
  await admin.users.logout({ id });
  assert.equal(
    (await submit(profile, { firstName: 'Changed', lastName: 'Test', email: 'alice@example.org' }, identity))
      .status,
    400,
  );
  assert.equal((await admin.users.findOne({ id })).firstName, 'A');
  await login();
});
test('password changes retain the current browser and let users explicitly end other sessions', async (t) => {
  const { id, admin, login, begin, redeem } = await setup(t);
  const { identity } = await login();
  const other = await login();
  const silent = { prompt: 'none' };
  for (const logout of [false, true]) {
    const page = await begin(identity, action);
    const next = randomUUID();
    const completed = await submit(
      page,
      { 'password-new': next, 'password-confirm': next, ...(logout ? { 'logout-sessions': 'on' } : {}) },
      identity,
    );
    assert.equal(params(completed).get('kc_action_status'), 'success');
    await redeem(completed);
    assert.ok(params(await begin(identity, silent)).has('code'));
    const second = params(await begin(other.identity, silent));
    if (logout) assert.equal(second.get('error'), 'login_required');
    else assert.ok(second.has('code'));
    await login(next);
  }
  await admin.users.update({ id }, { requiredActions: [alias] });
  await has(await begin(identity, action), 'password');
});
test('a required password change stays mandatory even when the application requests it', async (t) => {
  const { admin, id, password, begin } = await setup(t);
  await admin.users.update({ id }, { requiredActions: [alias] });
  const page = await submit(await begin('', action), { username: 'alice', password });
  await has(page, 'password-new');
  assert.ok(!(await page.clone().text()).includes('cancel-aia'));
  assert.equal((await submit(page, cancel)).status, 400);
  assert.ok((await admin.users.findOne({ id })).requiredActions.includes(alias));
});
test('upgraded sessions preserve SSO and require a fresh sign-in for actions until authentication time is known', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'action-age-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'db.sqlite') };
  const first = await setup(null, { storage });
  let identity;
  try {
    identity = (await first.login()).identity;
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      "ALTER TABLE sessions DROP COLUMN auth_time; DELETE FROM knex_migrations WHERE name='039-session-authentication'",
    );
  } finally {
    db.close();
  }
  await fixture(t, {
    storage,
    bootstrapAdmin: first.bootstrapAdmin,
    port: Number(new URL(first.baseUrl).port),
  });
  assert.ok(params(await first.begin(identity, { prompt: 'none' })).has('code'));
  await has(await first.begin(identity, action), 'password');
  const fresh = await first.login();
  await has(await first.begin(fresh.identity, action), 'password-new');
});

test('a short action limit expires an open form independently of the SSO session', async (t) => {
  const { age, login, begin } = await setup(t);
  await age(15);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { identity } = await login();
  const form = await begin(identity, action);
  await has(form, 'password-new');
  t.mock.timers.tick(16000);
  assert.equal((await submit(form, cancel, identity)).status, 400);
  await has(await begin(identity, action), 'password');
  assert.ok(params(await begin(identity, { prompt: 'none' })).has('code'));
});
test('an application can request recovery setup or profile edits during recent SSO', async (t) => {
  const { login, begin, admin, id } = await setup(t);
  const { identity } = await login();
  const backup = await begin(identity, { kc_action: 'CONFIGURE_RECOVERY_AUTHN_CODES' });
  await has(backup, 'saveRecoveryAuthnCodesBtn');
  assert.equal(params(await submit(backup, cancel, identity)).get('kc_action_status'), 'cancelled');
  assert.deepEqual(
    (await admin.users.getCredentials({ id })).map((c) => c.type),
    ['password'],
  );
  const profile = await begin(identity, { kc_action: 'UPDATE_PROFILE' });
  const changed = await submit(
    profile,
    { firstName: 'Alicia', lastName: 'B', email: 'alice@example.org' },
    identity,
  );
  assert.equal(params(changed).get('kc_action_status'), 'success');
  assert.equal((await admin.users.findOne({ id })).firstName, 'Alicia');
});
