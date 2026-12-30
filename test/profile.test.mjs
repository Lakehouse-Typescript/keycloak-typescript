import { test } from 'node:test';
import { isoDate, localDate } from '../dist/account/profile-date.js';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { fixture, tenant, post } from './fixture.mjs';

const both = ['admin', 'user'];
const permissions = { view: both, edit: both };
const base = { username: 'alice', email: 'alice@example.org', firstName: 'A', lastName: 'B' };
const issuer = (baseUrl) => baseUrl + '/realms/teams';
const grant = (baseUrl, password) =>
  post(issuer(baseUrl) + '/protocol/openid-connect/token', {
    username: 'alice',
    password,
    grant_type: 'password',
    client_id: 'admin-cli',
    scope: 'openid',
  });

test('Profile upgrade preserves existing attributes for administrators and keeps new realms separate', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'profile-upgrade-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(directory, 'realm.sqlite') };
  const first = await fixture(null, { storage });
  const options = { storage, bootstrapAdmin: first.bootstrapAdmin };
  let alice;
  try {
    alice = await tenant(first.admin);
    const users = first.admin.users;
    await users.updateProfile({ ...(await users.getProfile()), unmanagedAttributePolicy: 'ENABLED' });
    await users.update({ id: alice.id }, { ...base, attributes: { archive: ['imported'] } });
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec('ALTER TABLE realms DROP COLUMN user_profile');
    assert.equal(db.prepare('DELETE FROM knex_migrations WHERE name=?').run('029-user-profile').changes, 1);
    for (const row of db.prepare('SELECT realm,data FROM realm_authentication').all()) {
      const state = JSON.parse(row.data);
      state.actions = state.actions.filter((a) => !['UPDATE_PROFILE', 'VERIFY_PROFILE'].includes(a.alias));
      db.prepare('UPDATE realm_authentication SET data=? WHERE realm=?').run(
        JSON.stringify(state),
        row.realm,
      );
    }
  } finally {
    db.close();
  }
  const second = await fixture(null, options);
  try {
    const { admin, baseUrl } = second;
    admin.setConfig({ realmName: 'teams' });
    const profile = await admin.users.getProfile();
    assert.equal(profile.unmanagedAttributePolicy, 'ADMIN_EDIT');
    assert.deepEqual(await admin.users.getUnmanagedAttributes({ id: alice.id }), { archive: ['imported'] });
    const actions = await admin.authenticationManagement.getRequiredActions();
    for (const name of ['UPDATE_PROFILE', 'VERIFY_PROFILE'])
      assert.equal(actions.filter((a) => a.alias === name && a.enabled).length, 1);
    const auth = await grant(baseUrl, alice.password);
    assert.equal(auth.status, 200);
    const account = await fetch(issuer(baseUrl) + '/account/', {
      headers: { authorization: 'Bearer ' + (await auth.json()).access_token, accept: 'application/json' },
    });
    assert.equal(account.status, 200);
    assert.equal((await account.json()).attributes.archive, undefined);
    await admin.users.updateProfile({
      ...profile,
      attributes: [...profile.attributes, { name: 'archive', permissions }],
    });
    await admin.realms.update({ realm: 'teams' }, { displayName: 'Team' });
    assert.equal((await admin.realms.findOne({ realm: 'teams' })).profile, undefined);
    admin.setConfig({ realmName: 'master' });
    await tenant(admin, 'another');
    assert.equal((await admin.users.getProfile()).unmanagedAttributePolicy, undefined);
  } finally {
    await second.server.close();
  }
  const { admin } = await fixture(t, options);
  admin.setConfig({ realmName: 'teams' });
  assert.equal((await admin.users.getProfile()).attributes.at(-1).name, 'archive');
  assert.deepEqual((await admin.users.findOne({ id: alice.id })).attributes.archive, ['imported']);
});

async function form(page) {
  assert.equal(page.status, 200);
  const cookie = page.headers
    .getSetCookie()
    .find((s) => /^AUTH_SESSION_ID=[^;]/.test(s))
    .split(';')[0];
  const html = await page.text();
  const action = html.match(/action="([^"]+)"/)[1];
  return { html, submit: (body) => post(action, body, { cookie }) };
}

test('Profile verification respects scopes, validation retries and changes to the original sign-in', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const alice = await tenant(admin);
  const redirect_uri = 'https://app.example/callback',
    client_id = 'profile';
  await admin.clients.create({
    clientId: client_id,
    redirectUris: [redirect_uri],
    standardFlowEnabled: true,
    optionalClientScopes: ['phone'],
  });
  const defaults = await admin.users.getProfile();
  const field = {
    name: 'region',
    displayName: 'Region <office>',
    permissions,
    selector: { scopes: ['phone'] },
    required: { roles: ['user'] },
    multivalued: true,
    validations: { options: { options: ['east', 'west'] } },
  };
  await admin.users.updateProfile({ ...defaults, attributes: [...defaults.attributes, field] });
  const url = issuer(baseUrl) + '/protocol/openid-connect/auth?';
  const start = (scope, options = {}, headers = {}) =>
    fetch(url + new URLSearchParams({ client_id, redirect_uri, response_type: 'code', scope, ...options }), {
      headers,
      redirect: 'manual',
    });
  const login = async (scope = 'openid phone') =>
    (await form(await start(scope))).submit({ username: 'alice', password: alice.password });
  const ordinary = await login('openid');
  assert.equal(ordinary.status, 302);
  const cookie = ordinary.headers
    .getSetCookie()
    .find((s) => s.startsWith('KEYCLOAK_IDENTITY='))
    .split(';')[0];
  const silent = await start('openid phone', { prompt: 'none' }, { cookie });
  assert.equal(new URL(silent.headers.get('location')).searchParams.get('error'), 'interaction_required');
  const original = await form(await login());
  assert.match(original.html, /Region &lt;office&gt;/);
  assert.match(original.html, /kc-update-profile-form/);
  const retry = await form(await original.submit({ ...base, region: 'north' }));
  assert.match(retry.html, /role="alert"/);
  assert.equal((await original.submit({ ...base, region: 'east' })).status, 400);
  assert.equal((await admin.users.findOne({ id: alice.id })).attributes.region, undefined);
  alice.password = randomUUID();
  await admin.users.resetPassword({
    id: alice.id,
    credential: { type: 'password', value: alice.password, temporary: false },
  });
  assert.equal((await retry.submit({ ...base, region: 'west' })).status, 400);
  const valid = await form(await login());
  const values = new URLSearchParams({ ...base, region: 'east' });
  values.append('region', 'west');
  assert.equal((await valid.submit(values)).status, 302);
  assert.deepEqual((await admin.users.findOne({ id: alice.id })).attributes.region, ['east', 'west']);
});

test('Reading a user profile and changing realm profile policy require different grants', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { id, password } = await tenant(admin);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const url = baseUrl + '/admin/realms/teams/users/profile';
  const config = await admin.users.getProfile();
  for (const name of ['query-users', 'view-users', 'manage-users', 'view-realm', 'manage-realm']) {
    const role = await admin.clients.findRole({ id: management.id, roleName: name });
    const link = { id, clientUniqueId: management.id, roles: [role] };
    await admin.users.addClientRoleMappings(link);
    const response = await grant(baseUrl, password);
    const headers = {
      authorization: 'Bearer ' + (await response.json()).access_token,
      'content-type': 'application/json',
    };
    assert.equal((await fetch(url, { headers })).status, 200, name);
    assert.equal((await fetch(url + '/metadata', { headers })).status, 200, name);
    assert.equal(
      (await fetch(url, { method: 'PUT', headers, body: JSON.stringify(config) })).status,
      name === 'manage-realm' ? 200 : 403,
      name,
    );
    await admin.users.delClientRoleMappings(link);
    assert.equal((await fetch(url, { headers })).status, 403, name);
  }
});

test('Disabling verification cancels pending forms while explicit profile updates stay available', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const alice = await tenant(admin);
  const redirect_uri = 'https://app.example/callback',
    client_id = 'profile';
  await admin.clients.create({
    clientId: client_id,
    redirectUris: [redirect_uri],
    standardFlowEnabled: true,
  });
  const defaults = await admin.users.getProfile();
  const field = { name: 'team', permissions, required: { roles: ['user'] } };
  await admin.users.updateProfile({ ...defaults, attributes: [...defaults.attributes, field] });
  const url = issuer(baseUrl) + '/protocol/openid-connect/auth?';
  const login = async (options) => {
    const page = await form(
      await fetch(
        url +
          new URLSearchParams({
            client_id,
            redirect_uri,
            response_type: 'code',
            scope: 'openid',
            ...options,
          }),
      ),
    );
    return page.submit({ username: 'alice', password: alice.password });
  };
  const pending = await form(await login());
  const alias = 'VERIFY_PROFILE';
  const action = await admin.authenticationManagement.getRequiredActionForAlias({ alias });
  await admin.authenticationManagement.updateRequiredAction({ alias }, { ...action, enabled: false });
  assert.equal((await pending.submit({ ...base, team: 'finance' })).status, 400);
  assert.equal((await admin.users.findOne({ id: alice.id })).attributes.team, undefined);
  assert.equal((await grant(baseUrl, alice.password)).status, 200);
  const explicit = await form(await login({ kc_action: 'UPDATE_PROFILE' }));
  const returned = await explicit.submit({ ...base, team: 'support' });
  assert.equal(returned.status, 302);
  const params = new URL(returned.headers.get('location')).searchParams;
  assert.equal(params.get('kc_action_status'), 'success');
  assert.deepEqual((await admin.users.findOne({ id: alice.id })).attributes.team, ['support']);
  await admin.authenticationManagement.updateRequiredAction({ alias }, action);
  assert.equal((await grant(baseUrl, alice.password)).status, 200);
});

test('Profile dates respect calendar boundaries, regional order and local digits', () => {
  for (const input of ['0000-02-29', '2000-02-29', '2024-12-31', '+10000-01-01'])
    assert.equal(isoDate(input), true, input);
  for (const input of [
    '1900-02-29',
    '2024-04-31',
    '2024-13-01',
    '2024-01-00',
    '2024-01-01T00:00Z',
    '-0000-01-01',
  ])
    assert.equal(isoDate(input), false, input);
  for (const locale of ['en-US', 'en-GB', 'de', 'fr', 'ar-EG', 'ja', 'zh-CN']) {
    const format = new Intl.DateTimeFormat(locale, {
      dateStyle: 'short',
      timeZone: 'UTC',
      calendar: 'gregory',
    });
    const date = format.format(Date.UTC(2024, 1, 29));
    assert.equal(localDate(date, locale), true, locale);
    assert.equal(localDate(date + '!', locale), false, locale);
  }
  assert.equal(localDate('29/02/24', 'en_GB'), true);
  assert.equal(localDate('29/02/24', 'en_US'), false);
  assert.equal(localDate('29.02.2100', 'de'), false);
});
