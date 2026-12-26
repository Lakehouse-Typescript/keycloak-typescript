import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { fixture, tenant, post } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';

const alias = 'delete_account',
  realm = 'teams',
  clientId = 'portal',
  redirectUri = 'https://portal.example.org/done';
const request = { kc_action: alias },
  confirm = { confirm: 'true' },
  cancel = { 'cancel-aia': 'true' };
const html = (page) => page.clone().text();
const params = (page) => new URL(page.headers.get('location')).searchParams;
async function storageFor(t) {
  const dir = await mkdtemp(join(tmpdir(), 'delete-test-'));
  t.after(() => rm(dir, { force: true, recursive: true }));
  return { type: 'sqlite', filename: join(dir, 'realm.sqlite') };
}
async function setup(t, settings = {}) {
  const mail = [];
  const { admin, baseUrl } = await fixture(t, {
    sendEmail: (m) => {
      mail.push(m);
    },
    ...settings,
  });
  const { id, password } = await tenant(admin);
  await admin.realms.update({ realm }, { eventsEnabled: true });
  await admin.clients.create({ clientId, redirectUris: [redirectUri] });
  const api = admin.authenticationManagement;
  const action = await api.getRequiredActionForAlias({ alias });
  const enable = (enabled = true) => api.updateRequiredAction({ alias }, { ...action, enabled });
  const [account] = await admin.clients.find({ clientId: 'account' });
  const role = await admin.clients.findRole({ id: account.id, roleName: 'delete-account' });
  const mapping = { id, clientUniqueId: account.id, roles: [role] };
  const grant = () => admin.users.addClientRoleMappings(mapping);
  const issuer = baseUrl + '/realms/' + realm;
  const start = (q = request, prior = '') =>
    fetch(
      issuer +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: 'code',
          scope: 'openid',
          state: 'check',
          ...q,
        }),
      { headers: { cookie: prior }, redirect: 'manual' },
    );
  const login = async (q = request) => submit(await start(q), { username: 'alice', password });
  const read = () => admin.users.findOne({ id });
  return { admin, api, id, action, enable, mapping, grant, start, login, read, mail };
}

test('Account deletion is opt-in, always reauthenticates and requires its own account role', async (t) => {
  const { admin, api, action, enable, start, login, grant, read } = await setup(t);
  assert.deepEqual(
    [action.providerId, action.enabled, action.defaultAction, action.priority],
    [alias, false, false, 60],
  );
  assert.equal(params(await start()).get('error'), 'invalid_request');
  await assert.rejects(api.getRequiredActionConfigDescription({ alias }), (e) => e.response?.status === 404);
  await assert.rejects(api.getRequiredActionConfig({ alias }), (e) => e.response?.status === 400);
  await enable();
  const denied = await login();
  assert.equal(denied.status, 403);
  assert.doesNotMatch(await html(denied), /id="kc-deleteaccount-form"/);
  await grant();
  const session = cookie(await login({}));
  await api.updateRequiredAction({ alias }, { ...action, enabled: true, config: { max_auth_age: '9999' } });
  assert.equal(params(await start({ ...request, prompt: 'none' }, session)).get('error'), 'login_required');
  assert.match(await html(await start(request, session)), /id="password"/);
  const form = await login();
  assert.match(await html(form), /id="kc-deleteaccount-form"/);
  assert.match(await html(form), /alice/);
  const result = await submit(form, cancel);
  assert.equal(params(result).get('kc_action_status'), 'cancelled');
  assert.ok(params(result).get('code'));
  assert.equal((await read()).username, 'alice');
  assert.deepEqual(await admin.realms.findEvents({ realm, type: ['DELETE_ACCOUNT'] }), []);
});

test('The deletion form accepts one explicit choice, bound to the browser that signed in', async (t) => {
  const { enable, grant, login, read } = await setup(t);
  await enable();
  await grant();
  for (const fields of [{}, { confirm: 'false' }, { ...cancel, ...confirm }]) {
    const form = await login();
    assert.equal((await submit(form, fields)).status, 400);
    assert.equal((await submit(form, confirm)).status, 400);
  }
  const form = await login();
  const url = (await html(form)).match(/action="([^"]+)"/)[1];
  assert.equal((await post(url, confirm, { cookie: cookie(await login()) })).status, 400);
  assert.equal((await read()).username, 'alice');
});

test('The server rechecks role, action, assignment and password at confirmation', async (t) => {
  const { admin, id, mapping, enable, grant, login, read } = await setup(t);
  await enable();
  await grant();
  let form = await login();
  await admin.users.delClientRoleMappings(mapping);
  assert.equal((await submit(form, confirm)).status, 403);
  assert.equal((await admin.realms.findEvents({ realm, type: ['DELETE_ACCOUNT_ERROR'] })).length, 1);
  await grant();
  form = await login();
  await enable(false);
  assert.equal((await submit(form, confirm)).status, 400);
  await enable();
  form = await login();
  await admin.users.update({ id }, { requiredActions: [alias] });
  assert.equal((await submit(form, confirm)).status, 400);
  await admin.users.update({ id }, { requiredActions: [] });
  form = await login();
  await admin.users.resetPassword({
    id,
    credential: { type: 'password', value: randomUUID(), temporary: false },
  });
  assert.equal((await submit(form, confirm)).status, 400);
  assert.equal((await read()).id, id);
});

test('Assigned deletion with an inherited role needs confirmation and offers no application cancellation', async (t) => {
  const { admin, id, mapping, enable, login, read } = await setup(t);
  await enable();
  const group = await admin.groups.create({ name: 'opted-in' });
  await admin.groups.addClientRoleMappings({ ...mapping, id: group.id });
  await admin.users.addToGroup({ id, groupId: group.id });
  await admin.users.update({ id }, { requiredActions: [alias] });
  const form = await login({});
  assert.match(await html(form), /id="kc-deleteaccount-form"/);
  assert.doesNotMatch(await html(form), /cancel-aia/);
  assert.equal((await submit(form, cancel)).status, 400);
  assert.equal((await read()).id, id);
  const done = await submit(await login({}), confirm);
  assert.equal(done.status, 200);
  assert.match(await html(done), /User deleted successfully/);
  assert.equal(await read(), null);
});

test('Concurrent confirmations remove only the signed-in account and its pending codes, mail and sessions', async (t) => {
  const storage = await storageFor(t);
  const { admin, id, enable, grant, login, read, mail } = await setup(t, { storage });
  await enable();
  await grant();
  const other = await admin.users.create({ username: 'bob', enabled: true });
  const signedIn = await login({});
  assert.ok(params(signedIn).has('code'));
  await admin.users.executeActionsEmail({ id, clientId, redirectUri, actions: ['UPDATE_PASSWORD'] });
  const first = await login(),
    second = await login();
  const db = new Database(storage.filename, { readonly: true });
  t.after(() => db.close());
  const tickets = () => db.prepare('select kind from tickets where user_id=? order by kind').pluck().all(id);
  assert.deepEqual(tickets(), ['code', 'email', 'login', 'login']);
  const results = await Promise.all([submit(first, confirm), submit(second, confirm)]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 400]);
  const success = results.find((r) => r.status === 200);
  assert.equal(success.headers.has('location'), false);
  assert.match(success.headers.get('set-cookie'), /KEYCLOAK_IDENTITY=;/);
  assert.equal(await read(), null);
  assert.equal((await admin.users.findOne(other)).username, 'bob');
  assert.deepEqual(tickets(), []);
  for (const table of ['credentials', 'sessions'])
    assert.equal(
      db
        .prepare('select count(*) from ' + table + ' where user_id=?')
        .pluck()
        .get(id),
      0,
    );
  assert.equal((await fetch(mail[0].text.split('\n\n')[1])).status, 400);
  const history = await admin.realms.findEvents({ realm, type: ['DELETE_ACCOUNT'] });
  assert.deepEqual(
    history.map((e) => [e.userId, e.clientId, e.details.username]),
    [[id, clientId, 'alice']],
  );
});

test('Upgrading adds the disabled action and preserves an existing realm choice', async (t) => {
  const storage = await storageFor(t);
  const first = await fixture(null, { storage, sendEmail: () => {} });
  let id;
  try {
    const user = await tenant(first.admin);
    id = user.id;
    await first.admin.clients.create({ clientId, redirectUris: [redirectUri] });
    await first.admin.users.executeActionsEmail({ id, clientId, redirectUri, actions: ['UPDATE_PASSWORD'] });
    const start = await fetch(
      first.baseUrl +
        '/realms/teams/protocol/openid-connect/auth?' +
        new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: 'code',
          scope: 'openid',
        }),
    );
    assert.ok(params(await submit(start, { username: 'alice', password: user.password })).has('code'));
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(`CREATE TABLE previous_tickets (
      hash varchar(64) PRIMARY KEY, realm varchar(64) NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
      kind varchar(24) NOT NULL, expires integer NOT NULL, payload text NOT NULL
    );
    INSERT INTO previous_tickets SELECT hash,realm,kind,expires,payload FROM tickets;
    DROP TABLE tickets;
    ALTER TABLE previous_tickets RENAME TO tickets;
    CREATE INDEX tickets_expires_index ON tickets(expires);`);
    for (const row of db
      .prepare(
        'select name, data from realms join realm_authentication on realms.id=realm_authentication.realm',
      )
      .all()) {
      const state = JSON.parse(row.data);
      if (row.name === 'master') state.actions = state.actions.filter((a) => a.alias !== alias);
      else
        Object.assign(
          state.actions.find((a) => a.alias === alias),
          { enabled: true, priority: 83 },
        );
      db.prepare(
        'update realm_authentication set data=? where realm=(select id from realms where name=?)',
      ).run(JSON.stringify(state), row.name);
    }
    assert.equal(db.prepare('delete from knex_migrations where name=?').run('062-delete-account').changes, 1);
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  const get = () => admin.authenticationManagement.getRequiredActionForAlias({ alias });
  assert.equal((await get()).enabled, false);
  admin.setConfig({ realmName: realm });
  const current = await get();
  assert.deepEqual([current.enabled, current.priority], [true, 83]);
  const restored = new Database(storage.filename, { readonly: true });
  t.after(() => restored.close());
  const tickets = () =>
    restored.prepare('select kind from tickets where user_id=? order by kind').pluck().all(id);
  assert.deepEqual(tickets(), ['code', 'email']);
  await admin.users.del({ id });
  assert.deepEqual(tickets(), []);
});

test('A localized confirmation identifies the account and escapes realm message text', async (t) => {
  const { admin, enable, grant, login } = await setup(t);
  await enable();
  await grant();
  await admin.realms.update(
    { realm },
    { internationalizationEnabled: true, supportedLocales: ['de', 'en'], defaultLocale: 'de' },
  );
  for (const [key, value] of Object.entries({
    deleteAccountConfirm: 'Konto <entfernen>',
    doConfirmDelete: 'Konto löschen',
    userDeletedSuccessfully: 'Konto gelöscht',
  }))
    await admin.realms.addLocalization({ realm, selectedLocale: 'de', key }, value);
  const form = await login({ ...request, ui_locales: 'de' });
  const text = await html(form);
  assert.match(text, /Konto &lt;entfernen&gt;/);
  assert.match(text, /Konto löschen/);
  assert.doesNotMatch(text, /id="kc-directory-notice"/);
  assert.match(await html(await submit(form, confirm)), /Konto gelöscht/);
});
