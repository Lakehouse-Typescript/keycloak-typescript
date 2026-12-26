import Admin from '@keycloak/keycloak-admin-client';
import Database from 'better-sqlite3';
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fixture, tenant, post } from './fixture.mjs';
import { photoClient } from './consent-contract.mjs';

const redirect_uri = 'https://app.example/callback';
async function form(page) {
  assert.equal(page.status, 200);
  const cookie = page.headers
    .getSetCookie()
    .filter((s) => /^AUTH_SESSION_ID=[^;]/.test(s))
    .at(-1)
    .split(';')[0];
  const html = await page.text();
  const action = html.match(/action="([^"]+)"/)[1];
  return { html, submit: (values) => post(action, values, { cookie }) };
}
async function setup(t, options) {
  const local = await fixture(t, options);
  const { baseUrl, admin } = local;
  const alice = await tenant(admin);
  const client = await photoClient(admin, redirect_uri);
  const issuer = baseUrl + '/realms/teams',
    oidc = issuer + '/protocol/openid-connect';
  const login = async () => {
    const page = await form(
      await fetch(
        oidc +
          '/auth?' +
          new URLSearchParams({
            client_id: client.clientId,
            redirect_uri,
            response_type: 'code',
            scope: 'openid gallery',
            state: 'original',
          }),
      ),
    );
    return page.submit({ username: 'alice', password: alice.password });
  };
  const token = (fields) =>
    post(oidc + '/token', { client_id: client.clientId, client_secret: client.secret, ...fields });
  async function account() {
    const response = await post(oidc + '/token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
    });
    assert.equal(response.status, 200);
    const { access_token } = await response.json();
    return (path, method = 'GET', ids) =>
      fetch(issuer + '/account/applications' + path, {
        method,
        headers: {
          authorization: 'Bearer ' + access_token,
          accept: 'application/json',
          ...(ids ? { 'content-type': 'application/json' } : {}),
        },
        ...(ids ? { body: JSON.stringify({ grantedScopes: ids.map((id) => ({ id })) }) } : {}),
      });
  }
  const list = () => admin.users.listConsents({ id: alice.id });
  return { ...local, client, alice, login, token, list, account };
}

test('Approval uses the displayed permissions and the sign-in that produced the form', async (t) => {
  const { admin, client, alice, login, list } = await setup(t);
  const decision = await form(await login());
  assert.match(decision.html, /Read photos/);
  const extra = await admin.clientScopes.findOne({ id: client.extra.id });
  await admin.clientScopes.update(
    { id: extra.id },
    { ...extra, attributes: { ...extra.attributes, 'consent.screen.text': 'Read <photos> & notes' } },
  );
  assert.equal((await decision.submit({ accept: 'yes' })).status, 400);
  const revised = await form(await login());
  assert.match(revised.html, /Read &lt;photos&gt; &amp; notes/);
  const denied = await revised.submit({ cancel: 'no' });
  const query = new URL(denied.headers.get('location')).searchParams;
  assert.equal(query.get('error'), 'access_denied');
  assert.equal(query.get('state'), 'original');
  assert.equal((await revised.submit({ accept: 'yes' })).status, 400);
  const beforeLabel = await form(await login());
  await admin.realms.addLocalization(
    { realm: 'teams', selectedLocale: 'en', key: 'emailScopeConsentText' },
    'Contact email',
  );
  assert.equal((await beforeLabel.submit({ accept: 'yes' })).status, 400);
  const pending = await form(await login());
  assert.match(pending.html, /Contact email/);
  await admin.users.resetPassword({
    id: alice.id,
    credential: { type: 'password', value: randomUUID(), temporary: false },
  });
  assert.equal((await pending.submit({ accept: 'yes' })).status, 400);
  assert.deepEqual(await list(), []);
});

test('Application sign-out preserves consent and a reduction in grants applies to refresh', async (t) => {
  const { account, login, token, list, client } = await setup(t);
  const request = await account();
  const decision = await form(await login());
  const accepted = await decision.submit({ accept: 'yes' });
  assert.equal(accepted.status, 302);
  assert.equal((await decision.submit({ accept: 'yes' })).status, 400);
  async function exchange(response) {
    const code = new URL(response.headers.get('location')).searchParams.get('code');
    const r = await token({ grant_type: 'authorization_code', code, redirect_uri });
    assert.equal(r.status, 200);
    const { refresh_token } = await r.json();
    return () => token({ grant_type: 'refresh_token', refresh_token });
  }
  const refresh = await exchange(accepted);
  const app = async () => (await (await request('')).json()).find((c) => c.clientId === client.clientId);
  assert.equal((await app()).inUse, true);
  assert.equal((await request('/photo/sessions', 'DELETE')).status, 204);
  assert.equal((await app()).inUse, false);
  assert.equal((await list()).length, 1);
  assert.equal((await refresh()).status, 400);
  const next = await exchange(await login());
  assert.equal((await request('/photo/consent', 'PUT', [client.email.id])).status, 200);
  assert.equal((await (await next()).json()).error, 'invalid_grant');
  const prompt = await form(await login());
  assert.match(prompt.html, /Read photos/);
  assert.doesNotMatch(prompt.html, /Email address/);
});

test('SQLite retains approvals across restart and a replaced scope needs new permission', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'approval-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'auth.db') };
  const first = await setup(null, { storage });
  let saved;
  try {
    const pending = await form(await first.login());
    assert.equal((await pending.submit({ accept: 'yes' })).status, 302);
    saved = await first.list();
  } finally {
    await first.server.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  admin.setConfig({ realmName: 'teams' });
  const list = () => admin.users.listConsents({ id: first.alice.id });
  assert.deepEqual(await list(), saved);
  await admin.clientScopes.del({ id: first.client.extra.id });
  const scope = await admin.clientScopes.create({ name: 'gallery', protocol: 'openid-connect' });
  await admin.clients.addOptionalClientScope({ id: first.client.id, clientScopeId: scope.id });
  assert.deepEqual((await list())[0].grantedClientScopes.sort(), ['email', 'profile', 'roles']);
  await admin.clients.del({ id: first.client.id });
  assert.deepEqual(await list(), []);
});

test('Applications with URL identifiers support both account and administrative revocation', async (t) => {
  const { admin, alice, account, client, list } = await setup(t);
  const clientId = 'https://service.example/portal';
  await admin.clients.create({ clientId, consentRequired: true });
  const api = await account(),
    path = '/' + encodeURIComponent(clientId) + '/consent';
  assert.equal((await api(path, 'PUT', [client.email.id])).status, 200);
  assert.equal((await list())[0].clientId, clientId);
  await admin.users.revokeConsent({ id: alice.id, clientId });
  assert.deepEqual(await list(), []);
});

test('Realm user permissions separate viewing and revoking grants and log changes', async (t) => {
  const { baseUrl, admin, alice, account, client, list } = await setup(t);
  const realm = 'teams';
  await admin.realms.updateConfigEvents(
    { realm },
    {
      eventsEnabled: true,
      adminEventsEnabled: true,
      enabledEventTypes: ['GRANT_CONSENT', 'UPDATE_CONSENT', 'REVOKE_GRANT'],
    },
  );
  const api = await account(),
    path = '/photo/consent';
  assert.equal((await api(path, 'POST', [client.email.id])).status, 200);
  assert.equal((await api(path, 'PUT', [client.extra.id])).status, 200);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const delegate = new Admin({ baseUrl, realmName: realm });
  const revoke = () => delegate.users.revokeConsent({ id: alice.id, clientId: client.clientId });
  for (const roleName of ['view-users', 'manage-users']) {
    const role = await admin.clients.findRole({ id: management.id, roleName });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: management.id, roles: [role] });
    await delegate.auth({
      username: 'alice',
      password: alice.password,
      grantType: 'password',
      clientId: 'admin-cli',
    });
    assert.deepEqual(await delegate.users.listConsents({ id: alice.id }), await list());
    if (roleName === 'view-users') await assert.rejects(revoke, (e) => e.response?.status === 403);
    else await revoke();
  }
  assert.deepEqual(await list(), []);
  const changes = await admin.realms.findAdminEvents({ realm });
  assert.ok(
    changes.some(
      (e) => e.operationType === 'ACTION' && e.resourcePath === 'users/' + alice.id + '/consents/photo',
    ),
  );
  assert.equal((await api(path, 'POST', [client.email.id])).status, 200);
  assert.equal((await api(path, 'DELETE')).status, 204);
  const events = await admin.realms.findEvents({ realm });
  assert.deepEqual(events.map((e) => e.type).sort(), [
    'GRANT_CONSENT',
    'GRANT_CONSENT',
    'REVOKE_GRANT',
    'UPDATE_CONSENT',
  ]);
});

test('Consent migration adds missing labels and preserves custom settings', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'upgrade-consent-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'auth.db') };
  const first = await setup(null, { storage });
  await first.server.close();
  const db = new Database(storage.filename);
  try {
    db.exec('DROP TABLE consent_scopes; DROP TABLE user_consents');
    assert.equal(db.prepare('delete from knex_migrations where name=?').run('026-user-consents').changes, 1);
    for (const row of db
      .prepare("select id,data from entities where kind='scope' and name in ('email','basic','profile')")
      .all()) {
      const scope = JSON.parse(row.data);
      scope.attributes =
        scope.name === 'email'
          ? { 'display.on.consent.screen': 'false', 'consent.screen.text': 'Custom address' }
          : {};
      db.prepare('update entities set data=? where id=?').run(JSON.stringify(scope), row.id);
    }
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  admin.setConfig({ realmName: 'teams' });
  const scopes = await admin.clientScopes.find();
  const attributes = (name) => scopes.find((s) => s.name === name).attributes;
  assert.equal(attributes('email')['consent.screen.text'], 'Custom address');
  assert.equal(attributes('email')['display.on.consent.screen'], 'false');
  assert.equal(attributes('basic')['display.on.consent.screen'], 'false');
  assert.equal(attributes('profile')['consent.screen.text'], '${profileScopeConsentText}');
  assert.deepEqual(await admin.users.listConsents({ id: first.alice.id }), []);
});
