import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { fixture, tenant, post } from './fixture.mjs';
import { registrationConcurrency, registrationRequest as request } from './registration-contract.mjs';

test('Concurrent registration and management updates consume each authorization once', async (t) => {
  const { baseUrl, bootstrapAdmin } = await fixture(t);
  await registrationConcurrency(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password);
});

test('Registration grants survive restart, use digests and stay scoped to one client and realm', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'registration-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'identity.db') };
  const first = await fixture(null, { storage });
  const realm = 'apps',
    path = '/realms/apps/clients-registrations/default';
  let ticket, app;
  try {
    await first.admin.realms.create({ realm, enabled: true });
    ticket = await first.admin.realms.createClientsInitialAccess({ realm }, { count: 2 });
    const response = await request('POST', first.baseUrl + path, ticket.token, { clientId: 'one' });
    assert.equal(response.status, 201);
    app = response.data;
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename, { readonly: true });
  try {
    const initial = db.prepare('select * from client_initial_access').get();
    const access = db.prepare('select * from client_registration_access').get();
    assert.equal(initial.remaining_count, 1);
    assert.equal(access.client_id, app.id);
    assert.ok(!JSON.stringify(initial).includes(ticket.token));
    assert.ok(!JSON.stringify(access).includes(app.registrationAccessToken));
  } finally {
    db.close();
  }
  const { baseUrl, admin } = await fixture(t, {
    storage,
    bootstrapAdmin: first.bootstrapAdmin,
    port: Number(new URL(first.baseUrl).port),
  });
  const url = baseUrl + path;
  const manage = app.registrationAccessToken;
  assert.equal((await request('GET', url + '/one', manage)).status, 200);
  assert.equal(
    (await request('POST', url.replace('/apps/', '/master/'), ticket.token, { clientId: 'two' })).status,
    401,
  );
  const second = await request('POST', url, ticket.token, { clientId: 'two' });
  assert.equal(second.status, 201);
  assert.equal((await request('GET', url + '/two', manage)).status, 401);
  assert.equal((await request('GET', url + '/one', ticket.token)).status, 401);
  assert.equal((await request('DELETE', url + '/one', manage)).status, 204);
  admin.setConfig({ realmName: realm });
  await admin.clients.create({ clientId: 'one' });
  assert.equal((await request('GET', url + '/one', manage)).status, 401);
  await admin.realms.del({ realm });
  const after = new Database(storage.filename, { readonly: true });
  try {
    for (const name of ['client_initial_access', 'client_registration_access'])
      assert.equal(after.prepare('select count(*) n from ' + name).get().n, 0);
  } finally {
    after.close();
  }
});

test('Registration enforces expiry, revocation, callback validation and scope restrictions', async (t) => {
  const { baseUrl, admin } = await fixture(t);
  const api = admin.realms;
  const realm = 'master';
  const reg = baseUrl + '/realms/master/clients-registrations/';
  const grant = (count, expiration) => api.createClientsInitialAccess({ realm }, { count, expiration });
  const create = (ticket, body = {}) => request('POST', reg + 'openid-connect', ticket.token, body);
  await assert.rejects(grant(-1, 0), (e) => e.response.status === 400);
  await assert.rejects(grant(1, -1), (e) => e.response.status === 400);
  assert.equal((await create(await grant(0, 0))).status, 401);
  const deleted = await grant(1, 0);
  await api.delClientsInitialAccess({ realm, id: deleted.id });
  assert.equal((await create(deleted)).status, 401);
  const expiring = await grant(1, 30);
  const clock = t.mock.method(Date, 'now', () => (expiring.timestamp + 31) * 1000);
  try {
    assert.equal((await create(expiring)).status, 401);
  } finally {
    clock.mock.restore();
  }
  const valid = await grant(1, 0);
  for (const uri of [
    'relative',
    'https://app.example/*',
    'https://app.example/#x',
    'https://user@app.example/test',
  ]) {
    const res = await create(valid, { redirect_uris: [uri] });
    assert.equal(res.data.error, 'invalid_redirect_uri');
  }
  const native = (input) => request('POST', reg + 'default', valid.token, input);
  assert.equal((await native({ protocolMappers: [{ name: 'custom' }] })).status, 403);
  assert.equal((await native({ optionalClientScopes: ['custom'] })).status, 403);
  const app = await native({
    clientId: 'limited',
    fullScopeAllowed: true,
    publicClient: true,
    redirectUris: ['https://app.example/callback'],
    webOrigins: ['*'],
  });
  assert.equal(app.status, 201);
  assert.equal(app.data.fullScopeAllowed, false);
  assert.deepEqual(app.data.webOrigins, ['https://app.example']);
  assert.ok(!app.data.secret);
});

test('Delegated registration rechecks live permissions and keeps management separate from creation', async (t) => {
  const { baseUrl, admin } = await fixture(t);
  const realm = 'teams';
  const { id, password } = await tenant(admin, realm);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const root = baseUrl + '/realms/' + realm;
  const tickets = baseUrl + '/admin/realms/' + realm + '/clients-initial-access';
  const reg = root + '/clients-registrations/default';
  for (const [name, read, write, create] of [
    ['view-clients', 200, 403, 403],
    ['create-client', 403, 403, 201],
    ['manage-clients', 200, 201, 201],
  ]) {
    const role = await admin.clients.findRole({ id: management.id, roleName: name });
    const mapping = { id, clientUniqueId: management.id, roles: [role] };
    await admin.users.addClientRoleMappings(mapping);
    const res = await post(root + '/protocol/openid-connect/token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      username: 'alice',
      password,
    });
    const token = (await res.json()).access_token;
    assert.ok(token);
    assert.equal((await request('GET', tickets, token)).status, read);
    assert.equal((await request('POST', tickets, token, { count: 1 })).status, write);
    assert.equal((await request('POST', reg, token, { clientId: name })).status, create);
    await admin.users.delClientRoleMappings(mapping);
    assert.equal((await request('POST', reg, token, { clientId: name + '-another' })).status, 403);
  }
});

test('Registered grant and client authentication settings govern token issuance', async (t) => {
  const { baseUrl, admin } = await fixture(t);
  const realm = 'apps';
  const { password } = await tenant(admin, realm);
  const grant = await admin.realms.createClientsInitialAccess({ realm }, { count: 2 });
  const issuer = baseUrl + '/realms/apps';
  for (const method of ['client_secret_basic', 'client_secret_post']) {
    const response = await request('POST', issuer + '/clients-registrations/openid-connect', grant.token, {
      grant_types: ['password'],
      response_types: [],
      token_endpoint_auth_method: method,
    });
    assert.equal(response.status, 201);
    const { client_id, client_secret } = response.data;
    const fields = { grant_type: 'password', username: 'alice', password, client_id };
    const basic = {
      authorization: 'Basic ' + Buffer.from(client_id + ':' + client_secret).toString('base64'),
    };
    for (const auth of ['client_secret_basic', 'client_secret_post']) {
      const result = await post(
        issuer + '/protocol/openid-connect/token',
        auth === 'client_secret_post' ? { ...fields, client_secret } : fields,
        auth === 'client_secret_basic' ? basic : {},
      );
      assert.equal(result.status, method === auth ? 200 : 401);
      if (result.ok) {
        const body = await result.json();
        assert.ok(body.access_token);
        assert.ok(!body.refresh_token);
      }
    }
  }
});

test('Registration policies transfer between realms and govern trusted callback hosts and browser origins', async (t) => {
  const { baseUrl, admin } = await fixture(t);
  const realm = 'source',
    target = 'destination';
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  const providerType = 'org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy';
  const { id: parentId } = await admin.realms.findOne({ realm });
  const add = (providerId, config) =>
    admin.components.create({
      parentId,
      providerId,
      providerType,
      subType: 'authenticated',
      name: providerId,
      config,
    });
  await add('trusted-hosts', { 'trusted-hosts': ['127.0.0.1', 'client.example'] });
  await add('consent-required', {});
  await add('registration-web-origins', { 'web-origins': ['https://app.example'] });
  const snapshot = await admin.realms.export({ realm, exportClients: false, exportGroupsAndRoles: false });
  await admin.realms.create({
    realm: target,
    enabled: true,
    components: { [providerType]: snapshot.components[providerType] },
  });
  const grant = await admin.realms.createClientsInitialAccess({ realm: target }, { count: 1 });
  const url = baseUrl + '/realms/' + target + '/clients-registrations/openid-connect';
  const preflight = (origin) =>
    fetch(url, { method: 'OPTIONS', headers: { origin, 'access-control-request-method': 'POST' } });
  const allowed = await preflight('https://app.example');
  assert.equal(allowed.status, 200);
  assert.equal(allowed.headers.get('access-control-allow-origin'), 'https://app.example');
  assert.equal((await preflight('https://unknown.example')).status, 200);
  const browserRegistration = (origin) =>
    fetch(url, {
      method: 'POST',
      headers: { origin, authorization: 'Bearer ' + grant.token, 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['https://client.example/callback'] }),
    });
  const failed = await browserRegistration('https://unknown.example');
  assert.equal(failed.status, 403);
  assert.equal(failed.headers.get('access-control-allow-origin'), null);
  const register = (host) =>
    request('POST', url, grant.token, {
      redirect_uris: ['https://' + host + '/callback'],
      token_endpoint_auth_method: 'none',
    });
  assert.equal((await register('another.example')).status, 403);
  const hosted = await request('POST', url, grant.token, {
    redirect_uris: ['https://client.example/callback'],
    request_uris: ['https://another.example/authorize'],
  });
  assert.equal(hosted.status, 403);
  const res = await browserRegistration('https://app.example');
  assert.equal(res.status, 201);
  assert.equal(res.headers.get('access-control-allow-origin'), 'https://app.example');
  const app = { data: await res.json() };
  admin.setConfig({ realmName: target });
  const [client] = await admin.clients.find({ clientId: app.data.client_id });
  assert.equal(client.consentRequired, true);
  const [rule] = (await admin.components.find({ type: providerType })).filter(
    (r) => r.subType === 'authenticated' && r.providerId === 'trusted-hosts',
  );
  assert.equal(rule.parentId, (await admin.realms.findOne({ realm: target })).id);
});
