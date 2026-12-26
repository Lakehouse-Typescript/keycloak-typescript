import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { fixture, tenant, post } from './fixture.mjs';
import { audienceMapper } from './exchange.mjs';
import { randomUUID } from 'node:crypto';
import Admin from '@keycloak/keycloak-admin-client';
test('realm creation is atomic, duplicate resources return 409 and credentials stay private', async (t) => {
  const { baseUrl, admin } = await fixture(t);
  const headers = { authorization: 'Bearer ' + admin.accessToken, 'content-type': 'application/json' };
  const create = (body) =>
    fetch(baseUrl + '/admin/realms', { method: 'POST', headers, body: JSON.stringify(body) });
  const realm = 'import';
  const invalid = await create({ realm, enabled: true, clients: [{ clientId: 'one' }, { clientId: 'one' }] });
  assert.equal(invalid.status, 409);
  assert.equal(await admin.realms.findOne({ realm }), null);
  const password = randomUUID(),
    secret = randomUUID();
  const imported = await create({
    realm,
    enabled: true,
    clients: [{ clientId: 'tools', secret, directAccessGrantsEnabled: true }],
    groups: [{ name: 'data' }],
    roles: { realm: [{ name: 'writer' }] },
    users: [
      {
        username: 'ada',
        firstName: 'Ada',
        lastName: 'Lovelace',
        email: 'ada@example.org',
        enabled: true,
        credentials: [{ type: 'password', value: password, temporary: false }],
        groups: ['/data'],
        realmRoles: ['writer'],
      },
    ],
  });
  assert.equal(imported.status, 201);
  admin.setConfig({ realmName: realm });
  const [user] = await admin.users.find();
  assert.equal(user.credentials, undefined);
  assert.equal((await admin.users.listGroups({ id: user.id }))[0].path, '/data');
  assert.ok(
    (await admin.users.listRealmRoleMappings({ id: user.id })).some((role) => role.name === 'writer'),
  );
  const [client] = await admin.clients.find({ clientId: 'tools' });
  assert.equal(client.secret, undefined);
  assert.equal((await admin.realms.findOne({ realm })).signing, undefined);
  const grant = await post(baseUrl + '/realms/import/protocol/openid-connect/token', {
    grant_type: 'password',
    client_id: 'tools',
    client_secret: secret,
    username: 'ada',
    password,
  });
  assert.equal(grant.status, 200);
});
test('realm-admin is scoped to its own realm and reflects permission removal', async (t) => {
  const { baseUrl, admin } = await fixture(t),
    { id, password } = await tenant(admin);
  const user = new Admin({ baseUrl, realmName: 'teams' });
  await user.auth({ clientId: 'admin-cli', grantType: 'password', username: 'alice', password });
  const headers = { authorization: 'Bearer ' + user.accessToken };
  const read = (realm) => fetch(baseUrl + '/admin/realms/' + realm + '/users', { headers });
  assert.equal((await read('teams')).status, 403);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const role = await admin.clients.findRole({ id: management.id, roleName: 'realm-admin' });
  const assignment = { id, clientUniqueId: management.id, roles: [role] };
  await admin.users.addClientRoleMappings(assignment);
  await user.auth({ clientId: 'admin-cli', grantType: 'password', username: 'alice', password });
  headers.authorization = 'Bearer ' + user.accessToken;
  assert.equal((await read('teams')).status, 200);
  assert.equal((await read('master')).status, 401);
  await admin.users.delClientRoleMappings(assignment);
  assert.equal((await read('teams')).status, 403);
});
test('introspection respects audience, refresh rotation and revocation', async (t) => {
  const { baseUrl, admin } = await fixture(t),
    { password } = await tenant(admin);
  await admin.realms.update({ realm: 'teams' }, { revokeRefreshToken: true, refreshTokenMaxReuse: 0 });
  const url = baseUrl + '/realms/teams/protocol/openid-connect/';
  const source = { client_id: 'web', client_secret: randomUUID() },
    target = { client_id: 'api', client_secret: randomUUID() };
  await admin.clients.create({
    clientId: 'web',
    secret: source.client_secret,
    directAccessGrantsEnabled: true,
    protocolMappers: [audienceMapper('api')],
  });
  await admin.clients.create({ clientId: 'api', secret: target.client_secret });
  const grant = await (
    await post(url + 'token', { ...source, grant_type: 'password', username: 'alice', password })
  ).json();
  const check = async (client) =>
    (await (await post(url + 'token/introspect', { ...client, token: grant.access_token })).json()).active;
  assert.equal(await check(source), false);
  assert.equal(await check(target), true);
  const refresh = () =>
    post(url + 'token', { ...source, grant_type: 'refresh_token', refresh_token: grant.refresh_token });
  const renewed = await Promise.all([refresh(), refresh()]);
  assert.deepEqual(renewed.map((r) => r.status).sort(), [200, 400]);
  assert.equal((await post(url + 'revoke', { ...source, token: grant.access_token })).status, 200);
  assert.equal(await check(target), false);
});
test('client secrets rotate and disabled clients stop issuing tokens', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  await tenant(admin);
  const { id } = await admin.clients.create({ clientId: 'ingest', serviceAccountsEnabled: true });
  const endpoint = baseUrl + '/realms/teams/protocol/openid-connect/token';
  const login = (secret) =>
    post(endpoint, { client_id: 'ingest', client_secret: secret, grant_type: 'client_credentials' });
  const original = (await admin.clients.getClientSecret({ id })).value;
  assert.equal((await login(original)).status, 200);
  const rotated = (await admin.clients.generateNewClientSecret({ id })).value;
  assert.notEqual(original, rotated);
  assert.equal((await login(original)).status, 401);
  assert.equal((await login(rotated)).status, 200);
  await admin.clients.update({ id }, { enabled: false });
  assert.equal((await login(rotated)).status, 401);
});
test('admin role checks honor client scope and read-only permissions', async (t) => {
  const { baseUrl, admin } = await fixture(t),
    { id, password } = await tenant(admin);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const role = await admin.clients.findRole({ id: management.id, roleName: 'view-users' });
  await admin.users.addClientRoleMappings({ id, clientUniqueId: management.id, roles: [role] });
  const user = new Admin({ baseUrl, realmName: 'teams' });
  await user.auth({ clientId: 'admin-cli', grantType: 'password', username: 'alice', password });
  assert.equal((await user.users.find())[0].id, id);
  const users = baseUrl + '/admin/realms/teams/users';
  const response = await fetch(users, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + user.accessToken, 'content-type': 'application/json' },
    body: JSON.stringify({ username: 'someone' }),
  });
  assert.equal(response.status, 403);
  const limited = await admin.clients.create({
    clientId: 'limited',
    directAccessGrantsEnabled: true,
    publicClient: true,
    fullScopeAllowed: false,
  });
  await user.auth({ clientId: 'limited', grantType: 'password', username: 'alice', password });
  assert.equal(
    (await fetch(users, { headers: { authorization: 'Bearer ' + user.accessToken } })).status,
    401,
  );
  const scope = (await admin.clientScopes.find()).find((s) => s.name === 'kc-admin-api');
  await admin.clients.addDefaultClientScope({ id: limited.id, clientScopeId: scope.id });
  await user.auth({ clientId: 'limited', grantType: 'password', username: 'alice', password });
  assert.equal(
    (await fetch(users, { headers: { authorization: 'Bearer ' + user.accessToken } })).status,
    403,
  );
});
