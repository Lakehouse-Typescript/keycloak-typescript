import { audienceMapper } from './exchange.mjs';
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Admin from '@keycloak/keycloak-admin-client';
import { jwtVerify, createRemoteJWKSet } from 'jose';
import { fixture, post, tenant } from './fixture.mjs';
import { grant_type } from './authorization-contract.mjs';

async function setup(t, options = {}) {
  const local = await fixture(t, options);
  const { admin, baseUrl } = local;
  const alice = await tenant(admin);
  const clientId = 'catalog',
    secret = randomUUID();
  const { id } = await admin.clients.create({
    clientId,
    secret,
    serviceAccountsEnabled: true,
    authorizationServicesEnabled: true,
  });
  const client = { id },
    api = admin.clients;
  const scope = await api.createAuthorizationScope(client, { name: 'view' });
  const item = await api.createResource(client, { name: 'item', scopes: [scope] });
  const member = await api.createPolicy(
    { id, type: 'user' },
    { type: 'user', name: 'Alice', users: [alice.id] },
  );
  const read = await api.createPermission(
    { id, type: 'scope' },
    { name: 'view catalog', type: 'scope', resources: [item._id], scopes: [scope.id], policies: [member.id] },
  );
  await api.create({
    clientId: 'portal',
    publicClient: true,
    directAccessGrantsEnabled: true,
    protocolMappers: [audienceMapper(clientId)],
  });
  const issuer = baseUrl + '/realms/teams',
    endpoint = issuer + '/protocol/openid-connect/token';
  const login = await (
    await post(endpoint, {
      client_id: 'portal',
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
    })
  ).json();
  const bearer = { authorization: 'Bearer ' + login.access_token };
  const grant = (fields) =>
    post(endpoint, { grant_type, audience: clientId, permission: 'item#view', ...fields }, bearer);
  return {
    ...local,
    alice,
    client,
    api,
    scope,
    item,
    member,
    read,
    grant,
    endpoint,
    issuer,
    id,
    clientId,
    secret,
    bearer,
  };
}
test('Authorization data survives restart and a policy change takes effect on permission refresh', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'authorization-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(directory, 'auth.sqlite') };
  const { server, baseUrl, bootstrapAdmin, grant, member, id, endpoint, issuer } = await setup(null, {
    storage,
  });
  let issued;
  try {
    issued = await (await grant({})).json();
    assert.ok(issued.refresh_token);
  } finally {
    await server.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) });
  admin.setConfig({ realmName: 'teams' });
  const refresh = () =>
    post(endpoint, { grant_type: 'refresh_token', refresh_token: issued.refresh_token, client_id: 'portal' });
  const renewed = await (await refresh()).json();
  const { payload } = await jwtVerify(
    renewed.access_token,
    createRemoteJWKSet(new URL(issuer + '/protocol/openid-connect/certs')),
    { issuer, audience: 'catalog' },
  );
  assert.deepEqual(payload.authorization.permissions[0].scopes, ['view']);
  await admin.clients.delPolicy({ id, policyId: member.id });
  assert.equal((await refresh()).status, 400);
  assert.equal((await grant({ response_mode: 'decision' })).status, 403);
});
test('Authorization import and dependency updates roll back together and stay within one client', async (t) => {
  const { api, client, id, member, read } = await setup(t);
  const before = await api.exportResource(client);
  const bad = {
    scopes: [{ name: 'transient' }],
    policies: [{ name: 'broken', type: 'resource', config: { applyPolicies: '["missing"]' } }],
  };
  await assert.rejects(api.importResource(client, bad), (e) => e.response?.status === 400);
  assert.deepEqual(await api.exportResource(client), before);
  const other = await api.create({
    clientId: 'other',
    authorizationServicesEnabled: true,
    serviceAccountsEnabled: true,
  });
  await assert.rejects(
    api.createPermission({ ...other, type: 'scope' }, read),
    (e) => e.response?.status === 400,
  );
  const a = await api.createPolicy(
    { id, type: 'aggregate' },
    { type: 'aggregate', name: 'A', policies: [member.id] },
  );
  const b = await api.createPolicy(
    { id, type: 'aggregate' },
    { type: 'aggregate', name: 'B', policies: [a.id] },
  );
  await assert.rejects(
    api.updatePolicy({ id, type: 'aggregate', policyId: a.id }, { ...a, policies: [b.id] }),
    (e) => e.response?.status === 400,
  );
  assert.equal((await api.getAssociatedPolicies({ id, permissionId: a.id }))[0].id, member.id);
  await Promise.all(
    ['draft', 'approve', 'send'].map((name) => api.createAuthorizationScope(client, { name })),
  );
  assert.equal((await api.listAllScopes(client)).length, 4);
  await api.update(client, { authorizationServicesEnabled: false });
  await assert.rejects(api.getResourceServer(client), (e) => e.response?.status === 404);
  await api.update(client, { authorizationServicesEnabled: true });
  assert.deepEqual(await api.listResources(client), []);
});
test('Authorization administration separates read and write access from ordinary client viewing', async (t) => {
  const { admin, alice, baseUrl, client } = await setup(t);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const actor = new Admin({ baseUrl, realmName: 'teams' });
  for (const roleName of ['view-clients', 'view-authorization', 'manage-authorization']) {
    const role = await admin.clients.findRole({ id: management.id, roleName });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: management.id, roles: [role] });
    await actor.auth({
      clientId: 'admin-cli',
      grantType: 'password',
      username: 'alice',
      password: alice.password,
    });
    const read = () => actor.clients.listResources(client);
    const write = () => actor.clients.createAuthorizationScope(client, { name: 'publish' });
    if (roleName === 'view-clients') await assert.rejects(read, (e) => e.response?.status === 403);
    else assert.equal((await read())[0].name, 'item');
    if (roleName === 'manage-authorization') assert.equal((await write()).name, 'publish');
    else await assert.rejects(write, (e) => e.response?.status === 403);
  }
});
test('Protection tokens, permission ticket consumption and remote management settings', async (t) => {
  const { endpoint, issuer, api, item, client, clientId, secret, bearer } = await setup(t);
  const root = issuer + '/authz/protection/';
  assert.equal((await fetch(root + 'resource_set', { headers: bearer })).status, 403);
  const pat = await (
    await post(endpoint, { client_id: clientId, client_secret: secret, grant_type: 'client_credentials' })
  ).json();
  const headers = { authorization: 'Bearer ' + pat.access_token, 'content-type': 'application/json' };
  const { ticket } = await (
    await fetch(root + 'permission', {
      method: 'POST',
      headers,
      body: JSON.stringify([{ resource_id: item._id, resource_scopes: ['view'] }]),
    })
  ).json();
  assert.ok(ticket);
  const redeem = () => post(endpoint, { ticket, grant_type, response_mode: 'decision' }, bearer);
  assert.deepEqual((await Promise.all([redeem(), redeem()])).map((r) => r.status).sort(), [200, 400]);
  await api.updateResourceServer(client, {
    ...(await api.getResourceServer(client)),
    allowRemoteResourceManagement: false,
  });
  assert.equal((await fetch(root + 'resource_set', { headers })).status, 403);
  assert.equal((await api.listResources(client)).length, 1);
});
