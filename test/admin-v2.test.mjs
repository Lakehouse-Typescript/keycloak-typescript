import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fixture, tenant, post } from './fixture.mjs';
import { adminCall } from './client-policy-contract.mjs';
import { v2Contract } from './admin-v2-contract.mjs';

test('V2 resource permissions, query roles, delegation and revocation match Keycloak', async (t) => {
  const { admin } = await fixture(t, { features: ['parameterized-scopes'] });
  await v2Contract(admin);
});
const rejected = (status) => (error) => error.response?.status === status;
async function store(admin, realm = 'teams') {
  const { adminPermissionsClient: owner } = await admin.realms.findOne({ realm });
  return (path, data, method) =>
    adminCall(admin, realm, 'clients/' + owner.id + '/authz/resource-server/' + path, data, method);
}
test('V2 settings are isolated by process and realm, and only the server can provision the store', async (t) => {
  for (const options of [{ adminFineGrainedAuthz: false }, { features: ['admin-fine-grained-authz:v1'] }]) {
    const { admin } = await fixture(t, options);
    assert.equal(
      (await admin.serverInfo.find()).features.find((f) => f.name === 'ADMIN_FINE_GRAINED_AUTHZ_V2').enabled,
      false,
    );
    await assert.rejects(
      () => admin.realms.create({ realm: 'disabled', adminPermissionsEnabled: true }),
      rejected(400),
    );
    assert.ok(!(await admin.realms.find()).some((r) => r.realm === 'disabled'));
  }
  await assert.rejects(
    () => fixture(t, { features: ['admin-fine-grained-authz:v1', 'admin-fine-grained-authz:v2'] }),
    /single admin-fine/,
  );
  const { admin } = await fixture(t);
  await tenant(admin);
  const realm = 'teams';
  const existing = await admin.clients.create({
    clientId: 'admin-permissions',
    serviceAccountsEnabled: true,
    authorizationServicesEnabled: true,
  });
  await assert.rejects(
    () => admin.realms.update({ realm }, { adminPermissionsEnabled: true, adminPermissionsClient: existing }),
    rejected(409),
  );
  assert.equal((await admin.realms.findOne({ realm })).adminPermissionsClient, undefined);
  await admin.clients.del(existing);
  await admin.realms.update({ realm }, { adminPermissionsEnabled: true, adminPermissionsClient: existing });
  const owner = (await admin.realms.findOne({ realm })).adminPermissionsClient;
  assert.notEqual(owner.id, existing.id);
  await admin.realms.update({ realm }, { adminPermissionsClient: existing });
  assert.deepEqual((await admin.realms.findOne({ realm })).adminPermissionsClient, owner);
});
test('Realm transfer binds permissions to fresh IDs, and target removal preserves unrelated grants', async (t) => {
  const { admin } = await fixture(t);
  await admin.realms.create({ realm: 'origin', enabled: true, adminPermissionsEnabled: true });
  admin.setConfig({ realmName: 'origin' });
  const call = await store(admin, 'origin');
  const group = await admin.groups.create({ name: 'Team' });
  const client = await admin.clients.create({ clientId: 'reports' });
  await admin.roles.create({ name: 'reader' });
  const role = await admin.roles.findOneByName({ name: 'reader' });
  const person = await admin.users.create({ username: 'staff', enabled: true });
  const policy = await call('policy/role', { name: 'Reader', roles: [{ id: role.id }] }, 'POST');
  assert.equal(policy.status, 201);
  for (const [resourceType, target, scope] of [
    ['Clients', client, 'view'],
    ['Groups', group, 'view-members'],
    ['Roles', role, 'map-role'],
    ['Users', person, 'view'],
  ]) {
    const result = await call(
      'permission/scope',
      {
        name: 'Allow ' + resourceType,
        resourceType,
        resources: [target.id],
        scopes: [scope],
        policies: [policy.data.id],
      },
      'POST',
    );
    assert.equal(result.status, 201, resourceType);
  }
  const snapshot = await admin.realms.export({
    realm: 'origin',
    exportGroupsAndRoles: true,
    exportClients: true,
  });
  await assert.rejects(() => admin.realms.create({ ...snapshot, realm: 'incomplete' }), rejected(400));
  await admin.realms.create({
    ...snapshot,
    realm: 'destination',
    users: [{ id: person.id, username: 'staff', enabled: true }],
  });
  admin.setConfig({ realmName: 'destination' });
  const dest = await store(admin, 'destination');
  const [nextClient] = await admin.clients.find({ clientId: 'reports' });
  const [nextGroup] = await admin.groups.find({ search: 'Team' });
  const [nextUser] = await admin.users.find({ username: 'staff' });
  const nextRole = await admin.roles.findOneByName({ name: 'reader' });
  for (const [type, prior, current] of [
    ['Clients', client, nextClient],
    ['Groups', group, nextGroup],
    ['Roles', role, nextRole],
    ['Users', person, nextUser],
  ]) {
    const {
      data: [p],
    } = await dest('permission?resourceType=' + type);
    assert.notEqual(current.id, prior.id);
    assert.equal((await dest('permission/' + p.id + '/resources')).data[0].name, current.id);
  }
  await admin.groups.del({ id: nextGroup.id });
  await admin.users.del({ id: nextUser.id });
  await admin.clients.del({ id: nextClient.id });
  assert.deepEqual(
    (await dest('permission')).data.map((p) => p.name),
    ['Allow Roles'],
  );
  assert.equal((await dest('resource')).data.length, 6);
  assert.equal((await call('permission')).data.length, 4);
});
test('Delegation survives restart and refresh checks the live permission and original target', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'admin-v2-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'realm.sqlite') };
  const features = ['parameterized-scopes'];
  const { admin, server, bootstrapAdmin, baseUrl } = await fixture(null, { storage, features });
  const token = async (fields) => {
    const r = await post(baseUrl + '/realms/teams/protocol/openid-connect/token', {
      client_id: 'reader',
      ...fields,
    });
    assert.equal(r.status, 200);
    return r.json();
  };
  let issued, bob, permission, alice;
  try {
    alice = await tenant(admin);
    await admin.realms.update({ realm: 'teams' }, { adminPermissionsEnabled: true });
    const call = await store(admin);
    bob = await admin.users.create({ username: 'bob', enabled: true });
    const policy = await call('policy/user', { name: 'Bob', users: [bob.id] }, 'POST');
    const saved = await call(
      'permission/scope',
      {
        name: 'delegate',
        resourceType: 'Users',
        resources: [alice.id],
        policies: [policy.data.id],
        scopes: ['delegate'],
      },
      'POST',
    );
    assert.equal(saved.status, 201);
    permission = saved.data;
    const app = await admin.clients.create({
      clientId: 'reader',
      directAccessGrantsEnabled: true,
      publicClient: true,
    });
    const scope = await admin.clientScopes.create({
      name: 'delegate',
      protocol: 'openid-connect',
      attributes: {
        'is.parameterized.scope': 'true',
        'parameterized.scope.type': 'user-delegation',
        'include.in.token.scope': 'true',
      },
    });
    await admin.clients.addOptionalClientScope({ ...app, clientScopeId: scope.id });
    issued = await token({
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid delegate:bob',
    });
    assert.ok(issued.scope.split(' ').includes('delegate:bob'));
  } finally {
    await server.close();
  }
  const options = { storage, bootstrapAdmin, features, port: Number(new URL(baseUrl).port) };
  const paused = await fixture(null, { ...options, adminFineGrainedAuthz: false });
  const issue = () =>
    token({
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid delegate:bob',
    });
  try {
    assert.ok(!(await issue()).scope.split(' ').includes('delegate:bob'));
  } finally {
    await paused.server.close();
  }
  const next = await fixture(t, options);
  next.admin.setConfig({ realmName: 'teams' });
  const refresh = ({ refresh_token }) => token({ grant_type: 'refresh_token', refresh_token });
  const current = await refresh(issued);
  assert.ok(current.scope.split(' ').includes('delegate:bob'));
  const call = await store(next.admin);
  assert.equal((await call('permission/scope/' + permission.id, undefined, 'DELETE')).status, 204);
  const after = await refresh(current);
  assert.ok(!after.scope.split(' ').includes('delegate:bob'));
  const restored = await call(
    'permission/scope',
    { ...permission, id: undefined, resources: [alice.id] },
    'POST',
  );
  assert.equal(restored.status, 201);
  const pinned = await issue();
  assert.ok(pinned.scope.split(' ').includes('delegate:bob'));
  await next.admin.users.del(bob);
  const replacement = await next.admin.users.create({ username: 'bob', enabled: true });
  const policy = await call('policy/user', { name: 'Replacement', users: [replacement.id] }, 'POST');
  const granted = await call(
    'permission/scope',
    {
      name: 'New delegate',
      resourceType: 'Users',
      resources: [alice.id],
      policies: [policy.data.id],
      scopes: ['delegate'],
    },
    'POST',
  );
  assert.equal(granted.status, 201);
  assert.ok((await issue()).scope.split(' ').includes('delegate:bob'));
  assert.ok(!(await refresh(pinned)).scope.split(' ').includes('delegate:bob'));
});
