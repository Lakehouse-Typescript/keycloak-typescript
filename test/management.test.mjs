import assert from 'node:assert/strict';
import { test } from 'node:test';
import { adminCall } from './client-policy-contract.mjs';
import { fixture, tenant } from './fixture.mjs';
import { managementContract, concurrentPermissions, legacy, suffix } from './management-contract.mjs';
const features = [legacy];
test('legacy permission routes and feature reporting are opt-in per server', async (t) => {
  for (const enabled of [false, true]) {
    const { admin } = await fixture(t, { features: enabled ? features : [] });
    await tenant(admin);
    const info = await admin.serverInfo.find();
    assert.equal(info.features.find((f) => f.name === 'ADMIN_FINE_GRAINED_AUTHZ').enabled, enabled);
    const client = await admin.clients.create({ clientId: 'feature' });
    for (const path of ['users-management-permissions', 'clients/' + client.id + suffix]) {
      assert.equal((await adminCall(admin, 'teams', path)).status, enabled ? 200 : 501);
      assert.equal((await adminCall(admin, 'teams', path, { enabled: true })).status, enabled ? 200 : 501);
    }
  }
});
test('management permissions enforce policies at resource and scope level', async (t) => {
  const { baseUrl, bootstrapAdmin } = await fixture(t, { features });
  await managementContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password);
});
test('concurrent administration of separate permission sets is atomic', async (t) => {
  const { baseUrl, bootstrapAdmin } = await fixture(t, { features });
  await concurrentPermissions(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password);
});
test('permission state is scoped by realm and follows resource lifetimes', async (t) => {
  const { admin } = await fixture(t, { features });
  await tenant(admin);
  const [mg] = await admin.clients.find({ clientId: 'realm-management' });
  const c = await admin.clients.create({ clientId: 'service' });
  const g = await admin.groups.create({ name: 'Team' });
  const g2 = await admin.groups.create({ name: 'Other' });
  await admin.clients.createRole({ id: c.id, name: 'reviewer' });
  await admin.roles.create({ name: 'local' });
  await admin.identityProviders.create({
    alias: 'campus',
    providerId: 'oidc',
    enabled: true,
    config: { clientId: 'site' },
  });
  const rs = 'clients/' + mg.id + '/authz/resource-server/';
  const get = async (path) => (await adminCall(admin, 'teams', path)).data;
  const paths = [
    'clients/' + c.id,
    'clients/' + c.id + '/roles/reviewer',
    'groups/' + g.id,
    'roles/local',
    'identity-provider/instances/campus',
    'groups/' + g2.id,
  ];
  const refs = [];
  for (const path of paths) {
    const response = await adminCall(admin, 'teams', path + suffix, { enabled: true });
    assert.equal(response.status, 200);
    refs.push(response.data);
  }
  await admin.groups.update({ id: g.id }, { name: 'Revised' });
  assert.deepEqual(await get(paths[2] + suffix), refs[2]);
  assert.equal((await adminCall(admin, 'master', paths[2] + suffix)).status, 404);
  assert.equal((await adminCall(admin, 'teams', paths[2] + suffix, { enabled: 'yes' })).status, 400);
  assert.deepEqual(await get(paths[2] + suffix), refs[2]);
  await admin.clients.del(c);
  await admin.groups.del(g);
  await admin.roles.delByName({ name: 'local' });
  await admin.identityProviders.del({ alias: 'campus' });
  assert.deepEqual(
    (await get(rs + 'resource')).map((r) => r._id),
    [refs[5].resource],
  );
  assert.equal((await get(rs + 'permission')).length, 5);
  assert.deepEqual(await get(paths[5] + suffix), refs[5]);
});
test('realm transfer rebinds permission targets and role policies to destination IDs', async (t) => {
  const { admin } = await fixture(t, { features });
  await tenant(admin);
  const [mg] = await admin.clients.find({ clientId: 'realm-management' });
  const rs = 'clients/' + mg.id + '/authz/resource-server/';
  await admin.roles.create({ name: 'reader' });
  const role = await admin.roles.findOneByName({ name: 'reader' });
  const client = await admin.clients.create({ clientId: 'reports' });
  const group = await admin.groups.create({ name: 'team' });
  await admin.clients.createRole({ id: client.id, name: 'staff' });
  await admin.identityProviders.create({
    alias: 'school',
    providerId: 'oidc',
    enabled: true,
    config: { clientId: 'student' },
  });
  const paths = (c, g) => [
    'users-management-permissions',
    'clients/' + c + suffix,
    'groups/' + g + suffix,
    'roles/reader' + suffix,
    'clients/' + c + '/roles/staff' + suffix,
    'identity-provider/instances/school' + suffix,
  ];
  const configs = [];
  for (const path of paths(client.id, group.id)) {
    const { status, data } = await adminCall(admin, 'teams', path, { enabled: true });
    assert.equal(status, 200);
    configs.push(data);
  }
  const policy = await adminCall(
    admin,
    'teams',
    rs + 'policy/role',
    { name: 'Reader access', roles: [{ id: role.id }] },
    'POST',
  );
  assert.equal(policy.status, 201);
  const path = rs + 'permission/scope/' + configs[1].scopePermissions.view;
  const current = await adminCall(admin, 'teams', path);
  assert.equal(
    (await adminCall(admin, 'teams', path, { ...current.data, policies: [policy.data.id] })).status,
    201,
  );
  const snapshot = await admin.realms.export({
    realm: 'teams',
    exportGroupsAndRoles: true,
    exportClients: true,
  });
  await admin.realms.create({ ...snapshot, realm: 'destination' });
  admin.setConfig({ realmName: 'destination' });
  const [newMgmt] = await admin.clients.find({ clientId: 'realm-management' });
  const [newClient] = await admin.clients.find({ clientId: 'reports' });
  const [newGroup] = await admin.groups.find({ search: 'team' });
  const newRole = await admin.roles.findOneByName({ name: 'reader' });
  assert.notEqual(newRole.id, role.id);
  const dest = 'clients/' + newMgmt.id + '/authz/resource-server/';
  for (const [i, p] of paths(newClient.id, newGroup.id).entries()) {
    const result = await adminCall(admin, 'destination', p);
    assert.equal(result.status, 200);
    assert.equal(result.data.enabled, true);
    assert.notEqual(result.data.resource, configs[i].resource);
    assert.deepEqual(
      Object.keys(result.data.scopePermissions).sort(),
      Object.keys(configs[i].scopePermissions).sort(),
    );
    if (i === 1) {
      const associations = await adminCall(
        admin,
        'destination',
        dest + 'permission/' + result.data.scopePermissions.view + '/associatedPolicies',
      );
      assert.equal(associations.data[0].name, 'Reader access');
      const linked = await adminCall(admin, 'destination', dest + 'policy/role/' + associations.data[0].id);
      assert.equal(linked.data.roles[0].id, newRole.id);
    }
  }
});
