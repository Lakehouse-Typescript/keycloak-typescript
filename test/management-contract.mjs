import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin, tenant, post } from './fixture.mjs';
import { adminCall } from './client-policy-contract.mjs';

export const legacy = 'admin-fine-grained-authz:v1';
export const suffix = '/management/permissions';
const roleScopes = 'map-role map-role-client-scope map-role-composite';
const expected = [
  'view manage map-roles manage-group-membership impersonate user-impersonated',
  'view manage configure map-roles map-roles-client-scope map-roles-composite token-exchange',
  'view manage view-members manage-members manage-membership',
  roleScopes,
  roleScopes,
  roleScopes,
  'token-exchange',
];
export async function managementContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'delegated-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const [mg] = await admin.clients.find({ clientId: 'realm-management' });
    const client = await admin.clients.create({ clientId: 'reports' }),
      group = await admin.groups.create({ name: 'Data' });
    const bob = await admin.users.create({ username: 'bob', enabled: true });
    await admin.users.addToGroup({ id: bob.id, groupId: group.id });
    await admin.roles.create({ name: 'analyst' });
    const role = await admin.roles.findOneByName({ name: 'analyst' });
    await admin.clients.createRole({ id: client.id, name: 'reviewer' });
    await admin.identityProviders.create({
      alias: 'staff',
      providerId: 'oidc',
      enabled: false,
      config: { clientId: 'portal' },
    });
    const rs = 'clients/' + mg.id + '/authz/resource-server',
      clientPath = 'clients/' + client.id,
      groupPath = 'groups/' + group.id;
    const paths = [
      'users-management-permissions',
      clientPath + suffix,
      groupPath + suffix,
      'roles/analyst' + suffix,
      'roles-by-id/' + role.id + suffix,
      clientPath + '/roles/reviewer' + suffix,
      'identity-provider/instances/staff' + suffix,
    ];
    const call = async (path, body, status = 200, method, actor = admin) => {
      const r = await adminCall(actor, realm, path, body, method);
      assert.equal(
        r.status,
        status,
        (method ?? (body ? 'PUT' : 'GET')) +
          ' ' +
          path +
          ' returned ' +
          r.status +
          ' ' +
          (r.data?.errorMessage ?? ''),
      );
      return r.data;
    };
    const refs = [];
    const off = { enabled: false };
    for (const [i, path] of paths.entries()) {
      const before = await call(path);
      assert.deepEqual(before, i === 4 ? refs[3] : off);
      const ref = await call(path, { enabled: true });
      assert.equal(ref.enabled, true);
      assert.ok(ref.resource);
      assert.deepEqual(Object.keys(ref.scopePermissions).sort(), expected[i].split(' ').sort());
      assert.equal(
        new Set(Object.values(ref.scopePermissions)).size,
        Object.keys(ref.scopePermissions).length,
      );
      assert.deepEqual(await call(path), ref);
      assert.deepEqual(await call(path, { enabled: true }), ref);
      if (i === 4) assert.deepEqual(ref, refs[3]);
      refs.push(ref);
    }
    assert.deepEqual(await admin.clients.listFineGrainPermissions(client), refs[1]);
    assert.deepEqual(await admin.roles.listPermissions({ id: role.id }), refs[4]);
    assert.deepEqual(await admin.realms.getUsersManagementPermissions({ realm }), refs[0]);
    const server = await call(rs);
    assert.equal(server.policyEnforcementMode, 'ENFORCING');
    assert.equal(server.allowRemoteResourceManagement, false);
    assert.equal((await admin.clients.findOne({ id: mg.id })).authorizationServicesEnabled, true);
    const resources = await call(rs + '/resource?max=100'),
      permissions = await call(rs + '/permission?max=100');
    assert.equal(resources.length, 6);
    assert.equal(permissions.length, 25);
    assert.equal((await call(rs + '/scope?max=100')).length, 16);
    for (const ref of refs) {
      const resource = resources.find((r) => r._id === ref.resource);
      assert.equal(resource.owner.id, mg.id);
      assert.deepEqual(resource.scopes.map((s) => s.name).sort(), Object.keys(ref.scopePermissions).sort());
      for (const id of Object.values(ref.scopePermissions)) {
        const p = permissions.find((p) => p.id === id);
        assert.equal(p.type, 'scope');
        assert.equal(p.decisionStrategy, resource.type === 'Role' ? 'AFFIRMATIVE' : 'UNANIMOUS');
      }
    }
    const login = async () => {
      const grant = await post(baseUrl + '/realms/' + realm + '/protocol/openid-connect/token', {
        client_id: 'admin-cli',
        username: 'alice',
        password: alice.password,
        grant_type: 'password',
      });
      assert.equal(grant.status, 200);
      const token = (await grant.json()).access_token;
      return { baseUrl, getAccessToken: async () => token };
    };
    const staff = await login();
    const read = (path, status) => call(path, undefined, status, 'GET', staff);
    const policy = await call(rs + '/policy/user', { name: 'Analyst', users: [alice.id] }, 201, 'POST');
    const assign = async (i, scope, policies = [policy.id]) => {
      const id = refs[i].scopePermissions[scope],
        path = rs + '/permission/scope/' + id;
      const p = await call(path);
      await call(path, { ...p, policies }, 201);
      const children = await call(rs + '/permission/' + id + '/associatedPolicies');
      assert.deepEqual(
        children.map((c) => c.id),
        policies,
      );
      assert.equal((await call(rs + '/permission/' + id + '/resources'))[0]._id, refs[i].resource);
      assert.equal((await call(rs + '/permission/' + id + '/scopes'))[0].name, scope);
    };
    await read(clientPath, 403);
    await assign(1, 'view');
    await read(clientPath, 200);
    await read(paths[1], 200);
    await read('clients/' + mg.id, 403);
    await call(clientPath, { description: 'Changed' }, 403, 'PUT', staff);
    await assign(1, 'configure');
    await call(clientPath, { description: 'Changed' }, 204, 'PUT', staff);
    assert.equal((await admin.clients.findOne(client)).description, 'Changed');
    await assign(1, 'configure', []);
    await assign(1, 'view', []);
    await read(clientPath, 403);
    await read(groupPath, 403);
    await assign(2, 'view');
    const viewOnly = {
      view: true,
      manage: false,
      viewMembers: false,
      manageMembers: false,
      manageMembership: false,
    };
    assert.deepEqual((await read(groupPath, 200)).access, viewOnly);
    await read(groupPath + '/members', 403);
    await assign(2, 'view-members');
    assert.deepEqual((await read(groupPath, 200)).access, { ...viewOnly, viewMembers: true });
    await read(groupPath + '/members', 200);
    const nested = await admin.groups.create({ name: 'Nested' });
    const childPath = groupPath + '/children';
    const move = { ...nested, name: 'Nested' };
    await assign(2, 'manage');
    assert.equal((await read(groupPath, 200)).access.manage, true);
    await call(childPath, move, 403, 'POST', staff);
    assert.equal((await admin.groups.findOne(nested)).path, '/Nested');
    refs.push(await call('groups/' + nested.id + suffix, { enabled: true }));
    await assign(refs.length - 1, 'manage');
    await call(childPath, move, 204, 'POST', staff);
    assert.equal((await admin.groups.findOne(nested)).path, '/Data/Nested');
    await assign(2, 'manage', []);
    await admin.groups.del(nested);
    refs.pop();
    await read('users/' + bob.id, 200);
    await read('users/' + alice.id, 403);
    await assign(0, 'view');
    await read('users/' + alice.id, 200);
    await read('users', 200);
    await call('users/' + bob.id, { firstName: 'Changed' }, 403, 'PUT', staff);
    await assign(0, 'map-roles');
    const mapping = 'users/' + bob.id + '/role-mappings/realm';
    await call(mapping, [role], 403, 'POST', staff);
    await assign(3, 'map-role');
    await call(mapping, [role], 204, 'POST', staff);
    assert.ok((await admin.users.listRealmRoleMappings(bob)).some((r) => r.id === role.id));
    await call(mapping, [role], 204, 'DELETE', staff);
    await assign(0, 'manage-group-membership');
    await assign(2, 'manage-membership');
    await call('users/' + bob.id + '/groups/' + group.id, undefined, 204, 'DELETE', staff);
    assert.deepEqual(await admin.users.listGroups(bob), []);
    await call('users/' + bob.id + '/groups/' + group.id, undefined, 204, 'PUT', staff);
    assert.equal((await admin.users.listGroups(bob))[0].id, group.id);
    for (const [name, i, canEdit] of [
      ['view-realm', 0, false],
      ['manage-realm', 3, true],
      ['view-clients', 1, false],
      ['manage-clients', 5, true],
      ['manage-users', 2, true],
      ['manage-identity-providers', 6, true],
    ]) {
      const r = await admin.clients.findRole({ id: mg.id, roleName: name });
      const link = { id: alice.id, clientUniqueId: mg.id, roles: [r] };
      await admin.users.addClientRoleMappings(link);
      const actor = await login();
      await call(paths[i], undefined, 200, 'GET', actor);
      await call(paths[i], { enabled: true }, canEdit ? 200 : 403, 'PUT', actor);
      await admin.users.delClientRoleMappings(link);
    }
    for (const path of paths) {
      assert.deepEqual(await call(path, { enabled: false }), off);
      assert.deepEqual(await call(path), off);
    }
    await read('users/' + bob.id, 403);
    await read(groupPath, 403);
    assert.deepEqual(await call(rs + '/resource'), []);
    assert.deepEqual(await call(rs + '/permission'), []);
    assert.equal((await call(rs + '/scope?max=100')).length, 16);
    return 'Management resources, permissions, delegated views, assignment checks and revocation passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function concurrentPermissions(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'mgmt-lock-' + randomUUID();
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  try {
    const [m] = await admin.clients.find({ clientId: 'realm-management' });
    const a = await admin.clients.create({ clientId: 'A' }),
      b = await admin.clients.create({ clientId: 'B' });
    const rs = 'clients/' + m.id + '/authz/resource-server';
    const write = async (client, enabled = true) => {
      const result = await adminCall(admin, realm, 'clients/' + client.id + suffix, { enabled });
      assert.equal(result.status, 200);
      return result.data;
    };
    const results = await Promise.all([a, b, b, a, a, b].map((c) => write(c)));
    for (const [i, j] of [
      [0, 3],
      [0, 4],
      [1, 2],
      [1, 5],
    ])
      assert.deepEqual(results[i], results[j]);
    assert.notEqual(results[0].resource, results[1].resource);
    const count = async (type) => (await adminCall(admin, realm, rs + '/' + type + '?max=100')).data.length;
    assert.equal(await count('permission'), 14);
    assert.equal(await count('resource'), 2);
    assert.equal(await count('scope'), 7);
    await Promise.all([write(a, false), write(b, false)]);
    assert.equal(await count('resource'), 0);
    assert.equal(await count('permission'), 0);
    return 'Concurrent permission changes kept resource identifiers stable and shared scopes unique';
  } finally {
    await admin.realms.del({ realm });
  }
}
