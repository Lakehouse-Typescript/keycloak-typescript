import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { tenant, post } from './fixture.mjs';
import { adminCall } from './client-policy-contract.mjs';
export async function v2Contract(admin) {
  const realm = 'permissions-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const call = (path, data, method) => adminCall(admin, realm, path, data, method);
    const state = () => admin.realms.findOne({ realm });
    const enable = (adminPermissionsEnabled) => admin.realms.update({ realm }, { adminPermissionsEnabled });
    const info = await admin.serverInfo.find();
    const before = await state();
    await enable(true);
    const enabled = await state();
    const owner = enabled.adminPermissionsClient;

    const rs = 'clients/' + owner.id + '/authz/resource-server';
    const invoke = (path, body, method) => call(rs + path, body, method);
    const bob = await admin.users.create({ username: 'bob', enabled: true });
    const group = await admin.groups.create({ name: 'Team' });
    await admin.users.addToGroup({ id: alice.id, groupId: group.id });
    const login = async (client_id = 'admin-cli', scope = 'openid') => {
      const r = await post(admin.baseUrl + '/realms/' + realm + '/protocol/openid-connect/token', {
        client_id,
        grant_type: 'password',
        username: 'alice',
        password: alice.password,
        scope,
      });
      assert.equal(r.status, 200);
      return r.json();
    };
    const auth = await login();
    const actor = { baseUrl: admin.baseUrl, getAccessToken: async () => auth.access_token };
    const view = async (path) => adminCall(actor, realm, path);

    assert.equal(info.features.find((f) => f.name === 'ADMIN_FINE_GRAINED_AUTHZ_V2').enabled, true);
    assert.equal(before.adminPermissionsEnabled, false);
    assert.equal(before.adminPermissionsClient, undefined);
    assert.equal(enabled.adminPermissionsEnabled, true);
    assert.equal(owner.clientId, 'admin-permissions');
    const schema = (await invoke('')).data.authorizationSchema.resourceTypes;
    const types = ['Clients', 'Groups', 'Organizations', 'Roles', 'Users'];
    assert.deepEqual(Object.keys(schema).sort(), types);
    assert.deepEqual(schema.Users.scopeAliases.delegate, ['delegate-members']);
    assert.equal(schema.Users.groupType, 'Groups');
    assert.deepEqual((await invoke('/resource')).data.map((r) => r.name).sort(), types);
    assert.equal((await invoke('/scope')).data.length, 18);
    const create = async (path, body) => {
      const result = await invoke(path, body, 'POST');
      assert.equal(result.status, 201, body.name);
      return result.data;
    };
    const remove = async (permission) =>
      assert.equal((await invoke('/permission/scope/' + permission.id, undefined, 'DELETE')).status, 204);
    const policy = await create('/policy/user', { name: 'alice', type: 'user', users: [alice.id] });
    const p2 = await create('/policy/user', { name: 'bob', type: 'user', users: [bob.id] });
    const perm = {
      name: 'view-bob',
      type: 'scope',
      resourceType: 'Users',
      resources: [bob.id],
      scopes: ['view'],
      policies: [policy.id],
    };
    const save = (changes) => create('/permission/scope', { ...perm, ...changes });
    const status = async (path, expected) => assert.equal((await view(path)).status, expected, path);
    const item = 'users/' + bob.id;
    await status(item, 403);
    const manage = await save({ name: 'manage-bob', scopes: ['manage'] });
    await status(item, 403);
    const all = await save({ name: 'view-all', resources: [] });
    await status('users', 200);
    assert.deepEqual((await view(item)).data.access, {
      manageGroupMembership: false,
      delegate: false,
      resetPassword: true,
      view: true,
      mapRoles: false,
      impersonate: false,
      manage: true,
    });
    const other = await save({ name: 'bob-only', policies: [p2.id] });
    await status(item, 403);
    await status('users/' + alice.id, 200);
    const saved = await save({});
    await status(item, 403);
    for (const permission of [other, all, manage]) await remove(permission);
    await status(item, 200);
    await status('users', 403);
    const resource = (await invoke('/permission/' + saved.id + '/resources')).data[0];
    assert.equal(resource.name, bob.id);
    assert.equal(resource.displayName, 'bob');
    assert.equal(resource._id, saved.resources[0]);
    const [mg] = await admin.clients.find({ clientId: 'realm-management' });
    const query = await admin.clients.findRole({ ...{ id: mg.id }, roleName: 'query-users' });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: mg.id, roles: [query] });
    const newer = await login();
    actor.getAccessToken = async () => newer.access_token;

    assert.deepEqual(
      (await view('users?first=0&max=1')).data.map((u) => u.username),
      ['bob'],
    );
    assert.deepEqual((await view('users?first=1&max=1')).data, []);
    assert.equal((await view('users/count')).data, 1);
    const request = await admin.clients.create({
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
      protocolMappers: [
        {
          name: 'delegated',
          protocolMapper: 'oidc-parameterized-scope-mapper',
          protocol: 'openid-connect',
          config: { 'claim.name': 'delegate', 'access.token.claim': 'true', 'jsonType.label': 'String' },
        },
      ],
    });
    await admin.clients.addOptionalClientScope({ ...request, clientScopeId: scope.id });

    const grant = async (expected, parameter = 'delegate:bob') =>
      assert.equal(
        (await login('reader', 'openid ' + parameter)).scope.split(' ').includes(parameter),
        expected,
        parameter,
      );
    await grant(false);
    const grantPerm = {
      name: 'let-bob-delegate',
      policies: [p2.id],
      resources: [alice.id],
      scopes: ['delegate'],
    };
    const granted = await save(grantPerm);
    await grant(true);
    await remove(granted);
    await grant(false);
    const viaGroup = await save({
      ...grantPerm,
      name: 'group',
      resources: [group.id],
      resourceType: 'Groups',
      scopes: ['delegate-members'],
    });
    await grant(true);
    await save({
      name: 'team-members',
      resourceType: 'Groups',
      resources: [group.id],
      scopes: ['view-members'],
    });
    await status('groups/' + group.id, 403);
    await status('groups/' + group.id + '/members', 200);
    for (const [path, data, method] of [
      ['/settings'],
      ['/scope', { name: 'other' }, 'POST'],
      ['/resource', { name: 'other' }, 'POST'],
      ['/permission/scope', { ...perm, name: 'no type', resourceType: undefined }, 'POST'],
      ['/permission/scope', { ...perm, name: 'invalid', scopes: ['map-role'] }, 'POST'],
      ['/permission/scope', { ...perm, name: 'missing', resources: [randomUUID()] }, 'POST'],
      ['/permission/scope', { ...perm, name: 'any', decisionStrategy: 'AFFIRMATIVE' }, 'POST'],
    ]) {
      assert.equal((await invoke(path, data, method)).status, 400, data?.name ?? path);
    }
    const st = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true });
    const exported = st.clients.find((c) => c.clientId === owner.clientId).authorizationSettings;
    assert.deepEqual(JSON.parse(exported.policies.find((p) => p.name === 'view-bob').config.resources), [
      bob.id,
    ]);
    assert.equal((await call('clients/' + owner.id, { description: 'test' })).status, 403);
    assert.equal((await call('clients/' + owner.id, undefined, 'DELETE')).status, 403);
    await enable(false);
    assert.equal((await state()).adminPermissionsClient.id, owner.id);
    await status(item, 403);
    assert.deepEqual((await view('users')).data, []);
    await grant(false);
    await enable(true);
    assert.equal((await state()).adminPermissionsClient.id, owner.id);
    await status(item, 200);
    await grant(true);
    const gil = await save({ ...grantPerm, name: 'client-on-user', policies: [policy.id] });
    await grant(false);
    await remove(gil);
    const globalAllow = await save({
      ...grantPerm,
      name: 'allow-alice',
      policies: [policy.id],
      resources: [],
    });
    await grant(false);
    await remove(globalAllow);
    await remove(viaGroup);
    const service = await admin.clients.create({ clientId: 'worker', serviceAccountsEnabled: true });
    const asClient = await admin.clientScopes.create({
      name: 'operate',
      protocol: 'openid-connect',
      attributes: {
        'is.parameterized.scope': 'true',
        'parameterized.scope.type': 'client-delegation',
        'include.in.token.scope': 'true',
      },
    });
    await admin.clients.addOptionalClientScope({ ...request, clientScopeId: asClient.id });
    await grant(false, 'operate:worker');
    const byClient = await create('/policy/client', {
      name: 'worker',
      type: 'client',
      clients: [service.id],
    });
    const cp = await save({ ...grantPerm, name: 'let-worker-delegate', policies: [byClient.id] });
    await grant(true, 'operate:worker');
    const conflict = await save({
      ...grantPerm,
      name: 'only-bob-for-team',
      resourceType: 'Groups',
      resources: [group.id],
      scopes: ['delegate-members'],
    });
    await grant(false, 'operate:worker');
    await remove(conflict);
    await grant(true, 'operate:worker');
    await remove(cp);
    await grant(false, 'operate:worker');

    const app = await save({ name: 'can-view-reader', resourceType: 'Clients', resources: [request.id] });
    const team = await save({ name: 'can-view-team', resourceType: 'Groups', resources: [group.id] });

    const groupKey = 'groups/' + group.id;
    const clientKey = 'clients/' + request.id;
    assert.deepEqual((await view(groupKey)).data.access, {
      view: true,
      viewMembers: true,
      manage: false,
      manageMembers: false,
      manageMembership: false,
    });
    assert.deepEqual((await view(clientKey)).data.access, { view: true, manage: false, configure: false });
    await status('groups', 403);
    await status('groups/count', 403);
    await status('clients', 403);
    await admin.groups.create({ name: 'Hidden' });
    for (const roleName of ['query-groups', 'query-clients']) {
      const role = await admin.clients.findRole({ id: mg.id, roleName });
      await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: mg.id, roles: [role] });
    }
    const fresh = await login();
    actor.getAccessToken = async () => fresh.access_token;

    assert.deepEqual(
      (await view('groups?max=1')).data.map((g) => g.name),
      ['Team'],
    );
    assert.equal((await view('groups/count')).data.count, 1);
    assert.deepEqual(
      (await view('clients?max=1')).data.map((c) => c.clientId),
      ['reader'],
    );
    await remove(app);
    await remove(team);
    await status(clientKey, 403);
    await status(groupKey, 403);
    assert.deepEqual((await view('clients')).data, []);
    assert.deepEqual((await view('groups')).data, []);
    await admin.roles.create({ name: 'analyst' });
    const analyst = await admin.roles.findOneByName({ name: 'analyst' });
    const action = async (path, body, method, expected) =>
      assert.equal((await adminCall(actor, realm, path, body, method)).status, expected, method + ' ' + path);
    const mapping = item + '/role-mappings/realm';
    const membership = item + '/groups/' + group.id;
    const mappingRight = await save({ name: 'edit-bob', scopes: ['map-roles', 'manage-group-membership'] });
    await action(mapping, [analyst], 'POST', 403);
    await action(membership, undefined, 'PUT', 403);
    const roleRight = await save({
      name: 'assign-analyst',
      resourceType: 'Roles',
      resources: [analyst.id],
      scopes: ['map-role'],
    });
    await action(mapping, [analyst], 'POST', 204);
    assert.ok((await admin.users.listRealmRoleMappings(bob)).some((r) => r.id === analyst.id));
    await action(mapping, [analyst], 'DELETE', 204);
    const memberRight = await save({
      name: 'join-team',
      resourceType: 'Groups',
      resources: [group.id],
      scopes: ['manage-membership'],
    });
    await action(membership, undefined, 'PUT', 204);
    assert.ok((await admin.users.listGroups(bob)).some((g) => g.id === group.id));
    await action(membership, undefined, 'DELETE', 204);
    await remove(mappingRight);
    await action(mapping, [analyst], 'POST', 403);
    await action(membership, undefined, 'PUT', 403);
    await remove(roleRight);
    await remove(memberRight);
    for (const [roleName, read, write] of [
      ['manage-authorization', 403, 403],
      ['view-realm', 200, 403],
      ['manage-realm', 200, 201],
    ]) {
      const role = await admin.clients.findRole({ id: mg.id, roleName });
      const link = { id: alice.id, clientUniqueId: mg.id, roles: [role] };
      await admin.users.addClientRoleMappings(link);
      const authenticated = await login();
      actor.getAccessToken = async () => authenticated.access_token;
      await status(rs, read);
      await action(
        rs + '/policy/user',
        { name: 'policy-' + roleName, type: 'user', users: [alice.id] },
        'POST',
        write,
      );
      await admin.users.delClientRoleMappings(link);
    }
  } finally {
    await admin.realms.del({ realm });
  }
}
