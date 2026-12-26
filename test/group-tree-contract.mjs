import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { post, tenant } from './fixture.mjs';
export async function groupTreeContract(admin) {
  const realm = 'teams-' + randomUUID();
  const { id, password } = await tenant(admin, realm);
  try {
    const api = admin.groups;
    const root = await api.create({
      name: 'Engineering',
      description: 'Product teams',
      attributes: { region: ['Central'] },
    });
    const second = await api.create({ name: 'Operations' });
    const parent = await api.createChildGroup(root, { name: 'Platform' });
    const mobile = await api.createChildGroup(root, { name: 'Mobile' });
    const data = await api.createChildGroup(parent, {
      name: 'Data',
      description: 'Analytics',
      attributes: { region: ['Central', 'East'], area: ['North America'] },
    });
    const labs = await api.createChildGroup(parent, { name: 'Labs', attributes: { region: ['east'] } });
    const leaf = await api.createChildGroup(data, { name: 'Data Science' });
    await admin.roles.create({ name: 'reader' });
    const role = await admin.roles.findOneByName({ name: 'reader' });
    await api.addRealmRoleMappings({ ...data, roles: [role] });
    const app = await admin.clients.create({
      clientId: 'reports',
      publicClient: true,
      enabled: true,
      directAccessGrantsEnabled: true,
      fullScopeAllowed: true,
    });
    await admin.clients.createRole({ ...app, name: 'publish' });
    const grant = await admin.clients.findRole({ ...app, roleName: 'publish' });
    await api.addClientRoleMappings({ ...data, clientUniqueId: app.id, roles: [grant] });
    await admin.users.addToGroup({ id, groupId: data.id });
    const origin = admin.baseUrl + '/admin/realms/' + realm;
    const request = async (path, access) => {
      const r = await fetch(origin + path, {
        headers: { authorization: 'Bearer ' + (access ?? (await admin.getAccessToken())) },
      });
      assert.equal(r.status, 200);
      return r.json();
    };
    const issuer = admin.baseUrl + '/realms/' + realm;
    async function auth(client_id = 'admin-cli') {
      const r = await post(issuer + '/protocol/openid-connect/token', {
        client_id,
        username: 'alice',
        password,
        grant_type: 'password',
      });
      assert.equal(r.status, 200);
      return (await r.json()).access_token;
    }
    const account = (path, access) =>
      fetch(issuer + '/account/' + path, {
        headers: { authorization: 'Bearer ' + access, accept: 'application/json' },
      });

    const token = await auth();
    assert.equal((await account('organizations/', token)).status, 404);
    await admin.realms.update({ realm }, { organizationsEnabled: true });
    const org = {
      name: 'West Region',
      alias: 'west',
      description: 'West office',
      domains: [{ name: 'example.org' }],
      attributes: { team: ['sales'] },
      redirectUrl: 'https://example.org/',
    };
    const { id: orgId } = await admin.organizations.create(org);
    await admin.organizations.addMember({ orgId, userId: id });
    const orgGroups = admin.organizations.groups(orgId);
    const privateGroup = await orgGroups.create({ name: 'Marketing' });
    await orgGroups.addMemberToOrgGroup({ groupId: privateGroup.id, userId: id });

    const orgResponse = await account('organizations/', token);
    assert.equal(orgResponse.status, 200);
    assert.deepEqual(await orgResponse.json(), [
      {
        id: orgId,
        name: org.name,
        alias: org.alias,
        description: org.description,
        enabled: true,
        domains: ['example.org'],
      },
    ]);
    const brief = {
      id: data.id,
      name: 'Data',
      description: 'Analytics',
      path: '/Engineering/Platform/Data',
      parentId: parent.id,
      subGroups: [],
    };
    const full = {
      ...brief,
      attributes: { area: ['North America'], region: ['Central', 'East'] },
      realmRoles: ['reader'],
      clientRoles: { reports: ['publish'] },
    };
    const access = {
      view: true,
      viewMembers: true,
      manageMembers: true,
      manage: true,
      manageMembership: true,
    };
    for (const [query, expected] of [
      ['', brief],
      ['?briefRepresentation=false', full],
    ]) {
      const res = await account('groups' + query, token);
      assert.equal(res.status, 200);
      assert.deepEqual(await res.json(), [expected]);
      assert.deepEqual(await request('/users/' + id + '/groups' + query), [expected]);
    }
    const byPath = '/group-by-path' + brief.path;
    const detail = { ...full, subGroupCount: 1 };
    assert.deepEqual(await request(byPath), detail);
    assert.deepEqual(await api.findOne(data), { ...detail, access });
    assert.deepEqual(await request('/users/' + id + '/groups?search=at'), [brief]);
    assert.deepEqual(await request('/users/' + id + '/groups?max=0'), []);
    const list = (query) => request('/groups' + query);
    const tree = (rows) =>
      rows.map(({ name, subGroupCount, subGroups }) => [name, subGroupCount, tree(subGroups)]);
    const hierarchy = (children = []) => [['Engineering', 2, [['Platform', 2, children]]]];
    const single = hierarchy([['Data', 1, []]]);
    const nested = hierarchy([['Data', 1, [['Data Science', 0, []]]]]);
    assert.deepEqual(tree(await list('')), [
      ['Engineering', 2, []],
      ['Operations', 0, []],
    ]);
    assert.deepEqual(tree(await list('?search=Da*a')), nested);
    assert.deepEqual(tree(await list('?search=*at*')), [...nested, ['Operations', 0, []]]);
    assert.deepEqual(tree(await list('?search=Data&exact=true')), single);
    assert.deepEqual(await list('?search=data&exact=true'), []);
    assert.deepEqual(tree(await list('?search=Data&max=1&first=1')), nested);
    assert.deepEqual(tree(await list('?q=region:East')), single);
    assert.deepEqual(tree(await list('?q=region:east')), hierarchy([['Labs', 0, []]]));
    assert.deepEqual(tree(await list('?q=region:Central%20area:%22North%20America%22&search=Labs')), single);
    assert.deepEqual(await list('?search=Data&exact=true&populateHierarchy=false&subGroupsCount=false'), [
      { ...brief, access },
    ]);
    const [top] = await list('?search=Data&briefRepresentation=false&exact=true');
    assert.deepEqual(top.attributes, { region: ['Central'] });
    assert.deepEqual(top.subGroups[0].subGroups, [{ ...detail, access }]);
    const children = '/' + parent.id + '/children';
    assert.deepEqual((await list(children))[0], { ...detail, access });
    assert.deepEqual(await list(children + '?search=at'), []);
    assert.deepEqual(await list(children + '?search=da&briefRepresentation=true'), [
      { ...brief, subGroupCount: 1, access },
    ]);
    for (const [q, count] of [
      [{}, 7],
      [{ top: true }, 2],
      [{ search: 'at', top: true }, 4],
    ])
      assert.deepEqual(await api.count(q), { count });

    const [mgmt] = await admin.clients.find({ clientId: 'realm-management' });
    const [acct] = await admin.clients.find({ clientId: 'account' });
    const mapping = async (c, roleName) => ({
      id,
      clientUniqueId: c.id,
      roles: [await admin.clients.findRole({ id: c.id, roleName })],
    });

    await admin.realms.addDefaultGroup({ realm, id: data.id });
    const roleGroups = '/roles/reader/groups';
    const byClientRole = '/clients/' + app.id + '/roles/publish/groups';
    assert.deepEqual(await request('/default-groups'), [brief]);
    for (const endpoint of [roleGroups, byClientRole]) {
      assert.deepEqual(await request(endpoint), [brief]);
      assert.deepEqual(await request(endpoint + '?briefRepresentation=false'), [full]);
    }
    const give = async (name) => {
      const m = await mapping(mgmt, name);
      await admin.users.addClientRoleMappings(m);
      return m;
    };
    const viewRealm = await give('view-realm');
    const noGroups = await auth();
    assert.deepEqual(await request('/default-groups', noGroups), []);
    const denied = await fetch(origin + roleGroups, { headers: { authorization: 'Bearer ' + noGroups } });
    assert.equal(denied.status, 403);
    const query = await give('query-groups');
    const queryOnly = await auth();
    assert.deepEqual(await request('/groups', queryOnly), []);
    assert.deepEqual(await request('/groups/count', queryOnly), { count: 7 });
    assert.deepEqual(await request(roleGroups, queryOnly), []);
    await admin.users.delClientRoleMappings(query);
    await admin.users.delClientRoleMappings(viewRealm);
    const manager = await give('manage-users');
    const manage = await auth();
    assert.deepEqual(await request('/groups/' + data.id, manage), { ...detail, access });
    const change = async (path, method, body, status = 204) => {
      const result = await fetch(origin + path, {
        method,
        headers: { authorization: 'Bearer ' + manage, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      assert.equal(result.status, status);
      return result.headers.get('location');
    };
    const location = await change('/groups', 'POST', { name: 'Temporary' }, 201);
    const assigned = new URL(location).pathname.split('/').at(-1);
    const target = '/groups/' + assigned;
    await change(target, 'PUT', { name: 'Review' });
    await change('/groups/' + second.id + '/children', 'POST', { id: assigned, name: 'Review' });
    assert.equal((await request(target, manage)).path, '/Operations/Review');
    await change('/groups', 'POST', { id: assigned, name: 'Review' });
    assert.equal((await request(target, manage)).path, '/Review');
    await change(target, 'DELETE');
    await admin.users.delClientRoleMappings(manager);
    const limited = { ...access, manage: false, manageMembers: false, manageMembership: false };
    for (const permission of ['view-users', 'view-realm', 'view-clients']) {
      await admin.users.addClientRoleMappings(await mapping(mgmt, permission));
      const read = await auth();
      const filtered = {
        ...full,
        realmRoles: permission === 'view-users' ? [] : full.realmRoles,
        clientRoles: permission === 'view-clients' ? full.clientRoles : {},
      };
      assert.deepEqual(await request('/users/' + id + '/groups?briefRepresentation=false', read), [filtered]);
      assert.deepEqual(await request(byPath, read), { ...filtered, subGroupCount: 1 });
      if (permission !== 'view-users') {
        assert.deepEqual(await request('/default-groups', read), [brief]);
        assert.deepEqual(await request(roleGroups + '?briefRepresentation=false', read), [filtered]);
      }
      const expected = { ...filtered, subGroupCount: 1, access: limited };
      assert.deepEqual(await request('/groups/' + data.id, read), expected);
      const [ancestor] = await request('/groups?search=Data&briefRepresentation=false&exact=true', read);
      assert.deepEqual(ancestor.subGroups[0].subGroups, [expected]);
    }
    await admin.users.delRealmRoleMappings({ id, roles: await admin.users.listRealmRoleMappings({ id }) });
    for (const permission of ['view-profile', 'view-groups']) {
      const m = await mapping(acct, permission);
      await admin.users.addClientRoleMappings(m);
      const a = await auth();
      assert.equal((await account('groups', a)).status, permission === 'view-groups' ? 200 : 403);
      assert.equal((await account('organizations/', a)).status, permission === 'view-profile' ? 200 : 403);
      await admin.users.delClientRoleMappings(m);
    }
    for (const [group, name] of [
      [root, 'engineering-member'],
      [second, 'operations-member'],
    ]) {
      await admin.roles.create({ name });
      await api.addRealmRoleMappings({ ...group, roles: [await admin.roles.findOneByName({ name })] });
    }
    const inherited = async (expected) => {
      const claims = decodeJwt(await auth('reports'));
      assert.deepEqual(
        claims.realm_access.roles.filter((name) => name.endsWith('-member')),
        expected,
      );
      assert.ok(claims.realm_access.roles.includes('reader'));
      assert.ok(claims.resource_access.reports.roles.includes('publish'));
    };
    await inherited(['engineering-member']);
    await api.updateChildGroup(second, { ...parent, name: 'Ignored' });
    await inherited(['operations-member']);
    assert.deepEqual(await api.findOne(data), { ...detail, access, path: '/Operations/Platform/Data' });
    assert.equal((await api.findOne(leaf)).path, '/Operations/Platform/Data/Data Science');
    assert.equal((await api.findOne(root)).subGroupCount, 1);
    assert.equal((await api.findOne(mobile)).parentId, root.id);
    assert.equal((await api.findOne(labs)).parentId, parent.id);
    await api.updateRoot({ ...parent, name: 'Ignored' });
    await inherited([]);
    assert.equal((await api.findOne(parent)).parentId, undefined);
    assert.equal((await request('/group-by-path/Platform/Data')).id, data.id);
    assert.deepEqual(await admin.users.listGroups({ id }), [{ ...brief, path: '/Platform/Data' }]);
    await api.update(parent, { name: 'Infrastructure' });
    assert.equal((await api.findOne(leaf)).path, '/Infrastructure/Data/Data Science');
    assert.equal((await api.findOne(data)).description, 'Analytics');
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function concurrentMoves(admin) {
  const realm = 'moves-' + randomUUID();
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  try {
    const a = await admin.groups.create({ name: 'A' });
    const b = await admin.groups.create({ name: 'B' });
    const results = await Promise.allSettled([
      admin.groups.updateChildGroup(a, { ...b, name: 'B' }),
      admin.groups.updateChildGroup(b, { ...a, name: 'A' }),
    ]);
    assert.deepEqual(
      results.map((r) => (r.status === 'fulfilled' ? 204 : r.reason.response?.status)).sort(),
      [204, 400],
    );
    const top = await admin.groups.find();
    assert.equal(top.length, 1);
    const [child] = await admin.groups.listSubGroups({ parentId: top[0].id });
    assert.equal(child.path, top[0].path + '/' + child.name);
    assert.equal(child.subGroupCount, 0);
    assert.equal(top[0].subGroupCount, 1);
  } finally {
    await admin.realms.del({ realm });
  }
}
