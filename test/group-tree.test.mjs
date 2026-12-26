import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fixture, tenant, post } from './fixture.mjs';
import { concurrentMoves, groupTreeContract } from './group-tree-contract.mjs';

test('group trees, direct membership, permission filters and organization boundaries', async (t) => {
  const { admin } = await fixture(t);
  await groupTreeContract(admin);
});
test('invalid moves, sibling conflicts and invalid updates leave the entire tree unchanged', async (t) => {
  const { admin } = await fixture(t);
  const { id } = await tenant(admin);
  const api = admin.groups;
  const root = await api.create({ name: 'North' });
  const other = await api.create({ name: 'South' });
  const project = await api.createChildGroup(root, {
    name: 'Markets',
    description: 'Regional markets',
    attributes: { region: ['north'] },
  });
  const child = await api.createChildGroup(project, { name: 'Analysts' });
  await api.createChildGroup(other, { name: 'Markets' });
  await admin.users.addToGroup({ id, groupId: child.id });
  const snapshot = async () => [
    await api.findOne(root),
    await api.findOne(project),
    await api.findOne(child),
    await admin.users.listGroups({ id }),
  ];
  const initial = await snapshot();
  for (const [expected, tryChange] of [
    [400, () => api.updateChildGroup(child, { ...root, name: 'North' })],
    [400, () => api.updateChildGroup(root, { ...root, name: 'North' })],
    [409, () => api.updateChildGroup(other, { ...project, name: 'Markets' })],
    [400, () => api.update(project, { id: root.id, name: 'New' })],
    [400, () => api.update(project, { description: 'Missing name' })],
    [400, () => api.update(project, { name: ' ' })],
    [404, () => api.updateRoot({ id: 'absent', name: 'Archived' })],
  ]) {
    await assert.rejects(tryChange, (e) => e.response?.status === expected);
    assert.deepEqual(await snapshot(), initial);
  }
  await api.update(project, { name: 'Markets' });
  const saved = await api.findOne(project);
  assert.equal(saved.description, undefined);
  assert.deepEqual(saved.attributes, { region: ['north'] });
});
test('moved groups and descendant mappings survive SQLite restart, export and re-import', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'groups-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'directory.db') };
  const first = await fixture(null, { storage });
  const { admin } = first;
  const { id } = await tenant(admin);
  const api = admin.groups;
  const root = await api.create({ name: 'Old' });
  const next = await api.create({ name: 'New' });
  const project = await api.createChildGroup(root, { name: 'Research', description: 'Field work' });
  const team = await api.createChildGroup(project, { name: 'Staff', attributes: { kind: ['employees'] } });
  await admin.users.addToGroup({ id, groupId: team.id });
  await admin.roles.create({ name: 'researcher' });
  await api.addRealmRoleMappings({
    ...team,
    roles: [await admin.roles.findOneByName({ name: 'researcher' })],
  });
  await api.updateChildGroup(next, { ...project, name: 'Research' });
  await first.server.close();
  const { admin: after } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  after.setConfig({ realmName: 'teams' });
  assert.deepEqual(await after.groups.listSubGroups({ parentId: root.id }), []);
  const [member] = await after.users.listGroups({ id, briefRepresentation: false });
  assert.equal(member.path, '/New/Research/Staff');
  assert.deepEqual(member.realmRoles, ['researcher']);
  const exported = await after.realms.export({ realm: 'teams', exportGroupsAndRoles: true });
  await after.realms.create({
    realm: 'restored',
    enabled: true,
    groups: exported.groups,
    roles: exported.roles,
  });
  after.setConfig({ realmName: 'restored' });
  const [copy] = await after.groups.find({ search: 'Staff', briefRepresentation: false });
  assert.equal(copy.name, 'New');
  assert.equal(copy.subGroups[0].description, 'Field work');
  const [staff] = copy.subGroups[0].subGroups;
  assert.equal(staff.path, member.path);
  assert.deepEqual(staff.realmRoles, member.realmRoles);
  assert.deepEqual(staff.attributes, member.attributes);
});
test('direct children use bounded pages and omit counts on request', async (t) => {
  const { admin } = await fixture(t);
  await tenant(admin);
  const root = await admin.groups.create({ name: 'Parent' });
  for (let i = 10; i >= 0; i--)
    await admin.groups.createChildGroup(root, { name: 'Item ' + String(i).padStart(2, '0') });
  assert.equal((await admin.groups.listSubGroups({ parentId: root.id })).length, 10);
  const [last] = await admin.groups.listSubGroups({ parentId: root.id, first: 10 });
  assert.equal(last.name, 'Item 10');
  assert.deepEqual(last.attributes, {});
  const response = await fetch(
    admin.baseUrl +
      '/admin/realms/teams/groups/' +
      root.id +
      '/children?subGroupsCount=false&briefRepresentation=true',
    { headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
  );
  assert.equal(response.status, 200);
  for (const item of await response.json()) {
    assert.equal(item.attributes, undefined);
    assert.equal(item.subGroupCount, undefined);
  }
});

test('opposing moves serialize to a single parent and a single child', async (t) => {
  const { admin } = await fixture(t);
  await concurrentMoves(admin);
});

test('group managers keep inherited administration grants restricted to realm administrators', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { id, password } = await tenant(admin);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const mapping = async (roleName) => ({
    clientUniqueId: management.id,
    roles: [await admin.clients.findRole({ id: management.id, roleName })],
  });
  await admin.users.addClientRoleMappings({ id, ...(await mapping('manage-users')) });
  const restricted = await admin.groups.create({ name: 'Administrators' });
  const destination = await admin.groups.createChildGroup(restricted, { name: 'Review' });
  await admin.groups.addClientRoleMappings({ ...restricted, ...(await mapping('manage-realm')) });
  const source = await admin.groups.create({ name: 'Contributors' });
  const response = await post(baseUrl + '/realms/teams/protocol/openid-connect/token', {
    client_id: 'admin-cli',
    grant_type: 'password',
    username: 'alice',
    password,
  });
  assert.equal(response.status, 200);
  const authorization = 'Bearer ' + (await response.json()).access_token;
  const origin = baseUrl + '/admin/realms/teams/groups/';
  const view = await fetch(origin + restricted.id, { headers: { authorization } });
  assert.equal(view.status, 200);
  assert.deepEqual((await view.json()).clientRoles, {});
  const move = { ...source, name: 'Contributors' };
  const result = await fetch(origin + destination.id + '/children', {
    method: 'POST',
    headers: { authorization, 'content-type': 'application/json' },
    body: JSON.stringify(move),
  });
  assert.equal(result.status, 403);
  assert.equal((await admin.groups.findOne(source)).path, '/Contributors');
  await admin.groups.updateChildGroup(destination, move);
  assert.equal((await admin.groups.findOne(source)).path, '/Administrators/Review/Contributors');
});
