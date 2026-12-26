import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture, post } from './fixture.mjs';
import { grant_type } from './authorization-contract.mjs';
import { ownerFixture } from './uma-owner-contract.mjs';

async function setup(t) {
  const { admin } = await fixture(t);
  const data = await ownerFixture(admin, 'teams');
  const { c, resource, call, a, url, make, res } = data;
  const change = (patch) =>
    admin.clients.updateResource({ ...c, resourceId: resource }, { ...res, ...patch });
  const save = async (extra = {}) => {
    const [code, p] = await make({ name: 'View', users: ['bob'], scopes: ['view'], ...extra });
    assert.equal(code, 200);
    const item = (method, body) => call(a, url + '/' + p.id, method, body);
    return { p, item };
  };
  return { admin, ...data, change, save };
}

test('Policy writes enforce ownership, scope names and strict conditions atomically', async (t) => {
  const { save, admin, c, a, bob, call, url, resource, view, direct, make } = await setup(t);
  const { p, item } = await save({ owner: bob.id });
  assert.notEqual(p.owner, bob.id);
  for (const invalid of [
    { scopes: [view.id] },
    { users: ['missing'] },
    { groups: ['/missing'] },
    { roles: ['other'] },
    { clients: ['other'] },
    { condition: 'unsupported' },
    { policies: ['other'] },
    { resources: [resource, 'other'] },
    { decisionStrategy: 'invalid' },
  ]) {
    assert.equal((await item('PUT', { ...p, ...invalid }))[0], 400);
    assert.deepEqual(await item(), [200, p]);
  }
  assert.equal((await call(a, url + '/' + resource, 'GET'))[0], 404);
  assert.equal((await direct())[0], 200);
  for (const output of [await admin.clients.getResourceServer(c), await admin.clients.exportResource(c)]) {
    assert.equal(Object.hasOwn(output, 'ownerPolicies'), false);
    assert.equal(JSON.stringify(output).includes(p.id), false);
  }
  assert.deepEqual(
    (await Promise.all([make({ name: 'More', users: ['alice'] }), make({ name: 'More', users: ['bob'] })]))
      .map(([s]) => s)
      .sort(),
    [200, 409],
  );
  assert.deepEqual((await call(a, url + '?first=1&max=1'))[1], [p]);
});

test('Restoring a scope, a resource owner or management setting cannot revive a revoked grant', async (t) => {
  const { save, change, edit, view, bob, direct, make } = await setup(t);
  const { item } = await save({ scopes: [] });
  assert.deepEqual((await item())[1].scopes.sort(), ['edit', 'view']);
  await change({ scopes: [edit] });
  assert.deepEqual((await item())[1].scopes, ['edit']);
  await change({ scopes: [view, edit] });
  assert.equal((await direct())[0], 403);
  await change({ scopes: [view] });
  assert.equal((await item())[0], 404);
  for (const patch of [{ owner: { id: bob.id } }, { ownerManagedAccess: false }]) {
    const { item } = await save();
    assert.equal((await direct())[0], 200);
    await change(patch);
    assert.equal((await make({ name: 'Other', users: ['bob'] }))[0], 400);
    await change({});
    assert.equal((await direct())[0], 403);
    assert.equal((await item())[0], 404);
  }
});

test('Owner policies recheck membership, strategy and revocation during RPT refresh', async (t) => {
  const { admin, save, bob, direct, reader, resource, root } = await setup(t);
  const { id: groupId } = await admin.groups.create({ name: 'Editors' });
  const { p, item } = await save({ groups: ['Editors'] });
  assert.deepEqual(p.groups, ['/Editors']);
  assert.equal((await direct())[0], 403);
  const membership = { id: bob.id, groupId };
  await admin.users.addToGroup(membership);
  const issue = await post(
    root + 'token',
    { grant_type, audience: 'reports', permission: resource + '#view' },
    { authorization: 'Bearer ' + reader },
  );
  assert.equal(issue.status, 200);
  const rpt = await issue.json();
  const refresh = (refresh_token) =>
    post(root + 'token', { client_id: 'portal', grant_type: 'refresh_token', refresh_token });
  await admin.users.delFromGroup(membership);
  assert.equal((await refresh(rpt.refresh_token)).status, 400);
  assert.equal((await item('PUT', { ...p, decisionStrategy: 'AFFIRMATIVE' }))[0], 201);
  const renewed = await refresh(rpt.refresh_token);
  assert.equal(renewed.status, 200);
  assert.equal((await item('DELETE'))[0], 204);
  assert.equal((await refresh((await renewed.json()).refresh_token)).status, 400);
});

test('A policy applies only to the selected resource and keeps the same subject through a rename', async (t) => {
  const { admin, save, c, alice, bob, view, direct, resource } = await setup(t);
  const sibling = await admin.clients.createResource(c, {
    name: 'Sibling',
    scopes: [view],
    owner: { id: alice.id },
    ownerManagedAccess: true,
  });
  const { id } = await admin.groups.create({ name: 'Editors' });
  await admin.users.addToGroup({ id: bob.id, groupId: id });
  const { item } = await save({ groups: ['/Editors'] });
  assert.equal((await direct(sibling._id + '#view'))[0], 403);
  assert.equal((await direct(resource + '#view'))[0], 200);
  await admin.groups.update({ id }, { name: 'Reviewers' });
  assert.deepEqual((await item())[1].groups, ['/Reviewers']);
  await admin.groups.del({ id });
  const replacement = await admin.groups.create({ name: 'Reviewers' });
  await admin.users.addToGroup({ id: bob.id, groupId: replacement.id });
  assert.equal((await direct())[0], 403);
});
