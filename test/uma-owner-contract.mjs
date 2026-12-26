import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post } from './fixture.mjs';
import { sharingFixture } from './sharing-contract.mjs';

export async function ownerFixture(admin, realm) {
  const setup = await sharingFixture(admin, realm);
  const { alice, bobpass, root, client_id, client_secret, call, protect, resource } = setup;
  const login = async (username, password, client = client_id) => {
    const r = await post(root + 'token', {
      grant_type: 'password',
      client_id: client,
      ...(client === client_id ? { client_secret } : {}),
      username,
      password,
    });
    assert.equal(r.status, 200);
    return (await r.json()).access_token;
  };
  const a = await login('alice', alice.password),
    b = await login('bob', bobpass),
    url = protect + 'uma-policy';
  const make = (data, who = a, id = resource) => call(who, url + '/' + id, 'POST', data);
  return { ...setup, a, b, make, url, login };
}

export async function ownerContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'owner-' + randomUUID();
  try {
    const {
      a,
      b,
      url,
      call,
      c,
      make,
      owner,
      pat,
      issuer,
      resource,
      view,
      alice,
      bob,
      request,
      direct,
      login,
      bobpass,
    } = await ownerFixture(admin, realm);
    const doc = await (await fetch(issuer + '/.well-known/uma2-configuration')).json();
    assert.equal(doc.policy_endpoint, url);
    assert.equal((await call(owner, url))[0], 403);
    assert.deepEqual(await call(a, url), [200, []]);
    const input = {
      name: 'Readers',
      description: 'Portal readers',
      clients: ['portal'],
      users: ['bob'],
      scopes: ['view'],
    };
    for (const who of [b, pat]) assert.equal((await make(input, who))[0], 400);
    for (const extra of [
      { id: 'external' },
      { scopes: ['publish'] },
      { resources: ['other'] },
      { resourceType: 'all' },
    ]) {
      const [status, error] = await make({ ...input, ...extra });
      assert.equal(status, 400);
      assert.equal(error.error, 'invalid_request');
    }
    const [created, policy] = await make(input);
    assert.equal(created, 200);
    assert.ok(policy.id);
    assert.deepEqual(policy, {
      ...input,
      id: policy.id,
      type: 'uma',
      owner: alice.id,
      logic: 'POSITIVE',
      decisionStrategy: 'UNANIMOUS',
    });
    assert.equal((await make(input))[0], 409);
    const item = url + '/' + policy.id;
    assert.deepEqual(await call(a, item), [200, policy]);
    for (const q of [
      '',
      '?name=reaD',
      '?resource=Report',
      '?resource=' + resource,
      '?scope=view',
      '?scope=' + view.id,
    ]) {
      assert.deepEqual(await call(a, url + q), [200, [policy]]);
    }
    for (const q of ['?first=1', '?scope=edit', '?name=other'])
      assert.deepEqual(await call(a, url + q), [200, []]);
    for (const q of ['?resource=missing', '?scope=missing'])
      assert.deepEqual(await call(a, url + q), [204, null]);
    assert.deepEqual(await call(b, url), [200, []]);
    for (const method of ['GET', 'PUT', 'DELETE'])
      assert.equal((await call(b, item, method, method === 'PUT' ? input : undefined))[0], 400);
    assert.equal((await call(a, item, 'PUT', { ...policy, resources: ['other'] }))[0], 400);
    assert.deepEqual(await admin.clients.listPolicies(c), []);
    assert.deepEqual(await admin.clients.findPermissions(c), []);
    const permitted = (scope) => [200, [{ rsid: resource, rsname: 'Report', scopes: [scope] }]];
    assert.deepEqual(await direct(), permitted('view'));
    assert.deepEqual(await request(['view', 'edit'], { submit_request: 'false' }), permitted('view'));
    assert.equal((await direct(resource + '#edit'))[0], 403);
    assert.equal((await direct(undefined, b))[0], 403);
    assert.deepEqual(await direct(undefined, owner), permitted('view'));
    assert.equal((await direct(null))[0], 403);
    assert.equal((await direct('Report#view'))[0], 400);
    assert.deepEqual(await call(a, item, 'PUT', { ...policy, scopes: ['edit'] }), [201, null]);
    assert.equal((await direct())[0], 403);
    assert.deepEqual(await direct(resource + '#edit'), permitted('edit'));
    assert.deepEqual(await call(a, item, 'PUT', { ...policy, scopes: [] }), [201, null]);
    assert.deepEqual((await call(a, item))[1].scopes, []);
    assert.equal((await direct(resource + '#edit'))[0], 403);
    assert.deepEqual(await call(a, item, 'DELETE'), [204, null]);
    assert.equal((await call(a, item))[0], 404);
    assert.equal((await direct(resource + '#edit'))[0], 403);
    const { id: groupId } = await admin.groups.create({ name: 'Reviewers' });
    await admin.roles.create({ name: 'review' });
    const role = await admin.roles.findOneByName({ name: 'review' });
    await admin.groups.addRealmRoleMappings({ id: groupId, roles: [role] });
    const [code, review] = await make({ name: 'Review', roles: ['review'], groups: ['/Reviewers'] });
    assert.equal(code, 200);
    assert.deepEqual(review.scopes.sort(), ['edit', 'view']);
    assert.deepEqual(review.roles, ['review']);
    assert.deepEqual(review.groups, ['/Reviewers']);
    assert.equal((await direct())[0], 403);
    await admin.users.addToGroup({ id: bob.id, groupId });
    const member = await login('bob', bobpass, 'portal');
    assert.deepEqual(await direct(undefined, member), permitted('view'));
    const bare = await admin.clients.createResource(c, {
      name: 'Notes',
      owner: { id: alice.id },
      ownerManagedAccess: true,
    });
    const [bareCode, notes] = await make({ name: 'Notes access', users: ['bob'] }, a, bare._id);
    assert.equal(bareCode, 200);
    assert.deepEqual(notes.scopes, []);
    assert.deepEqual(await direct(bare._id), [200, [{ rsid: bare._id, rsname: 'Notes' }]]);
    const settings = await admin.clients.getResourceServer(c);
    await admin.clients.updateResourceServer(c, { ...settings, allowRemoteResourceManagement: false });
    assert.equal((await call(a, url + '/' + review.id))[0], 403);
    assert.equal((await make(input))[0], 403);
    await admin.clients.updateResourceServer(c, settings);
    await admin.users.del({ id: alice.id });
    assert.equal((await direct())[0], 400);
    assert.equal((await direct(bare._id))[0], 400);
    assert.deepEqual(await admin.clients.listResources(c), []);
    return 'Resource owners grant scoped access by user, client, group and role, then update and revoke it';
  } finally {
    await admin.realms.del({ realm });
  }
}
