import { strict as assert } from 'node:assert';
import { masterAdmin, tenant, post } from './fixture.mjs';
import { randomUUID } from 'node:crypto';
import { grant_type } from './authorization-contract.mjs';
export async function sharingFixture(admin, realm) {
  const base = admin.baseUrl,
    alice = await tenant(admin, realm),
    issuer = base + '/realms/' + realm,
    root = issuer + '/protocol/openid-connect/';
  const bobpass = randomUUID(),
    bob = await admin.users.create({
      username: 'bob',
      enabled: true,
      firstName: 'B',
      lastName: 'Jones',
      email: 'bob@example.org',
      credentials: [{ type: 'password', value: bobpass, temporary: false }],
    });
  const client_id = 'reports',
    client_secret = randomUUID(),
    c = await admin.clients.create({
      clientId: client_id,
      secret: client_secret,
      authorizationServicesEnabled: true,
      directAccessGrantsEnabled: true,
      serviceAccountsEnabled: true,
    });
  await admin.clients.create({ clientId: 'portal', publicClient: true, directAccessGrantsEnabled: true });
  const token = async (body) => (await (await post(root + 'token', body)).json()).access_token;
  const login = (username, password) =>
    token({ grant_type: 'password', client_id: 'portal', username, password });
  const owner = await login('alice', alice.password),
    reader = await login('bob', bobpass),
    pat = await token({ grant_type: 'client_credentials', client_id, client_secret });
  const protect = issuer + '/authz/protection/',
    collection = issuer + '/account/resources',
    tickets = protect + 'permission/ticket';
  const call = async (bearer, url, method = 'GET', body) => {
    const r = await fetch(url, {
      method,
      headers: {
        authorization: 'Bearer ' + bearer,
        accept: 'application/json',
        'content-type': 'application/json',
      },
      body: JSON.stringify(body),
    });
    const txt = await r.text();
    return [r.status, txt ? JSON.parse(txt) : null];
  };
  const view = await admin.clients.createAuthorizationScope(c, { name: 'view' }),
    edit = await admin.clients.createAuthorizationScope(c, { name: 'edit' });
  const res = await admin.clients.createResource(c, {
      name: 'Report',
      uris: ['/report'],
      owner: { id: alice.id },
      ownerManagedAccess: true,
      scopes: [view, edit],
    }),
    resource = res._id,
    item = collection + '/' + resource;
  const get = (path = '', who = owner) => call(who, collection + path);
  const update = async (value) => admin.realms.update({ realm }, { userManagedAccessAllowed: value });
  const share = (scopes) => call(owner, item + '/permissions', 'PUT', [{ username: 'bob', scopes }]);
  const request = async (scopes = ['view', 'edit'], extra = {}, who = reader) => {
    const [status, x] = await call(pat, protect + 'permission', 'POST', [
      { resource_id: resource, resource_scopes: scopes },
    ]);
    if (status !== 201) throw Error('ticket ' + status);
    let z = await post(
      root + 'token',
      { grant_type, ticket: x.ticket, response_mode: 'permissions', ...extra },
      { authorization: 'Bearer ' + who },
    );
    return [z.status, await z.json()];
  };
  const direct = async (permission = resource + '#view', who = reader) => {
    const z = await post(
      root + 'token',
      {
        grant_type,
        audience: client_id,
        ...(permission ? { permission } : {}),
        response_mode: 'permissions',
      },
      { authorization: 'Bearer ' + who },
    );
    return [z.status, await z.json()];
  };

  return {
    realm,
    alice,
    bob,
    bobpass,
    c,
    issuer,
    root,
    client_id,
    client_secret,
    owner,
    reader,
    pat,
    protect,
    collection,
    tickets,
    call,
    view,
    edit,
    res,
    resource,
    item,
    get,
    update,
    share,
    request,
    direct,
  };
}

export async function sharingContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'sharing-' + randomUUID();
  try {
    const {
      alice,
      bob,
      owner,
      reader,
      pat,
      call,
      tickets,
      view,
      edit,
      resource,
      item,
      get,
      update,
      share,
      request,
      direct,
    } = await sharingFixture(admin, realm);
    const count = (query = '') => call(pat, tickets + '/count' + query);
    const pending = '/' + resource + '/permissions/requests',
      approved = '/' + resource + '/permissions';
    const denied = [403, { error: 'access_denied', error_description: 'not_authorized' }];
    const allowed = [200, [{ rsid: resource, rsname: 'Report', scopes: ['view'] }]];
    assert.equal((await get())[0], 403);
    await update(true);
    assert.equal((await admin.realms.findOne({ realm })).userManagedAccessAllowed, true);
    const [status, owned] = await get('?name=epOR');
    assert.equal(status, 200);
    assert.equal(owned.length, 1);
    assert.equal(owned[0]._id, resource);
    assert.equal(owned[0].client.clientId, 'reports');
    assert.deepEqual(owned[0].scopes.map((s) => s.name).sort(), ['edit', 'view']);
    assert.deepEqual(await get('/' + resource), [200, owned[0]]);
    assert.equal((await get('/' + resource, reader))[0], 400);
    assert.equal((await get('/' + resource + '/user?value=bob'))[0], 403);
    assert.deepEqual(await direct(), denied);
    assert.deepEqual(await request(['view'], { submit_request: 'false' }), denied);
    assert.deepEqual(await count(), [200, 0]);
    for (let i = 0; i < 2; i++)
      assert.deepEqual(await request(), [
        403,
        { error: 'access_denied', error_description: 'request_submitted' },
      ]);
    assert.deepEqual(await count('?requester=bob&granted=false'), [200, 2]);
    assert.equal((await get('/pending-requests', reader))[1].length, 2);
    const [requestsStatus, people] = await get(pending);
    assert.equal(requestsStatus, 200);
    assert.equal(people.length, 1);
    assert.equal(people[0].username, 'bob');
    assert.deepEqual(people[0].scopes.sort(), ['edit', 'view']);
    assert.equal((await get('/' + resource + '/user?value=bob%40example.org'))[1].id, bob.id);
    const [listed, rows] = await call(
      pat,
      tickets + '?returnNames=true&scopeId=view&owner=alice&resourceId=' + resource,
    );
    assert.equal(listed, 200);
    assert.equal(rows.length, 1);
    const id = rows[0].id;
    assert.ok(id);
    const ticket = { id, owner: alice.id, requester: bob.id, resource, scope: view.id, granted: false };
    assert.deepEqual(rows[0], {
      ...ticket,
      ownerName: 'alice',
      requesterName: 'bob',
      scopeName: 'view',
      resourceName: 'Report',
    });
    assert.deepEqual(await share(['view']), [204, null]);
    assert.deepEqual(await get(pending), [200, []]);
    assert.deepEqual(await call(pat, tickets), [200, [{ ...ticket, granted: true }]]);
    assert.deepEqual(await direct(), allowed);
    assert.deepEqual(await direct('Report#view'), allowed);
    assert.deepEqual(await direct(resource + '#edit'), denied);
    assert.deepEqual(await request(), allowed);
    assert.deepEqual((await get(pending))[1][0].scopes, ['edit']);
    assert.deepEqual((await get(approved))[1][0].scopes, ['view']);
    assert.deepEqual((await get('/shared-with-others'))[1][0].permissions, (await get(approved))[1]);
    assert.deepEqual((await get('/shared-with-me', reader))[1][0].scopes, [{ name: 'view' }]);
    assert.equal(
      (
        await call(owner, item + '/permissions', 'PUT', [{ username: 'bob@example.org', scopes: [edit.id] }])
      )[0],
      204,
    );
    assert.deepEqual(await direct(), denied);
    assert.equal((await direct(resource + '#edit'))[0], 200);
    assert.deepEqual(await share([]), [204, null]);
    assert.deepEqual(await count(), [200, 0]);
    const body = { resource, scopeName: 'view', requesterName: 'bob' };
    const [created, row] = await call(pat, tickets, 'POST', body);
    assert.equal(created, 200);
    assert.deepEqual(row, { ...ticket, id: row.id });
    assert.equal((await call(pat, tickets, 'POST', body))[0], 400);
    assert.deepEqual(await call(pat, tickets, 'PUT', { id: row.id, granted: true }), [204, null]);
    assert.deepEqual(await direct(), allowed);
    await update(false);
    assert.equal((await get())[0], 403);
    assert.deepEqual(await direct(), allowed);
    assert.deepEqual(await call(pat, tickets, 'PUT', { id: row.id, granted: false }), [204, null]);
    assert.deepEqual(await count(), [200, 0]);
    const [code, grant] = await call(pat, tickets, 'POST', {
      resource,
      scope: view.id,
      requester: bob.id,
      granted: true,
    });
    assert.equal(code, 200);
    assert.equal(grant.granted, true);
    assert.deepEqual(await call(pat, tickets + '/' + grant.id, 'DELETE'), [204, null]);
    assert.deepEqual(await direct(), denied);
    return 'Scoped access requested, approved, replaced and revoked';
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function concurrentShares(admin) {
  const realm = 'concurrent-sharing-' + randomUUID();
  try {
    const { call, pat, request, tickets, share, direct, owner, update } = await sharingFixture(admin, realm);
    await update(true);
    const all = await Promise.all(Array.from({ length: 6 }, () => request()));
    assert.ok(all.every(([code]) => code === 403));
    assert.deepEqual(await call(pat, tickets + '/count'), [200, 2]);
    assert.deepEqual(await share(['view']), [204, null]);
    await Promise.all([request(), request(), request()]);
    assert.deepEqual(await call(pat, tickets + '/count?granted=true'), [200, 1]);
    assert.deepEqual(await call(pat, tickets + '/count?granted=false'), [200, 1]);
    assert.equal((await direct())[0], 200);
    await request(['edit'], {}, owner);
    assert.deepEqual(await call(pat, tickets + '/count'), [200, 2]);
    return 'Concurrent requests kept each grant and recorded each outstanding scope once';
  } finally {
    await admin.realms.del({ realm });
  }
}
