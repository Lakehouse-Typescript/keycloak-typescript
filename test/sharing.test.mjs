import Database from 'better-sqlite3';
import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeJwt } from 'jose';
import { fixture, post } from './fixture.mjs';
import { sharingFixture, concurrentShares } from './sharing-contract.mjs';
import { grant_type } from './authorization-contract.mjs';

async function setup(t, options) {
  const local = await fixture(t, options);
  const data = await sharingFixture(local.admin, 'teams');
  await data.update(true);
  return { ...local, ...data };
}
test('Concurrent permission requests keep a single ticket per scope and preserve approvals', async (t) => {
  const { admin } = await fixture(t);
  await concurrentShares(admin);
});
test('Only owners can replace shares and invalid batches roll back together', async (t) => {
  const { call, owner, reader, item, admin, c, share, direct, resource, get } = await setup(t);
  await admin.clients.createAuthorizationScope(c, { name: 'detached' });
  assert.deepEqual(await share(['view']), [204, null]);
  const replace = (user, changes) => call(user, item + '/permissions', 'PUT', changes);
  const edit = { username: 'bob', scopes: ['edit'] };
  assert.equal((await replace(reader, [edit]))[0], 400);
  assert.equal((await replace(owner, [edit, { username: 'bob', scopes: ['detached'] }]))[0], 400);
  assert.equal((await direct())[0], 200);
  assert.equal((await direct(resource + '#edit'))[0], 403);
  assert.deepEqual(await get('/shared-with-me?name=absent', reader), [200, []]);
  assert.equal((await get('/' + resource + '/user?value=nobody'))[0], 204);
});
test('Old permission tickets and grants stop following a transferred resource', async (t) => {
  const {
    admin,
    c,
    alice,
    bob,
    pat,
    call,
    res,
    view,
    edit,
    resource,
    protect,
    reader,
    tickets,
    root,
    share,
    direct,
  } = await setup(t);
  const change = (body) =>
    admin.clients.updateResource({ id: c.id, resourceId: resource }, { ...res, ...body });
  await share(['view', 'edit']);
  await change({ scopes: [edit] });
  await change({ scopes: [view, edit] });
  assert.equal((await direct())[0], 403);
  assert.equal((await direct(resource + '#edit'))[0], 200);
  const [, token] = await call(pat, protect + 'permission', 'POST', [
    { resource_id: resource, resource_scopes: ['view'] },
  ]);
  await change({ owner: { id: bob.id } });
  const old = await post(
    root + 'token',
    { grant_type, ticket: token.ticket },
    { authorization: 'Bearer ' + reader },
  );
  assert.equal((await old.json()).error, 'invalid_ticket');
  await change({ owner: { id: alice.id } });
  assert.deepEqual(await call(pat, tickets), [200, []]);
  assert.equal((await direct(resource + '#edit'))[0], 403);
  await share(['view']);
  await change({ ownerManagedAccess: false });
  await change({ ownerManagedAccess: true });
  assert.deepEqual(await call(pat, tickets), [200, []]);
  await share(['view']);
  await admin.users.del({ id: bob.id });
  assert.deepEqual(await call(pat, tickets), [200, []]);
});
test('Matching resource names stay isolated by client, owner and scope', async (t) => {
  const { admin, c, view, share, direct, resource, reader, root, alice } = await setup(t);
  const other = await admin.users.create({ username: 'other', enabled: true });
  const second = await admin.clients.createResource(c, {
    name: 'Report',
    scopes: [view],
    owner: { id: other.id },
    ownerManagedAccess: true,
  });
  await share(['view']);
  assert.equal((await direct(second._id + '#view'))[0], 403);
  for (const selector of ['Report#view', null, '#view']) {
    const [status, permissions] = await direct(selector);
    assert.equal(status, 200);
    assert.deepEqual(permissions, [{ rsid: resource, rsname: 'Report', scopes: ['view'] }]);
  }
  const third = await admin.clients.create({
    clientId: 'other',
    serviceAccountsEnabled: true,
    authorizationServicesEnabled: true,
  });
  const scope = await admin.clients.createAuthorizationScope(third, { name: 'view' });
  await admin.clients.createResource(third, {
    name: 'Report',
    scopes: [scope],
    owner: { id: alice.id },
    ownerManagedAccess: true,
  });
  const denied = await post(
    root + 'token',
    { grant_type, audience: 'other', permission: 'Report#view' },
    { authorization: 'Bearer ' + reader },
  );
  assert.equal(denied.status, 400);
  assert.equal((await denied.json()).error, 'invalid_resource');
});
test('A persistent share survives restart and revocation is enforced on RPT renewal', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'uma-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'grant.db') };
  const { server, bootstrapAdmin, baseUrl, root, share, reader, resource, request, call, pat, tickets } =
    await setup(null, { storage });
  let rpt;
  try {
    await share(['view']);
    const issued = await post(
      root + 'token',
      { grant_type, audience: 'reports', permission: resource + '#view' },
      { authorization: 'Bearer ' + reader },
    );
    rpt = await issued.json();
    assert.ok(rpt.refresh_token);
  } finally {
    await server.close();
  }
  await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) });
  const renew = (refresh_token) =>
    post(root + 'token', { grant_type: 'refresh_token', client_id: 'portal', refresh_token });
  const refreshed = await (await renew(rpt.refresh_token)).json();
  assert.deepEqual(decodeJwt(refreshed.access_token).authorization.permissions[0].scopes, ['view']);
  assert.deepEqual(await share([]), [204, null]);
  assert.equal((await renew(refreshed.refresh_token)).status, 400);
  assert.equal((await request(['edit'], { rpt: refreshed.access_token }))[0], 403);
  assert.deepEqual(
    (await call(pat, tickets + '?returnNames=true'))[1].map((t) => t.scopeName),
    ['edit'],
  );
});
test('Migration keeps existing resource owners and starts with an empty permission list', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'uma-upgrade-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'migrate.db') };
  const { server, baseUrl, bootstrapAdmin, get, pat, call, tickets, resource, share, direct } = await setup(
    null,
    { storage },
  );
  await server.close();
  const db = new Database(storage.filename);
  try {
    db.exec("DROP TABLE uma_permissions; DELETE FROM knex_migrations WHERE name='048-uma-permissions'");
  } finally {
    db.close();
  }
  await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) });
  assert.equal((await get())[1][0]._id, resource);
  assert.deepEqual(await call(pat, tickets), [200, []]);
  assert.deepEqual(await share(['view']), [204, null]);
  assert.equal((await direct())[0], 200);
});
