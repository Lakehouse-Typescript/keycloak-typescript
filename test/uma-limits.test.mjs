import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './fixture.mjs';
import { selectionFixture, checkPermissions } from './uma-selection-contract.mjs';
async function setup(t) {
  const { admin } = await fixture(t);
  return selectionFixture(admin, 'limits');
}

test('Invalid integer limits leave the one-use permission ticket available', async (t) => {
  const { template, ticket, send } = await setup(t);
  const [created, value] = await ticket(template._id, ['view']);
  assert.equal(created, 201);
  for (const limit of ['', ' ', '1.5', '1e3', '0x10', '2147483648', '-2147483649']) {
    const [status, body] = await send(null, { ticket: value.ticket, response_permissions_limit: limit });
    assert.equal(status, 400);
    assert.equal(body.error, 'invalid_request');
  }
  checkPermissions(await send(null, { ticket: value.ticket, response_permissions_limit: '+001' }), {
    Template: 'view',
  });
  assert.equal((await send(null, { ticket: value.ticket }))[1].error, 'invalid_ticket');
});

test('Permission selection limits owner submissions to evaluated requests', async (t) => {
  const { resource, template, call, protect, tickets, pat, send } = await setup(t);
  const limited = async (ids, limit) => {
    const [code, body] = await call(
      pat,
      protect + 'permission',
      'POST',
      ids.map((resource_id) => ({ resource_id, resource_scopes: ['view'] })),
    );
    assert.equal(code, 201);
    return send(null, { ticket: body.ticket, submit_request: 'true', response_permissions_limit: limit });
  };
  checkPermissions(await limited([template._id, resource], 1), { Template: 'view' });
  assert.deepEqual(await call(pat, tickets + '/count'), [200, 0]);
  assert.equal((await limited([resource, template._id], 1))[0], 403);
  assert.deepEqual(await call(pat, tickets + '/count'), [200, 1]);
  checkPermissions(await limited([resource, template._id], 2), { Template: 'view' });
  assert.deepEqual(await call(pat, tickets + '/count'), [200, 1]);
});

test('A typed selection evaluates each policy and keeps the next selector outside an exhausted limit', async (t) => {
  const { api, c, type, permission, send, view, allow, first, second } = await setup(t);
  await api.delPermission({ ...c, type: 'scope', permissionId: permission.id });
  await allow('Two instances', [view], [first, second]);
  checkPermissions(await send('resource-type-any:' + type + '#view', { response_permissions_limit: 1 }), {
    'Alice invoice': 'view',
    'Bob invoice': 'view',
  });
  assert.equal((await send('resource-type:' + type + '#view', { response_permissions_limit: 1 }))[0], 403);
});

test('An expanded permission query paginates before including linked records', async (t) => {
  const { api, c, template, view, free, allow, add } = await setup(t);
  const other = await add('Alternate', [free], null, [], 'other');
  await allow('First permission', [view], [template]);
  await allow('Second permission', [free], [other]);
  const compact = await api.findPermissions({ ...c, name: 'permission', max: 1 });
  assert.equal(compact.length, 1);
  assert.equal(compact[0].name, 'First permission');
  assert.equal(Object.hasOwn(compact[0], 'resourcesData'), false);
  const page = await api.findPermissions({ ...c, name: 'permission', fields: '*', first: 1, max: 1 });
  assert.equal(page.length, 1);
  assert.equal(page[0].name, 'Second permission');
  assert.deepEqual(
    page[0].resourcesData.map((r) => r._id),
    [other._id],
  );
  assert.deepEqual(
    page[0].scopesData.map((s) => s.id),
    [free.id],
  );
});
