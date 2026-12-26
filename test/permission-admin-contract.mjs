import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin } from './fixture.mjs';
import { selectionFixture, checkPermissions } from './uma-selection-contract.mjs';
export async function permissionAdminContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'bindings-' + randomUUID();
  try {
    const { api, c, first, template, second, permission, call, add, allow, free, view, edit, type, send } =
      await selectionFixture(admin, realm);
    const root = base + '/admin/realms/' + realm + '/clients/' + c.id + '/authz/resource-server/';
    const request = async (path, query, method, body) =>
      call(await admin.getAccessToken(), root + path + '?' + new URLSearchParams(query), method, body);
    const list = async (query, path = 'permission') => {
      const [s, b] = await request(path, query);
      assert.equal(s, 200);
      return b;
    };
    const ids = (items) => items.map((p) => p.id).sort();
    const link = { ...c, permissionId: permission.id };
    const policies = ids(await api.getAssociatedPolicies(link));
    const body = {
      type: 'scope',
      name: 'Incompatible',
      resources: [template._id],
      scopes: [view.id, free.id],
      policies,
    };
    const invalid = ([status, result]) => {
      assert.equal(status, 400);
      assert.equal(result.error, 'invalid_request');
      assert.equal(
        result.error_description,
        'Scope [free] is not associated with any of the resources set to the permission',
      );
    };
    invalid(await request('permission/scope', {}, 'POST', body));
    assert.deepEqual(await list({ name: 'Incompatible' }), []);
    invalid(
      await request('permission/scope/' + permission.id, {}, 'PUT', {
        ...body,
        id: permission.id,
        name: permission.name,
      }),
    );
    assert.deepEqual(ids(await api.getAssociatedScopes(link)), [edit.id, view.id].sort());
    checkPermissions(await send('Template#edit'), { Template: 'edit' });
    invalid(await request('permission/scope', {}, 'POST', { ...body, resources: [first._id] }));
    const inherited = await allow('Inherited scope', [edit], [first, second]);
    const separate = await add('Other scope', [free], null, [], 'separate');
    const union = await allow('Across resources', [view, free], [template, separate]);
    const typed = await api.createPermission(
      { ...c, type: 'scope' },
      { name: 'Typed permission', type: 'scope', resourceType: type, scopes: [free.id], policies },
    );
    assert.deepEqual(ids(await list({ resourceType: type })), [typed.id]);
    assert.deepEqual(ids(await list({ resourceType: 'unrelated' })), []);
    assert.deepEqual(ids(await list({ policyId: inherited.id })), [inherited.id]);
    assert.deepEqual(ids(await list({ resource: 'Templ', scope: 'vie' })), [permission.id, union.id].sort());
    assert.deepEqual(ids(await list({ resource: first._id, scope: edit.id })), [inherited.id]);
    for (const query of [{ resource: 'missing' }, { scope: 'missing' }])
      assert.deepEqual(await request('permission', query), [204, null]);
    for (const path of ['permission', 'policy']) {
      const [record] = await list({ policyId: union.id, fields: '*' }, path);
      assert.equal(record.id, union.id);
      assert.deepEqual(record.resources.sort(), [template._id, separate._id].sort());
      assert.deepEqual(record.scopes.sort(), [view.id, free.id].sort());
      assert.deepEqual(ids(record.scopesData), record.scopes);
      assert.deepEqual(record.resourcesData.map((r) => r._id).sort(), record.resources);
      const baseResource = record.resourcesData.find((r) => r._id === template._id);
      assert.equal(baseResource.owner.id, c.id);
      assert.equal(baseResource.type, type);
      assert.deepEqual(ids(baseResource.scopes), [view.id, edit.id].sort());
      assert.equal(Object.hasOwn(record, 'policies'), false);
      const [compact] = await list({ policyId: union.id }, path);
      assert.equal(Object.hasOwn(compact, 'resourcesData'), false);
    }
    const [info] = await list({ policyId: typed.id, fields: '*' });
    assert.deepEqual(info.resources, []);
    assert.equal(info.resourceType, type);
    assert.equal(Object.hasOwn(info, 'resourcesData'), false);
    assert.deepEqual(ids(info.scopesData), [free.id]);
    const blank = await allow('Draft permission', [], [template]);
    assert.deepEqual(await api.getAssociatedScopes({ ...c, permissionId: blank.id }), []);
    return 'Permission scope bindings, rejected updates, typed filters and expanded admin representations passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
