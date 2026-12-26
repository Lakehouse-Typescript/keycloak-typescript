import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post } from './fixture.mjs';
import { sharingFixture } from './sharing-contract.mjs';
import { grant_type } from './authorization-contract.mjs';
export async function selectionFixture(admin, realm) {
  const f = await sharingFixture(admin, realm);
  const { c, alice, bob, root, reader, client_id, call, pat, protect, view, edit } = f;
  const api = admin.clients,
    type = 'urn:example:invoice';
  const add = (name, scopes, owner, uris = [], kind = type) =>
    api.createResource(c, { name, type: kind, uris, scopes, ...(owner ? { owner: { id: owner } } : {}) });
  const template = await add('Template', [view, edit], null, ['/invoices/*']);
  const first = await add('Alice invoice', [], alice.id, ['/invoices/a']);
  const second = await add('Bob invoice', [view], bob.id, ['/invoices/b']);
  const free = await api.createAuthorizationScope(c, { name: 'free' });
  const who = await api.createPolicy({ ...c, type: 'user' }, { type: 'user', name: 'Bob', users: [bob.id] });
  const allow = (name, scopes, resources = []) =>
    api.createPermission(
      { ...c, type: 'scope' },
      {
        type: 'scope',
        name,
        policies: [who.id],
        scopes: scopes.map((s) => s.id),
        resources: resources.map((r) => r._id),
      },
    );
  const permission = await allow('Invoice access', [view, edit], [template]);
  const send = async (key, extra = {}, mode = 'permissions', bearer = reader) => {
    const response = await post(
      root + 'token',
      {
        grant_type,
        ...(mode ? { response_mode: mode } : {}),
        ...(extra.ticket ? { submit_request: 'false' } : { audience: client_id }),
        ...(key ? { permission: key } : {}),
        ...extra,
      },
      { authorization: 'Bearer ' + bearer },
    );
    return [response.status, await response.json()];
  };
  const ticket = (resource_id, resource_scopes) =>
    call(pat, protect + 'permission', 'POST', [{ resource_id, resource_scopes }]);
  const redeem = async (key, scopes) => {
    const [status, v] = await ticket(key, scopes);
    assert.equal(status, 201);
    return send(null, { ticket: v.ticket });
  };
  return { ...f, api, type, template, first, second, free, permission, allow, add, send, ticket, redeem };
}
const names = (items) => items.map((r) => r.name).sort();
export function checkPermissions([status, body], expected) {
  assert.equal(status, 200, body.error);
  assert.deepEqual(
    body.map((p) => [p.rsname ?? '', p.scopes.slice().sort().join(',')]).sort(),
    Object.entries(expected).sort(),
  );
}
export async function selectionContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'select-' + randomUUID();
  try {
    const {
      api,
      c,
      type,
      template,
      first,
      resource,
      second,
      free,
      permission,
      allow,
      add,
      send,
      ticket,
      redeem,
      view,
      edit,
      call,
      pat,
      protect,
    } = await selectionFixture(admin, realm);
    const both = 'edit,view';
    const error = ([s, b], code) => {
      assert.equal(s, 400);
      assert.equal(b.error, code);
    };
    const expected = { Template: both, 'Alice invoice': both, 'Bob invoice': both };
    for (const [prefix, grants] of [
      ['resource-type:', { Template: both }],
      ['resource-type-any:', expected],
      ['resource-type-owner:', { 'Bob invoice': both }],
      ['resource-type-instance:', { 'Alice invoice': both, 'Bob invoice': both }],
    ])
      checkPermissions(await send(prefix + type), grants);
    checkPermissions(await send(null), { Template: both, 'Bob invoice': 'view' });
    checkPermissions(await send('Bob invoice#edit'), { 'Bob invoice': 'edit' });
    checkPermissions(await send(first._id + '#view'), { 'Alice invoice': 'view' });
    checkPermissions(await send('Template#view', { scope: 'edit' }), { Template: both });
    checkPermissions(await send('Template#unknown,edit'), { Template: 'edit' });
    checkPermissions(await send('Template', { scope: 'edit' }), { Template: 'edit' });
    error(await send('Alice invoice#view'), 'invalid_resource');
    error(await send('Report#view'), 'invalid_resource');
    error(await send('Template#unknown'), 'invalid_scope');
    assert.equal((await send('resource-type:unknown'))[0], 403);
    assert.equal((await send(template._id + '#free'))[0], 403);
    const [issued, grant] = await send('Template#view', {}, null);
    assert.equal(issued, 200);
    const rpt = grant.access_token;
    checkPermissions(await send(null, { rpt }), { Template: 'view' });
    checkPermissions(await send('Template#edit', { rpt }), { Template: both });
    for (const key of [
      resource + '#view',
      template._id + '#free',
      'resource-type:' + type + '#view',
      '#view',
    ])
      assert.equal((await send(key, { rpt }))[0], 403);
    const linked = await api.listPermissionsByResource({ ...c, resourceId: first._id });
    assert.ok(linked.some((p) => p.id === permission.id));
    assert.deepEqual(names(await api.listScopesByResource({ ...c, resourceName: second._id })), [
      'edit',
      'view',
    ]);
    checkPermissions(await redeem('Template', ['view']), { Template: 'view' });
    checkPermissions(await redeem(first._id, ['edit']), { 'Alice invoice': 'edit' });
    error(await ticket('Alice invoice', ['edit']), 'invalid_resource_id');
    error(await ticket(undefined, []), 'invalid_resource_id');
    error(await ticket(undefined, ['missing']), 'invalid_scope');
    error(await ticket('Template', ['view', 'missing']), 'invalid_scope');
    await allow('Any scope', [view, edit, free]);
    assert.deepEqual(await send('#free'), [200, [{ scopes: ['free'] }]]);
    assert.deepEqual(await redeem(undefined, ['free']), [200, [{ scopes: ['free'] }]]);
    const [code, pending] = await ticket(undefined, ['edit']);
    assert.equal(code, 201);
    await add('Late invoice', [edit], null, [], 'late');
    checkPermissions(await send(null, { ticket: pending.ticket }), {
      Template: 'edit',
      Report: 'edit',
      'Late invoice': 'edit',
    });
    const patterns = [
      ['One', '/invoices/{id}'],
      ['PDF', '/invoices/*.pdf'],
      ['Prefix', '/invoices/pre-{id}'],
      ['With extension', '/invoices/{id}.zip'],
      ['Items', '/invoices/{id}/items/*'],
      ['Line', '/invoices/{id}/items/{n}'],
      ['Fixed', '/invoices/123/items/*'],
    ];
    for (const [name, uri] of patterns) await add(name, [view], null, [uri], 'path');
    const uriOptions = { permission_resource_format: 'uri', permission_resource_matching_uri: 'true' };
    for (const [uri, name] of [
      ['/invoices', 'Template'],
      ['/invoices/a', 'Alice invoice'],
      ['/invoices/12', 'One'],
      ['/invoices/x/33.pdf', 'PDF'],
      ['/invoices/12.pdf', 'One'],
      ['/invoices/8.zip', 'One'],
      ['/invoices/pre-9', 'Prefix'],
      ['/invoices/12/items/2', 'Line'],
      ['/invoices/123/items/2', 'Fixed'],
      ['/invoices/12/items/3/4', 'Items'],
      ['/invoices/11/../12', 'One'],
      ['/invoices/12;v=1?draft=true', 'One'],
      ['/invoices/11/', 'One'],
    ]) {
      const result = await send(uri + '#view', uriOptions);
      checkPermissions(result, { [name]: 'view' });
      const ids = await call(pat, protect + 'resource_set?matchingUri=true&uri=' + encodeURIComponent(uri));
      assert.deepEqual(ids, [200, [result[1][0].rsid]]);
      assert.deepEqual(names(await api.listResources({ ...c, uri, matchingUri: true })), [name]);
    }
    error(await send('/invoices/12#view', { permission_resource_format: 'uri' }), 'invalid_resource');
    error(await send('/MISSING#view', uriOptions), 'invalid_resource');
    for (const uri of ['/invalid/{', '/invalid/{}', '/invalid/*/path'])
      await assert.rejects(add('Bad path', [view], null, [uri]), (e) => e.response?.status === 400);
    return 'Typed resources, inherited permissions, name and scope tickets, URI matching and precedence passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
