import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeJwt } from 'jose';
import { fixture, post } from './fixture.mjs';
import { selectionFixture, checkPermissions } from './uma-selection-contract.mjs';
async function setup(t) {
  const { admin } = await fixture(t);
  const f = await selectionFixture(admin, 'selectors');
  const renew = (refresh_token) =>
    post(f.root + 'token', { client_id: 'portal', grant_type: 'refresh_token', refresh_token });
  return { ...f, admin, renew };
}
test('Inherited scopes follow the current template during redemption and renewal', async (t) => {
  const { first, template, api, c, view, type, send, ticket, renew } = await setup(t);
  const [code, pending] = await ticket(first._id, ['edit']);
  assert.equal(code, 201);
  const [status, issued] = await send(first._id + '#view,edit', {}, null);
  assert.equal(status, 200);
  await api.updateResource({ ...c, resourceId: template._id }, { name: 'Template', type, scopes: [view] });
  const [denied, body] = await send(null, { ticket: pending.ticket });
  assert.equal(denied, 400);
  assert.equal(body.error, 'invalid_ticket');
  const refreshed = await renew(issued.refresh_token);
  assert.equal(refreshed.status, 200);
  const token = await refreshed.json();
  assert.deepEqual(decodeJwt(token.access_token).authorization.permissions, [
    { rsid: first._id, rsname: first.name, scopes: ['view'] },
  ]);
  await api.delResource({ ...c, resourceId: template._id });
  assert.equal((await renew(token.refresh_token)).status, 400);
  assert.equal((await send(first._id + '#view'))[0], 403);
});

test('Only server-owned templates contribute inherited permissions and scope names', async (t) => {
  const { first, second, view, free, api, c, add, alice, allow, send } = await setup(t);
  const peer = await add('Member', [free], alice.id);
  await allow('Owner only', [free], [peer]);
  assert.equal((await send(first._id + '#free'))[0], 403);
  assert.equal((await send(second._id + '#free'))[0], 403);
  checkPermissions(await send(peer._id + '#free'), { Member: 'free' });
  const sibling = await add('Other server resource', [view]);
  assert.equal((await send(sibling._id + '#view'))[0], 403);
  assert.deepEqual(
    (await api.listScopesByResource({ ...c, resourceName: first._id })).map((x) => x.name).sort(),
    ['edit', 'view'],
  );
});
test('Standalone permissions preserve attribution and stop renewing when a scope gains a resource', async (t) => {
  const { send, free, allow, renew, add, api, c, ticket, client_id, client_secret, root } = await setup(t);
  const spare = await api.createAuthorizationScope(c, { name: 'spare' });
  await allow('Standalone', [free, spare]);
  const [code, pending] = await ticket(undefined, ['spare']);
  assert.equal(code, 201);
  const [status, rpt] = await send('#free,spare', {}, null);
  assert.equal(status, 200);
  const grants = (token) => decodeJwt(token).authorization.permissions;
  const original = grants(rpt.access_token);
  assert.deepEqual(original, [{ scopes: ['free'] }, { scopes: ['spare'] }]);
  const introspection = await post(root + 'token/introspect', {
    client_id,
    client_secret,
    token: rpt.access_token,
    token_type_hint: 'requesting_party_token',
  });
  assert.deepEqual(
    (await introspection.json()).permissions,
    original.map((p) => ({ ...p, resource_scopes: p.scopes })),
  );
  const refreshed = await (await renew(rpt.refresh_token)).json();
  assert.deepEqual(grants(refreshed.access_token), original);
  await add('Attached', [free], null, [], 'other');
  const narrowed = await (await renew(refreshed.refresh_token)).json();
  assert.deepEqual(grants(narrowed.access_token), [{ scopes: ['spare'] }]);
  await api.delAuthorizationScope({ ...c, scopeId: spare.id });
  await api.createAuthorizationScope(c, { name: 'spare' });
  const [denied, body] = await send(null, { ticket: pending.ticket });
  assert.equal(denied, 400);
  assert.equal(body.error, 'invalid_ticket');
  assert.equal((await renew(narrowed.refresh_token)).status, 400);
});
test('Scope-only requests leave owner inboxes unchanged and explicit requests stay single use', async (t) => {
  const { ticket, send, call, pat, tickets, resource } = await setup(t);
  const [, pending] = await ticket(undefined, ['edit']);
  const [, rpt] = await send('Template#view', {}, null);
  const result = await send(null, { ticket: pending.ticket, submit_request: 'true', rpt: rpt.access_token });
  assert.equal(result[0], 200);
  assert.deepEqual(await call(pat, tickets + '/count'), [200, 0]);
  const [, ask] = await ticket(resource, ['edit']);
  assert.equal(
    (await send(null, { ticket: ask.ticket, submit_request: 'true', rpt: rpt.access_token }))[0],
    403,
  );
  assert.deepEqual(await call(pat, tickets + '/count'), [200, 1]);
  assert.equal((await send(null, { ticket: ask.ticket }))[1].error, 'invalid_ticket');
});

test('URI search prefers literal ownership and normalizes server patterns consistently', async (t) => {
  const { add, allow, view, alice, send, api, c, first, call, pat, protect } = await setup(t);
  await add('Owner wildcard', [view], alice.id, ['/private/*']);
  const named = await add('Page', [view], null, ['/invoices/{invoice}/pages/{number}']);
  await allow('Read page', [view], [named]);
  const options = { permission_resource_format: 'uri', permission_resource_matching_uri: 'true' };
  assert.equal((await send('/private/12#view', options))[0], 400);
  for (const uri of [
    '/invoices/123//pages/1',
    '/invoices/123/pages/%31',
    '/invoices/123/pages;x=1/2?draft=yes',
    '/invoices/123/drafts/../pages/2',
  ]) {
    checkPermissions(await send(uri + '#view', options), { Page: 'view' });
    assert.deepEqual(
      (await api.listResources({ ...c, uri, matchingUri: true })).map((r) => r._id),
      [named._id],
    );
  }
  assert.deepEqual(await call(pat, protect + 'resource_set?_id=' + first._id), [200, [first._id]]);
  assert.equal((await send('/invoices/%zz#view', options))[0], 400);
});
