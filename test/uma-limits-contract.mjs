import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, post } from './fixture.mjs';
import { grant_type } from './authorization-contract.mjs';
import { selectionFixture, checkPermissions } from './uma-selection-contract.mjs';

export async function limitsContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'limits-' + randomUUID();
  try {
    const {
      root,
      client_id,
      client_secret,
      reader,
      template,
      second,
      resource,
      type,
      call,
      pat,
      protect,
      view,
      free,
      allow,
    } = await selectionFixture(admin, realm);
    const request = async (keys, limit, extra = {}, mode = 'permissions') => {
      const params = new URLSearchParams({
        grant_type,
        ...(extra.ticket ? { submit_request: 'false' } : { audience: client_id }),
        ...(mode ? { response_mode: mode } : {}),
        ...(limit !== undefined ? { response_permissions_limit: String(limit) } : {}),
        ...extra,
      });
      for (const key of keys) params.append('permission', key);
      const r = await post(root + 'token', params, { authorization: 'Bearer ' + reader });
      return [r.status, await r.json()];
    };
    const ticket = async (entries) => {
      const [status, v] = await call(
        pat,
        protect + 'permission',
        'POST',
        entries.map(([resource_id, ...resource_scopes]) => ({ resource_id, resource_scopes })),
      );
      assert.equal(status, 201);
      return { ticket: v.ticket };
    };
    const denied = ([status, body]) => {
      assert.equal(status, 403);
      assert.equal(body.error, 'access_denied');
    };
    const both = 'edit,view',
      read = 'Template#view',
      write = 'Template#edit',
      other = 'Bob invoice#edit';
    const typed = 'resource-type-any:' + type + '#view';
    checkPermissions(await request([typed, resource + '#unknown'], 1), {
      Template: 'view',
      'Alice invoice': 'view',
      'Bob invoice': 'view',
    });
    checkPermissions(await request(['resource-type-instance:' + type + '#edit'], 1), {
      'Alice invoice': 'edit',
      'Bob invoice': 'edit',
    });
    checkPermissions(await request([read, other], 1), { Template: 'view' });
    checkPermissions(await request([other, read], 1), { 'Bob invoice': 'edit' });
    checkPermissions(await request([read, other], 2), { Template: 'view', 'Bob invoice': 'edit' });
    checkPermissions(await request([read, other, write], 1), { Template: both });
    checkPermissions(await request(['Template', write], 1), { Template: 'edit' });
    checkPermissions(await request([read, template._id + '#edit'], 2), { Template: 'view' });
    checkPermissions(await request([read, 'resource-type-any:' + type + '#edit'], 2), {
      Template: 'view',
      'Alice invoice': 'edit',
      'Bob invoice': 'edit',
    });
    const uri = { permission_resource_format: 'uri', permission_resource_matching_uri: 'true' };
    checkPermissions(await request(['/invoices/42#view', '/invoices/43#edit'], 1, uri), { Template: both });
    denied(await request([resource + '#view', read], 1));
    checkPermissions(await request([resource + '#view', read], 2), { Template: 'view' });
    for (const limit of [0, -1]) denied(await request([read], limit));
    checkPermissions(await request([read, 'missing#unknown'], 1), { Template: 'view' });
    assert.equal((await request([read, 'missing#unknown'], 2))[1].error, 'invalid_scope');
    assert.deepEqual(await request([read, other], 1, {}, 'decision'), [200, { result: true }]);
    const [status, initial] = await request([read], 1, { response_include_resource_name: 'false' }, null);
    assert.equal(status, 200);
    const rpt = initial.access_token;
    const hidden = [{ rsid: template._id, scopes: ['view'] }];
    for (const token of [rpt, initial.refresh_token])
      assert.deepEqual(decodeJwt(token).authorization.permissions, hidden);
    const meta = await (
      await post(root + 'token/introspect', {
        client_id,
        client_secret,
        token: rpt,
        token_type_hint: 'requesting_party_token',
      })
    ).json();
    assert.equal(meta.active, true);
    assert.equal(Object.hasOwn(meta.permissions[0], 'rsname'), false);
    const refresh = await post(root + 'token', {
      client_id: 'portal',
      grant_type: 'refresh_token',
      refresh_token: initial.refresh_token,
    });
    assert.equal(refresh.status, 200);
    const renewed = await refresh.json();
    for (const token of [renewed.access_token, renewed.refresh_token])
      assert.deepEqual(decodeJwt(token).authorization.permissions, hidden);
    checkPermissions(await request([], 1, { rpt }), { Template: 'view' });
    checkPermissions(await request([write], 1, { rpt }), { Template: 'edit' });
    checkPermissions(await request([write], 2, { rpt }), { Template: both });
    checkPermissions(await request([other], 1, { rpt }), { 'Bob invoice': 'edit' });
    checkPermissions(await request([other], 2, { rpt }), { 'Bob invoice': 'edit', Template: 'view' });
    denied(await request([other, read], 1, { rpt }));
    const tokenGrant = async (keys, limit, prior) => {
      const [code, tokens] = await request(keys, limit, prior ? { rpt: prior.access_token } : {}, null);
      assert.equal(code, 200);
      return tokens;
    };
    const wide = await tokenGrant([read, write], 1);
    const narrower = await tokenGrant([write], 1, wide);
    assert.equal(narrower.upgraded, true);
    checkPermissions([200, decodeJwt(narrower.access_token).authorization.permissions], { Template: 'edit' });
    assert.equal((await tokenGrant([read], 1, narrower)).upgraded, false);
    assert.equal((await tokenGrant([read], 2, narrower)).upgraded, true);
    assert.equal((await tokenGrant([other], 1, wide)).upgraded, false);
    await allow('Independent', [free]);
    const standalone = await tokenGrant(['#free'], 1);
    denied(await request([], 2, { rpt: standalone.access_token }));
    checkPermissions(await request([read], 2, { rpt: standalone.access_token }), { Template: 'view' });
    const rows = [
      [template._id, 'edit'],
      [second._id, 'view'],
    ];
    checkPermissions(await request([], 1, await ticket(rows)), { Template: 'edit' });
    checkPermissions(await request([], 2, await ticket(rows)), { Template: 'edit', 'Bob invoice': 'view' });
    denied(await request([], 1, { ...(await ticket(rows)), rpt }));
    checkPermissions(
      await request(
        [],
        2,
        await ticket([
          [template._id, 'view'],
          [template._id, 'edit'],
        ]),
      ),
      { Template: 'view' },
    );
    await allow('All viewers', [view]);
    for (const limit of [1, 2]) {
      const [code, grants] = await request(['#view'], limit, { response_include_resource_name: 'FALSE' });
      assert.equal(code, 200);
      assert.equal(grants.length, limit);
      assert.equal(new Set(grants.map((p) => p.rsid)).size, limit);
      for (const grant of grants) {
        assert.equal(Object.hasOwn(grant, 'rsname'), false);
        assert.deepEqual(grant.scopes, ['view']);
      }
    }
    return 'UMA selector limits, repeated permissions, incremental grants, tickets and name suppression passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
