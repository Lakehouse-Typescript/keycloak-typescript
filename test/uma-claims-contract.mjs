import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, post } from './fixture.mjs';
import { sharingFixture } from './sharing-contract.mjs';
import { grant_type } from './authorization-contract.mjs';

const jwt = 'urn:ietf:params:oauth:token-type:jwt';
const id = 'http://openid.net/specs/openid-connect-core-1_0.html#IDToken';
export const push = (claims) => ({
  claim_token_format: jwt,
  claim_token: Buffer.from(JSON.stringify(claims)).toString('base64url'),
});

export async function claimsFixture(admin, realm) {
  const f = await sharingFixture(admin, realm);
  const { c, bobpass, root, resource, view, edit, call, pat, protect, client_id } = f;
  const credentials = { client_id: 'reports-app', client_secret: randomUUID() };
  await admin.clients.create({
    clientId: credentials.client_id,
    secret: credentials.client_secret,
    directAccessGrantsEnabled: true,
  });
  const login = await (
    await post(root + 'token', {
      ...credentials,
      grant_type: 'password',
      username: 'bob',
      password: bobpass,
      scope: 'openid',
    })
  ).json();
  assert.ok(login.access_token && login.id_token);
  const rule = async (name, targetClaim, pattern, targetContextAttributes, scope, resources = [resource]) => {
    const policy = await admin.clients.createPolicy(
      { ...c, type: 'regex' },
      { type: 'regex', name, targetClaim, pattern, targetContextAttributes },
    );
    await admin.clients.createPermission(
      { ...c, type: 'scope' },
      { type: 'scope', name: 'Allow ' + name, policies: [policy.id], resources, scopes: [scope.id] },
    );
    return policy;
  };
  const gate = await rule('Region', 'region', 'eu', true, view);
  await rule('Verified email', 'email', 'bob@example[.]org', false, edit);
  const send = async (extra = {}, who = login.access_token, scope = 'view', mode = 'permissions') => {
    const r = await post(
      root + 'token',
      {
        grant_type,
        ...(mode ? { response_mode: mode } : {}),
        ...(extra.ticket
          ? { submit_request: 'false' }
          : { audience: client_id, permission: resource + '#' + scope }),
        ...extra,
      },
      who ? { authorization: 'Bearer ' + who } : {},
    );
    return [r.status, await r.json()];
  };
  const ticket = async (claims) => {
    const [status, v] = await call(pat, protect + 'permission', 'POST', [
      { resource_id: resource, resource_scopes: ['view'], claims },
    ]);
    assert.equal(status, 201);
    return v.ticket;
  };
  return { ...f, login, gate, credentials, send, ticket, rule };
}
export async function umaClaimsContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'claims-' + randomUUID();
  try {
    const {
      login,
      credentials,
      send,
      ticket,
      reader,
      owner,
      resource,
      root,
      client_id,
      client_secret,
      c,
      rule,
      view,
    } = await claimsFixture(admin, realm);
    const error = ([status, body], expected, code) => {
      assert.equal(status, expected);
      assert.equal(body.error, code);
    };
    const success = ([status, body], scope, claims) => {
      assert.equal(status, 200);
      assert.deepEqual(body, [
        { rsid: resource, rsname: 'Report', scopes: [scope], ...(claims ? { claims } : {}) },
      ]);
    };
    const region = { region: ['eu'] };
    error(await send(), 403, 'access_denied');
    error(await send(push(region), reader), 403, 'invalid_grant');
    error(await send({ claim_token_format: 'unknown' }), 400, 'invalid_request');
    error(await send({ claim_token_format: jwt, claim_token: 'invalid' }), 400, 'invalid_request');
    error(await send(push({ region: ['us', 'eu'] })), 403, 'access_denied');
    success(await send(push({ ...region, 'kc.time.date_time': ['ignored'] })), 'view', region);
    success(
      await send({ ...credentials, subject_token: login.access_token, ...push(region) }, null),
      'view',
      region,
    );
    success(await send({ ...credentials, claim_token: login.id_token }, null, 'edit'), 'edit');
    success(
      await send({ ...credentials, claim_token: login.id_token, claim_token_format: id }, null, 'edit'),
      'edit',
    );
    error(await send({ ...credentials, claim_token: reader }, null, 'edit'), 400, 'invalid_claim_token');
    error(await send({ ...credentials, claim_token: 'invalid' }, null, 'edit'), 400, 'unauthorized_client');
    success(await send({ claim_token: owner }, undefined, 'edit'), 'edit');
    success(await send({ ticket: await ticket(region) }, reader), 'view', region);
    success(
      await send({ ticket: await ticket(region), ...push({ region: ['us'], color: ['blue'] }) }, reader),
      'view',
      { ...region, color: ['blue'] },
    );
    error(
      await send({ ticket: await ticket({ region: ['us'] }), ...push(region) }, reader),
      403,
      'access_denied',
    );
    const [status, rpt] = await send(push({ region: ['eu', 'us', 'eu'] }), undefined, 'view', null);
    assert.equal(status, 200);
    const claims = { region: ['eu', 'us'] };
    for (const token of [rpt.access_token, rpt.refresh_token])
      success([200, decodeJwt(token).authorization.permissions], 'view', claims);
    const introspection = await post(root + 'token/introspect', {
      client_id,
      client_secret,
      token: rpt.access_token,
      token_type_hint: 'requesting_party_token',
    });
    const result = await introspection.json();
    assert.equal(result.active, true);
    assert.equal(result.permissions[0].resource_id, resource);
    assert.equal(Object.hasOwn(result.permissions[0], 'claims'), false);
    const renewal = await post(root + 'token', {
      ...credentials,
      grant_type: 'refresh_token',
      refresh_token: rpt.refresh_token,
    });
    assert.equal(renewal.status, 200);
    success([200, decodeJwt((await renewal.json()).access_token).authorization.permissions], 'view', claims);
    const other = await admin.clients.createResource(c, { name: 'Regional report', scopes: [view] });
    await rule('Regional', 'region', 'eu|us', true, view, [other._id]);
    const permission = other._id + '#view';
    const first = await send(push({ region: ['eu'], original: ['value'] }), undefined, 'view', null);
    assert.equal(first[0], 200);
    const previous = { rpt: first[1].access_token, permission };
    const us = { region: ['us'] };
    const newGrant = { rsid: other._id, rsname: 'Regional report', scopes: ['view'] };
    assert.deepEqual(await send({ ...previous, ...push(us) }), [200, [{ ...newGrant, claims: us }]]);
    const [both, retained] = await send({ ...previous, ...push(region) });
    assert.equal(both, 200);
    assert.equal(retained.length, 2);
    assert.deepEqual(retained.find((p) => p.rsid === resource).claims, { ...region, original: ['value'] });
    assert.deepEqual(
      retained.find((p) => p.rsid === other._id),
      { ...newGrant, claims: region },
    );
    const reissued = await send(
      { permission, ...push({ ...region, original: ['value'] }) },
      undefined,
      'view',
      null,
    );
    assert.equal(reissued[0], 200);
    const [merged, combined] = await send({ permission, rpt: reissued[1].access_token, ...push(us) });
    assert.equal(merged, 200);
    assert.deepEqual(combined, [{ ...newGrant, claims: { region: ['us', 'eu'] } }]);
    return 'UMA claims, ticket precedence, signed subjects, incremental context, introspection and refresh passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
