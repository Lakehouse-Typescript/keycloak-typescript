import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeJwt } from 'jose';
import { fixture, post } from './fixture.mjs';
import { claimsFixture, push } from './uma-claims-contract.mjs';
import { grant_type } from './authorization-contract.mjs';
import { signer } from './dpop-contract.mjs';
async function setup(t) {
  const { admin } = await fixture(t);
  return { admin, ...(await claimsFixture(admin, 'claims')) };
}
test('UMA validates claim maps at both endpoints and keeps verified identity separate', async (t) => {
  const { send, call, pat, protect, resource, login, credentials, ticket, owner } = await setup(t);
  for (const claims of [
    [],
    { region: 'eu' },
    { region: [false] },
    { region: [['eu']] },
    { region: { code: 'eu' } },
  ]) {
    for (const [status, body] of [
      await send(push(claims)),
      await call(pat, protect + 'permission', 'POST', [{ resource_id: resource, claims }]),
    ]) {
      assert.equal(status, 400);
      assert.equal(body.error, 'invalid_request');
    }
  }
  for (const claim_token of ['', '!!', 'e30=+', 'e30==', '_w', 'W10']) {
    const [status, body] = await send({ ...push({}), claim_token });
    assert.equal(status, 400);
    assert.equal(body.error, 'invalid_request');
  }
  const [s, grants] = await send(
    push({ email: ['eve@example.org'], sub: ['untrusted'], 'kc.client.id': ['ignored'] }),
    undefined,
    'edit',
  );
  assert.equal(s, 200);
  assert.deepEqual(grants[0].claims, { email: ['eve@example.org'], sub: ['untrusted'] });
  assert.equal((await send({ ticket: await ticket({ region: ['eu'] }) }, owner))[0], 200);
  assert.equal((await send({ ...credentials, subject_token: login.id_token }, null, 'edit'))[0], 400);
  assert.equal((await send({ ...credentials, claim_token: login.refresh_token }, null, 'edit'))[0], 400);
  assert.equal((await send({ ...credentials, subject_token: owner }, null, 'edit'))[0], 400);
  assert.equal((await send({ ...credentials, claim_token: login.id_token }, null, 'edit'))[0], 200);
});

test('Permissions from ID tokens issue a bearer RPT tied to the active sign-in', async (t) => {
  const { admin, send, credentials, login, bob, root } = await setup(t);
  const data = { ...credentials, claim_token: login.id_token };
  const [code, rpt] = await send(data, null, 'edit', null);
  assert.equal(code, 200);
  const payload = decodeJwt(rpt.access_token);
  assert.equal(payload.typ, 'Bearer');
  assert.equal(payload.sub, bob.id);
  assert.equal(payload.sid, decodeJwt(login.id_token).sid);
  assert.equal((await send({}, rpt.access_token, 'edit'))[0], 200);
  assert.equal((await send(data, null, 'view'))[0], 403);
  assert.equal((await send(data, null, 'edit'))[0], 200);
  await admin.users.logout({ id: bob.id });
  assert.equal((await send(data, null, 'edit'))[0], 400);
  assert.equal((await send({}, rpt.access_token, 'edit'))[0], 401);
  assert.equal(
    (
      await post(root + 'token', {
        ...credentials,
        grant_type: 'refresh_token',
        refresh_token: rpt.refresh_token,
      })
    ).status,
    400,
  );
});

test('Incremental grants use the new context and renewal rechecks the saved context per resource', async (t) => {
  const { admin, c, send, credentials, view, resource, gate, root } = await setup(t);
  const other = await admin.clients.createResource(c, { name: 'Regional report', scopes: [view] });
  const allow = await admin.clients.createPolicy(
    { ...c, type: 'regex' },
    { type: 'regex', name: 'US', targetClaim: 'region', pattern: 'us', targetContextAttributes: true },
  );
  const permission = await admin.clients.createPermission(
    { ...c, type: 'scope' },
    { type: 'scope', name: 'Second report', resources: [other._id], scopes: [view.id], policies: [allow.id] },
  );
  const [code, first] = await send(push({ region: ['eu'] }), undefined, 'view', null);
  assert.equal(code, 200);
  assert.equal((await send({ rpt: first.access_token, ...push({ region: ['us'] }) }))[0], 403);
  const changeGate = (pattern) =>
    admin.clients.updatePolicy(
      { ...c, type: 'regex', policyId: gate.id },
      {
        type: 'regex',
        name: 'Region',
        targetClaim: 'region',
        targetContextAttributes: true,
        pattern,
      },
    );
  await changeGate('eu|us');
  const [status, second] = await send(
    { rpt: first.access_token, permission: other._id + '#view', ...push({ region: ['us'] }) },
    undefined,
    'view',
    null,
  );
  assert.equal(status, 200);
  const contexts = (token) =>
    Object.fromEntries(
      decodeJwt(token).authorization.permissions.map((grant) => [grant.rsid, grant.claims.region]),
    );
  const regions = { [resource]: ['eu'], [other._id]: ['us'] };
  assert.deepEqual(contexts(second.access_token), regions);
  const refresh = async (refresh_token) => {
    const r = await post(root + 'token', { ...credentials, grant_type: 'refresh_token', refresh_token });
    assert.equal(r.status, 200);
    return r.json();
  };
  await changeGate('eu');
  const renewed = await refresh(second.refresh_token);
  assert.deepEqual(contexts(renewed.access_token), regions);
  await admin.clients.updatePermission(
    { ...c, type: 'scope', permissionId: permission.id },
    {
      ...permission,
      type: 'scope',
      name: 'Second report',
      resources: [other._id],
      scopes: [view.id],
      policies: [gate.id],
    },
  );
  assert.deepEqual(contexts((await refresh(renewed.refresh_token)).access_token), { [resource]: ['eu'] });
});

test('UMA subject tokens retain their DPoP key binding', async (t) => {
  const { root, credentials, resource, bobpass, client_id } = await setup(t);
  const token = root + 'token',
    key = await signer(),
    other = await signer();
  const login = await (
    await post(
      token,
      { ...credentials, grant_type: 'password', username: 'bob', password: bobpass },
      { DPoP: await key.proof(token) },
    )
  ).json();
  const request = {
    ...credentials,
    grant_type,
    audience: client_id,
    permission: resource + '#view',
    subject_token: login.access_token,
    ...push({ region: ['eu'] }),
  };
  for (const headers of [{}, { DPoP: await other.proof(token) }])
    assert.equal((await post(token, request, headers)).status, 400);
  const r = await post(token, request, { DPoP: await key.proof(token) });
  assert.equal(r.status, 200);
  const rpt = await r.json();
  assert.equal(rpt.token_type, 'DPoP');
  assert.equal(decodeJwt(rpt.access_token).cnf.jkt, key.thumbprint);
});
