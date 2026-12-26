import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { post, fixture } from './fixture.mjs';
import { rotationFixture } from './refresh-rotation-contract.mjs';
import { privateMapper } from './pairwise-contract.mjs';
import { audienceMapper } from './exchange.mjs';
import { grant_type } from './authorization-contract.mjs';
import { light } from './lightweight-contract.mjs';

async function setup(t, options) {
  const { admin } = await fixture(t, options);
  const data = await rotationFixture(admin, 'teams');
  const [portal] = await admin.clients.find({ clientId: 'portal' });
  const { root, client_id, client_secret } = data;
  const inspect = async (g) =>
    (
      await post(root + 'token/introspect', {
        client_id,
        client_secret,
        token: g.access_token,
        token_type_hint: 'requesting_party_token',
      })
    ).json();
  const add = (ref, mapper) => admin.clients.addProtocolMapper({ id: ref.id }, mapper);
  return { ...data, admin, portal, inspect, add };
}
test('The issuing application keeps a pairwise subject on initial and renewed permission tokens', async (t) => {
  const { admin, portal, add, login, grant, renew, inspect, bob } = await setup(t);
  await admin.clients.update({ id: portal.id }, { redirectUris: ['https://app.example/signed-in'] });
  await add(portal, privateMapper());
  const source = await login(),
    first = await grant(source),
    next = await renew(first);
  const sub = decodeJwt(source.access_token).sub;
  assert.ok(sub);
  assert.notEqual(sub, bob.id);
  for (const pair of [first, next]) {
    assert.equal(decodeJwt(pair.access_token).sub, sub);
    assert.equal(decodeJwt(pair.refresh_token).sub, sub);
  }
  assert.equal((await inspect(first)).active, true);
});

test('Resource sector subjects stay valid for the issuing target until its mapper changes', async (t) => {
  const { admin, c, add, login, grant, renew, inspect, bob } = await setup(t);
  await admin.clients.update(c, { redirectUris: ['https://reports.example/login'] });
  await add(c, privateMapper());
  const source = await login(),
    first = await grant(source);
  const sub = decodeJwt(first.access_token).sub;
  assert.ok(sub);
  assert.notEqual(sub, bob.id);
  assert.equal(decodeJwt(first.refresh_token).sub, sub);
  assert.equal((await inspect(first)).active, true);
  const next = await renew(first);
  assert.equal(decodeJwt(next.access_token).sub, bob.id);
  const [mapper] = (await admin.clients.findOne(c)).protocolMappers.filter(
    (m) => m.name === 'private subject',
  );
  await admin.clients.delProtocolMapper({ ...c, mapperId: mapper.id });
  assert.equal((await inspect(first)).active, false);
  await renew(next);
});

test('Lightweight UMA grants use the original client format and keep openid out of UserInfo', async (t) => {
  const { admin, portal, login, grant, renew, inspect, root } = await setup(t);
  await admin.clients.update({ id: portal.id }, { attributes: { [light]: 'true' } });
  const original = await login(),
    first = await grant(original),
    second = await renew(first);
  for (const pair of [first, second]) {
    const access = decodeJwt(pair.access_token);
    assert.equal(access.sub, undefined);
    assert.equal(access.email, undefined);
    assert.equal(access.scope.split(' ').includes('openid'), false);
    assert.equal(
      (await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + pair.access_token } })).status,
      403,
    );
  }
  assert.equal((await inspect(first)).active, true);
  assert.deepEqual(await inspect(second), { active: false });
});

test('An audience alias does not move incremental permissions between resource servers', async (t) => {
  const { admin, c, add, login, grant, renew, root, alice, share } = await setup(t);
  const other = await admin.clients.create({
    clientId: 'billing',
    secret: randomUUID(),
    authorizationServicesEnabled: true,
    serviceAccountsEnabled: true,
  });
  const view = await admin.clients.createAuthorizationScope(other, { name: 'view' });
  const second = await admin.clients.createResource(other, {
    name: 'Report',
    owner: { id: alice.id },
    ownerManagedAccess: true,
    scopes: [view],
  });
  await add(c, audienceMapper('billing'));
  await add(c, audienceMapper('reports'));
  const source = await login(),
    first = await grant(source);
  assert.ok(decodeJwt(first.access_token).aud.includes('billing'));
  const result = await post(
    root + 'token',
    { grant_type, audience: 'billing', permission: second._id + '#view', rpt: first.access_token },
    { authorization: 'Bearer ' + source.access_token },
  );
  assert.equal(result.status, 400);
  assert.equal((await result.json()).error, 'invalid_request');
  await share(['view']);
  await renew(first);
});
test('RPT introspection supports the explicit audience setting and returns minimal metadata', async (t) => {
  const { admin, c, login, grant, renew, inspect } = await setup(t);
  const source = await login(),
    rpt = await grant(source),
    second = await renew(rpt);
  assert.deepEqual(await inspect(second), { active: false });
  await admin.clients.update(c, {
    attributes: { 'allow.token.introspection.without.audience.check': 'true' },
  });
  const meta = await inspect(second);
  assert.equal(meta.active, true);
  assert.deepEqual(meta.permissions[0].resource_scopes, ['view']);
  for (const key of ['email', 'sub', 'resource_server', 'resource_access', 'client_id', 'scope'])
    assert.equal(meta[key], undefined);
  const plain = await inspect(source);
  assert.equal(plain.active, true);
  assert.equal(plain.permissions, undefined);
  await admin.clients.update(c, {
    attributes: { 'allow.token.introspection.without.audience.check': 'false' },
  });
  assert.deepEqual(await inspect(second), { active: false });
});

test('Account sharing offers PUT to registered web origins on the permission collection', async (t) => {
  const { admin, portal, item } = await setup(t);
  const origin = 'https://portal.example';
  await admin.clients.update({ id: portal.id }, { webOrigins: [origin] });
  const preflight = (url, from = origin) =>
    fetch(url, {
      method: 'OPTIONS',
      headers: {
        origin: from,
        'access-control-request-method': 'PUT',
        'access-control-request-headers': 'authorization,content-type',
      },
    });
  const permissions = item + '/permissions';
  const response = await preflight(permissions);
  assert.equal(response.status, 204);
  assert.equal(response.headers.get('access-control-allow-origin'), origin);
  assert.ok(response.headers.get('access-control-allow-methods').split(', ').includes('PUT'));
  assert.equal((await preflight(permissions, 'https://outside.example')).status, 403);
  assert.equal(
    (await preflight(permissions + '/requests')).headers.get('access-control-allow-methods').includes('PUT'),
    false,
  );
});
