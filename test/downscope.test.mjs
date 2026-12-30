import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { fixture, post } from './fixture.mjs';
import { claimRule } from './exchange-policy-contract.mjs';
import { downscopeFixture, reduceScopes } from './downscope-contract.mjs';
import { checkSubjectPolicies } from '../dist/clients/client-policies.js';
import { downscopedToken, grantTokenId, tokenGrant } from '../dist/oidc/token-context.js';

const setup = async (t, settings) => {
  const { admin } = await fixture(t);
  return downscopeFixture(admin, 'limits', settings);
};
test('Each access token keeps its own restrictions across policy changes at UserInfo and introspection', async (t) => {
  const { getToken, exchange, enable, disable, root, auth } = await setup(t);
  const source = await getToken('openid extra');
  const issue = async () => {
    const { body, status } = await exchange(source, 'openid extra');
    assert.equal(status, 200);
    return body.access_token;
  };
  const ordinary = await issue();
  await enable(reduceScopes);
  const limited = await issue();
  await disable();
  const check = async (token, restricted) => {
    const claims = decodeJwt(token);
    assert.equal(downscopedToken(claims.jti), restricted);
    const details = await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + token } });
    assert.equal(details.status, 200);
    const introspection = await (await post(root + 'token/introspect', { ...auth, token })).json();
    assert.equal(introspection.active, true);
    for (const view of [claims, await details.json(), introspection]) {
      assert.equal(view.extra, 'yes');
      assert.equal(view.internal, 'yes');
      for (const field of ['billing', 'direct', 'shared'])
        assert.equal(view[field], restricted ? undefined : 'yes', field);
    }
  };
  await check(limited, true);
  await enable(reduceScopes);
  await check(ordinary, false);
  await check(limited, true);
});
test('Restricted exchange retains a pairwise subject and its binding on lightweight access tokens', async (t) => {
  const { getToken, exchange, enable, root, user } = await setup(t, {
    redirectUris: ['https://app.example.org/return'],
    attributes: {
      'standard.token.exchange.enabled': 'true',
      'client.use.lightweight.access.token.enabled': 'true',
      'allow.userinfo.with.lightweight.access.token': 'true',
    },
    protocolMappers: [
      {
        name: 'pairwise',
        protocol: 'openid-connect',
        protocolMapper: 'oidc-sha256-pairwise-sub-mapper',
        config: {},
      },
    ],
  });
  await enable(reduceScopes);
  const { status, body } = await exchange(await getToken('openid'), 'openid');
  assert.equal(status, 200);
  const payload = decodeJwt(body.access_token);
  assert.ok(payload.sub && payload.sub !== user.id);
  assert.equal(payload.sub, decodeJwt(body.id_token).sub);
  assert.match(payload.jti, /^onltte:/);
  assert.ok(![payload.aud].flat().includes('account'));
  for (const path of ['account/', 'account/v1alpha1/']) {
    const profile = await fetch(new URL('../../' + path, root), {
      headers: { accept: 'application/json', authorization: 'Bearer ' + body.access_token },
    });
    assert.equal(profile.status, 401);
  }
  const info = await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + body.access_token } });
  assert.equal(info.status, 200);
  const view = await info.json();
  assert.equal(view.sub, payload.sub);
  assert.equal(view.billing, undefined);
  assert.equal(view.internal, 'yes');
});
test('Configured ordering determines which error wins when two exchange checks reject a request', async (t) => {
  const { getToken, exchange, enable } = await setup(t);
  const source = await getToken('openid');
  const required = claimRule('missing');
  for (const [rules, expected] of [
    [[required, reduceScopes], 'invalid_request'],
    [[reduceScopes, required], 'invalid_scope'],
  ]) {
    await enable(...rules);
    const { status, body } = await exchange(source, 'billing');
    assert.equal(status, 400);
    assert.equal(body.error, expected);
    assert.equal(body.access_token, undefined);
  }
});
test('An absent subject scope allows only an omitted request and never adds visible defaults', () => {
  const rules = [{ executor: reduceScopes, configuration: {} }];
  assert.deepEqual(checkSubjectPolicies(rules, {}), new Set());
  assert.equal(checkSubjectPolicies([], {}, 'email'), undefined);
  assert.throws(
    () => checkSubjectPolicies(rules, {}, 'openid'),
    (e) => e.oauth === 'invalid_scope',
  );
  assert.throws(
    () => checkSubjectPolicies(rules, { scope: ['email'] }, 'email'),
    (e) => e.oauth === 'invalid_scope',
  );
  assert.deepEqual(
    checkSubjectPolicies(rules, { scope: 'profile email email ' }, 'email email'),
    new Set(['profile', 'email']),
  );
});
test('Restricted token identifiers stay within the revocation key and retain the exact browser grant', () => {
  const id = randomUUID(),
    sign_in = randomUUID();
  for (const prefix of ['onrtte:~', 'onltte:~']) {
    for (const session of [
      { id, sign_in },
      { id, sign_in: id },
    ]) {
      const jti = grantTokenId(session, prefix);
      assert.ok(jti.length <= 64);
      assert.equal(downscopedToken(jti), true);
      assert.equal(tokenGrant(jti, session.sign_in), id);
    }
  }
});
