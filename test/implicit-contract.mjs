import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { createLocalJWKSet, jwtVerify } from 'jose';
import * as oidc from 'openid-client';
import { masterAdmin, tenant, post } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { registrationRequest } from './registration-contract.mjs';
import { recipient, unpack } from './authorization-response-contract.mjs';
import { policy, profile } from './client-policy-contract.mjs';

export const combinations = [
  'id_token',
  'token',
  'id_token token',
  'code id_token',
  'code token',
  'code id_token token',
];
export function hash(value, alg = 'RS256') {
  const digest = createHash(alg === 'EdDSA' ? 'sha512' : 'sha' + alg.slice(-3))
    .update(value)
    .digest();
  return digest.subarray(0, digest.length / 2).toString('base64url');
}

export async function implicitContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'implicit-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    assert.equal((await admin.realms.findOne({ realm })).accessTokenLifespanForImplicitFlow, 900);
    await admin.realms.update(
      { realm },
      { accessTokenLifespanForImplicitFlow: 137, accessTokenLifespan: 239 },
    );
    const client_id = 'portal',
      redirect_uri = 'https://portal.example.org/callback',
      issuer = baseUrl + '/realms/' + realm;
    const attributes = { 'pkce.code.challenge.method': 'S256' };
    const { id } = await admin.clients.create({
      clientId: client_id,
      publicClient: true,
      redirectUris: [redirect_uri],
      attributes,
    });
    const discovery = () =>
      oidc.discovery(new URL(issuer), client_id, { token_endpoint_auth_method: 'none' }, oidc.None(), {
        execute: [oidc.allowInsecureRequests],
      });
    const config = await discovery(),
      meta = config.serverMetadata();
    assert.ok(meta.grant_types_supported.includes('implicit'));
    assert.deepEqual([...meta.response_types_supported].sort(), ['code', 'none', ...combinations].sort());
    const params = {
      client_id,
      redirect_uri,
      scope: 'openid email',
      state: 'sample',
      response_type: 'id_token',
    };
    const visit = (extra) =>
      fetch(meta.authorization_endpoint + '?' + new URLSearchParams({ ...params, ...extra }), {
        redirect: 'manual',
      });
    const silent = async (extra, query = false) => {
      const res = await visit({ prompt: 'none', ...extra });
      assert.equal(res.status, 302);
      const url = new URL(res.headers.get('location'));
      assert.equal(url.origin + url.pathname, redirect_uri);
      const values = query ? url.searchParams : new URLSearchParams(url.hash.slice(1));
      assert.equal(values.get('state'), params.state);
      return values;
    };
    const disabled = await silent({ nonce: oidc.randomNonce() });
    assert.equal(disabled.get('error'), 'unauthorized_client');
    assert.match(disabled.get('error_description'), /Implicit flow is disabled/);
    await admin.clients.update({ id }, { implicitFlowEnabled: true });
    const missing = await silent({});
    assert.equal(missing.get('error'), 'invalid_request');
    assert.equal(missing.get('error_description'), 'Missing parameter: nonce');
    assert.equal((await silent({ response_type: 'token' })).get('error'), 'login_required');
    assert.equal(
      (await silent({ response_type: 'token', response_mode: 'query' }, true)).get('error'),
      'invalid_request',
    );
    const badPar = await post(meta.pushed_authorization_request_endpoint, params);
    assert.equal(badPar.status, 400);
    assert.equal((await badPar.json()).error_description, 'Missing parameter: nonce');
    const keys = createLocalJWKSet(await (await fetch(meta.jwks_uri)).json());
    for (const response_type of combinations) {
      const code = response_type.includes('code'),
        identity = response_type.includes('id_token'),
        access = response_type.split(' ').includes('token');
      const pkceCodeVerifier = oidc.randomPKCECodeVerifier(),
        expectedNonce = oidc.randomNonce(),
        expectedState = oidc.randomState();
      const options = {
        ...params,
        response_type,
        state: expectedState,
        ...(identity ? { nonce: expectedNonce } : {}),
        ...(code
          ? {
              code_challenge_method: 'S256',
              code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
            }
          : {}),
      };
      const start =
        response_type === 'code id_token'
          ? await oidc.buildAuthorizationUrlWithPAR(config, options)
          : oidc.buildAuthorizationUrl(config, options);
      let page = await fetch(start, { redirect: 'manual' }),
        prior;
      if (page.status === 302) {
        const next = new URL(page.headers.get('location'));
        assert.equal(next.origin + next.pathname, issuer + '/login-actions/authenticate');
        prior = cookie(page);
        page = await fetch(next, { redirect: 'manual', headers: { cookie: prior } });
      }
      assert.equal(page.status, 200, response_type);
      const result = await submit(page, { username: 'alice', password: alice.password }, prior);
      assert.equal(result.status, 302);
      const callback = new URL(result.headers.get('location'));
      assert.equal(callback.origin + callback.pathname, redirect_uri);
      assert.ok(!callback.search);
      const fields = new URLSearchParams(callback.hash.slice(1));
      assert.equal(fields.get('state'), expectedState);
      assert.equal(fields.get('iss'), issuer);
      assert.equal(fields.has('code'), code);
      assert.equal(fields.has('id_token'), identity);
      assert.equal(fields.has('access_token'), access);
      assert.equal(fields.has('refresh_token'), false);
      assert.equal(fields.has('expires_in'), access);
      assert.equal(fields.has('token_type'), access);
      const lifespan = code ? 239 : 137;
      if (access) {
        assert.equal(fields.get('token_type'), 'Bearer');
        const { payload } = await jwtVerify(fields.get('access_token'), keys, { issuer });
        assert.equal(payload.exp - payload.iat, lifespan);
        assert.equal(payload.sid, fields.get('session_state'));
        const info = await oidc.fetchUserInfo(config, fields.get('access_token'), alice.id);
        assert.equal(info.email, 'alice@example.org');
      }
      if (identity) {
        const { payload } = await jwtVerify(fields.get('id_token'), keys, { issuer, audience: client_id });
        assert.equal(payload.sub, alice.id);
        assert.equal(payload.nonce, expectedNonce);
        assert.equal(payload.sid, fields.get('session_state'));
        assert.equal(payload.exp - payload.iat, lifespan);
        assert.equal(payload.s_hash, hash(expectedState));
        assert.equal(payload.c_hash, code ? hash(fields.get('code')) : undefined);
        assert.equal(payload.at_hash, access ? hash(fields.get('access_token')) : undefined);
      }
      if (response_type === 'id_token') {
        const implicit = await discovery();
        oidc.useIdTokenResponseType(implicit);
        assert.equal(
          (await oidc.implicitAuthentication(implicit, callback, expectedNonce, { expectedState })).sub,
          alice.id,
        );
      }
      if (code) {
        const hybrid = await discovery();
        const directly = response_type === 'code id_token';
        if (directly) oidc.useCodeIdTokenResponseType(hybrid);
        const url = directly
          ? callback
          : new URL(
              redirect_uri +
                '?' +
                new URLSearchParams({ code: fields.get('code'), state: expectedState, iss: issuer }),
            );
        const grant = await oidc.authorizationCodeGrant(hybrid, url, {
          expectedState,
          pkceCodeVerifier,
          ...(identity ? { expectedNonce } : {}),
        });
        assert.equal(grant.claims().sid, fields.get('session_state'));
        assert.ok(grant.refresh_token);
      }
    }
    const signedError = await visit({ response_type: 'token', response_mode: 'query.jwt', prompt: 'none' });
    const denied = new URL(signedError.headers.get('location'));
    const reason = await unpack(meta, denied.searchParams.get('response'), client_id, 'RS256');
    assert.equal(reason.error, 'invalid_request');
    assert.match(reason.error_description, /only when the authorization response token is encrypted/);
    const encryption = await recipient();
    await admin.clients.update({ id }, { attributes: { ...attributes, ...encryption.attributes } });
    for (const response_mode of ['jwt', 'query.jwt']) {
      const start = await visit({ response_type: 'token', response_mode });
      const result = await submit(start, { username: 'alice', password: alice.password });
      const callback = new URL(result.headers.get('location'));
      assert.equal(!!callback.hash, response_mode === 'jwt');
      const values = callback.hash ? new URLSearchParams(callback.hash.slice(1)) : callback.searchParams;
      assert.deepEqual([...values.keys()], ['response']);
      const claims = await unpack(meta, values.get('response'), client_id, 'RS256', encryption);
      assert.equal(claims.state, params.state);
      assert.equal(claims.scope, params.scope);
      assert.ok(claims.access_token && !claims.code && !claims.refresh_token);
      assert.equal((await oidc.fetchUserInfo(config, claims.access_token, alice.id)).sub, alice.id);
    }
    const initial = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 300 });
    const registration = {
      redirect_uris: [redirect_uri],
      token_endpoint_auth_method: 'none',
      grant_types: ['implicit'],
    };
    const created = await registrationRequest(
      'POST',
      meta.registration_endpoint,
      initial.token,
      registration,
    );
    assert.equal(created.status, 201);
    assert.deepEqual(created.data.response_types, ['id_token', 'id_token token']);
    assert.deepEqual(created.data.grant_types, ['implicit']);
    const updated = await registrationRequest(
      'PUT',
      created.data.registration_client_uri,
      created.data.registration_access_token,
      {
        ...registration,
        client_id: created.data.client_id,
        grant_types: ['authorization_code', 'implicit', 'refresh_token'],
        response_types: ['code id_token'],
      },
    );
    assert.equal(updated.status, 200);
    assert.deepEqual(updated.data.response_types, [
      'code',
      'none',
      ...combinations.filter((v) => v !== 'token'),
    ]);
    await admin.clientPolicies.createProfiles({
      profiles: [
        profile('Secure', {
          executor: 'secure-response-type',
          configuration: { 'allow-token-response-type': false },
        }),
      ],
    });
    await admin.clientPolicies.updatePolicy({ policies: [policy('Browser', ['Secure'])] });
    const challenge = {
      code_challenge: await oidc.calculatePKCECodeChallenge(oidc.randomPKCECodeVerifier()),
      code_challenge_method: 'S256',
      nonce: oidc.randomNonce(),
    };
    for (const response_type of ['id_token', 'code id_token', 'code id_token token']) {
      const values = await silent({ response_type, ...challenge });
      assert.equal(
        values.get('error'),
        response_type === 'code id_token' ? 'login_required' : 'invalid_request',
      );
    }
    await admin.clientPolicies.createProfiles({ profiles: [profile('Secure', 'reject-implicit-grant')] });
    const blocked = await silent({ ...challenge, response_type: 'code id_token' });
    assert.equal(blocked.get('error_description'), 'Implicit/Hybrid flow is prohibited.');
    const pushed = await post(meta.pushed_authorization_request_endpoint, { ...params, ...challenge });
    assert.equal(pushed.status, 400);
    assert.equal((await pushed.json()).error_description, 'Implicit/Hybrid flow is prohibited.');
    return 'Implicit and hybrid combinations, PKCE redemption, front-channel hashes, UserInfo, registration and policy passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
