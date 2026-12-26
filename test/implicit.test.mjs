import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compactDecrypt, createLocalJWKSet, jwtVerify } from 'jose';
import * as oidc from 'openid-client';
import { post } from './fixture.mjs';
import { setup, redirect_uri, realm } from './session-fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { hash } from './implicit-contract.mjs';
import { recipient } from './authorization-response-contract.mjs';
import { policy, profile } from './client-policy-contract.mjs';

async function application(t, client = {}) {
  const app = await setup(t, {}, () => ({ implicitFlowEnabled: true, ...client }));
  const { admin, issuer, clients } = app;
  const client_id = 'one',
    nonce = oidc.randomNonce(),
    state = oidc.randomState();
  const meta = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
  const fields = {
    client_id,
    redirect_uri,
    nonce,
    state,
    scope: 'openid email',
    response_type: 'id_token token',
  };
  const visit = (changes = {}, prior = '') =>
    post(meta.authorization_endpoint, { ...fields, ...changes }, { cookie: prior });
  const login = (page) => submit(page, { username: 'alice', password: app.password });
  const update = (changes) => admin.clients.update({ id: clients.one }, changes);
  const access = (token) => fetch(meta.userinfo_endpoint, { headers: { authorization: 'Bearer ' + token } });
  const verify = async (token, alg = 'RS256') => {
    const keys = createLocalJWKSet(await (await fetch(meta.jwks_uri)).json());
    return (await jwtVerify(token, keys, { issuer, algorithms: [alg] })).payload;
  };
  return { ...app, visit, login, update, access, meta, fields, verify };
}
function fragment(res) {
  assert.equal(res.status, 302);
  const url = new URL(res.headers.get('location'));
  assert.ok(!url.search && url.hash);
  return Object.fromEntries(new URLSearchParams(url.hash.slice(1)));
}

test('An implicit-only client can reuse an SSO login, and sign-out ends both access grants', async (t) => {
  const app = await application(t, { standardFlowEnabled: false });
  const first = await app.login(await app.visit());
  const grant = fragment(first);
  const second = fragment(
    await app.visit({ response_type: 'token id_token', prompt: 'none' }, cookie(first)),
  );
  assert.ok(grant.id_token && second.id_token && grant.access_token !== second.access_token);
  assert.equal(second.session_state, grant.session_state);
  assert.equal((await app.access(grant.access_token)).status, 200);
  assert.equal((await app.access(second.access_token)).status, 200);
  const hybrid = fragment(await app.visit({ response_type: 'code id_token' }));
  assert.equal(hybrid.error, 'unauthorized_client');
  assert.match(hybrid.error_description, /Standard flow is disabled/);
  await app.admin.users.logout({ id: app.id });
  assert.equal((await app.access(grant.access_token)).status, 401);
  assert.equal((await app.access(second.access_token)).status, 401);
});
test('Hybrid form POST binds each returned value to the ID token and preserves the code verifier', async (t) => {
  const app = await application(t, {
    attributes: {
      'id.token.signed.response.alg': 'ES384',
      'access.token.lifespan': '84',
      'pkce.code.challenge.method': 'S256',
    },
  });
  const verifier = oidc.randomPKCECodeVerifier();
  const challenge = await oidc.calculatePKCECodeChallenge(verifier);
  const response = await app.login(
    await app.visit({
      response_type: 'token code id_token',
      response_mode: 'form_post',
      code_challenge: challenge,
      code_challenge_method: 'S256',
    }),
  );
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('location'), null);
  const html = await response.text();
  const values = Object.fromEntries(
    [...html.matchAll(/name="([^"]+)" value="([^"]+)"/g)].map((m) => [m[1], m[2]]),
  );
  assert.ok(!values.refresh_token && values.code && values.access_token && values.id_token);
  const identity = await app.verify(values.id_token, 'ES384');
  assert.equal(identity.c_hash, hash(values.code, 'ES384'));
  assert.equal(identity.s_hash, hash(app.fields.state, 'ES384'));
  assert.equal(identity.at_hash, hash(values.access_token, 'ES384'));
  assert.equal(identity.exp - identity.iat, 84);
  assert.equal(identity.nonce, app.fields.nonce);
  assert.equal(identity.email, 'alice@example.org');
  const r = await app.token('one', {
    grant_type: 'authorization_code',
    redirect_uri,
    code: values.code,
    code_verifier: verifier,
  });
  assert.equal(r.status, 200);
  const grant = await r.json();
  assert.ok(grant.refresh_token && values.access_token !== grant.access_token);
  assert.equal(grant.session_state, values.session_state);
  assert.equal((await app.access(values.access_token)).status, 200);
});
test('Pure implicit lifetime honors the client session cap and uses the realm setting over the code-flow override', async (t) => {
  const app = await application(t, {
    attributes: { 'client.session.max.lifespan': '105', 'access.token.lifespan': '23' },
  });
  await app.admin.realms.update({ realm }, { accessTokenLifespanForImplicitFlow: 168 });
  const values = fragment(await app.login(await app.visit()));
  const claims = await app.verify(values.access_token);
  assert.ok(claims.exp - claims.iat >= 100 && claims.exp - claims.iat <= 105);
  assert.equal(Number(values.expires_in), claims.exp - claims.iat);
  assert.equal((await app.verify(values.id_token)).exp, claims.exp);
  await assert.rejects(
    app.admin.realms.update({ realm }, { accessTokenLifespanForImplicitFlow: 0 }),
    (e) => e.response?.status === 400,
  );
});
test('A signed pushed request can deliver a nested encrypted ID token with detached signature claims', async (t) => {
  const target = await recipient();
  const { privateKey, publicKey } = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const jwk = await crypto.subtle.exportKey('jwk', publicKey);
  const app = await application(t, {
    attributes: {
      'id.token.as.detached.signature': 'true',
      'id.token.signed.response.alg': 'PS512',
      'id.token.encrypted.response.alg': 'RSA-OAEP-256',
      'id.token.encrypted.response.enc': 'A256GCM',
      'use.jwks.string': 'true',
      'jwks.string': JSON.stringify({
        keys: [...target.jwks.keys, { ...jwk, alg: 'ES256', kid: 'signer', use: 'sig' }],
      }),
      'request.object.required': 'request or request_uri',
      'require.pushed.authorization.requests': 'true',
    },
  });
  const secret = (await app.admin.clients.getClientSecret({ id: app.clients.one })).value;
  const config = await oidc.discovery(new URL(app.issuer), 'one', secret, oidc.ClientSecretBasic(secret), {
    execute: [oidc.allowInsecureRequests],
  });
  const signed = await oidc.buildAuthorizationUrlWithJAR(
    config,
    { ...app.fields, response_type: 'code id_token' },
    { key: privateKey, kid: 'signer' },
  );
  const start = await oidc.buildAuthorizationUrlWithPAR(config, signed.searchParams);
  const response = fragment(await app.login(await fetch(start, { redirect: 'manual' })));
  const { plaintext } = await compactDecrypt(response.id_token, target.privateKey);
  const claims = await app.verify(new TextDecoder().decode(plaintext), 'PS512');
  assert.equal(claims.c_hash, hash(response.code, 'PS512'));
  assert.equal(claims.nonce, app.fields.nonce);
  assert.equal(claims.s_hash, hash(app.fields.state, 'PS512'));
  assert.equal(claims.sub, app.id);
  assert.equal(claims.email, undefined);
  assert.equal(claims.at_hash, undefined);
  assert.equal((await fetch(start, { redirect: 'manual' })).status, 400);
});
test('Unencrypted query transport, malformed response types and late policy changes stop issuance', async (t) => {
  const app = await application(t);
  const invalid = await app.visit({ response_mode: 'query' });
  const query = new URL(invalid.headers.get('location')).searchParams;
  assert.equal(query.get('error'), 'invalid_request');
  assert.ok(!query.has('id_token') && !query.has('access_token'));
  for (const response_type of ['none id_token', 'token token', 'code unknown']) {
    const result = await app.visit({ response_type });
    assert.equal(
      new URL(result.headers.get('location')).searchParams.get('error'),
      'unsupported_response_type',
    );
  }
  const pending = await app.visit();
  await app.update({ implicitFlowEnabled: false });
  assert.equal((await app.login(pending)).status, 400);
  await app.update({ implicitFlowEnabled: true });
  const second = await app.visit();
  await app.admin.clientPolicies.createProfiles({
    profiles: [profile('No implicit', 'reject-implicit-grant')],
  });
  await app.admin.clientPolicies.updatePolicy({
    policies: [policy('Browser', ['No implicit'], 'grant-type', { grant_types: ['implicit'] })],
  });
  assert.equal((await app.login(second)).status, 400);
  assert.equal(fragment(await app.visit()).error, 'invalid_request');
  assert.equal((await app.visit({ response_type: 'code id_token' })).status, 200);
  assert.equal((await app.sessions()).length, 0);
});
