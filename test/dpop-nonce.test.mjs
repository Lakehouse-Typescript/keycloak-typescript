import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { policy, profile } from './client-policy-contract.mjs';
import { randomUUID } from 'node:crypto';
import * as oidc from 'openid-client';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';
import { signer } from './dpop-contract.mjs';
import { submit } from './forms.mjs';

const origin = 'https://portal.example.org',
  redirect_uri = origin + '/callback';
const setting = 'dpop.nonce.required';
async function setup(t, enabled = true) {
  const app = await fixture(t, { oidc: { requireDPoPNonce: enabled } });
  const { admin, baseUrl } = app,
    realm = 'proof';
  const { id, password } = await tenant(admin, realm);
  const issuer = baseUrl + '/realms/' + realm;
  const root = issuer + '/protocol/openid-connect/',
    token = root + 'token',
    userinfo = root + 'userinfo';
  const client_id = 'reports';
  const ref = await admin.clients.create({
    clientId: client_id,
    publicClient: true,
    redirectUris: [redirect_uri],
    webOrigins: [origin],
    directAccessGrantsEnabled: true,
    attributes: { 'dpop.bound.access.tokens': 'true' },
  });
  const form = { client_id, username: 'alice', password, grant_type: 'password', scope: 'openid email' };
  const key = await signer();
  const send = async (claims = {}, fields = form, signing = key) =>
    post(token, fields, { origin, DPoP: await signing.proof(token, 'POST', undefined, claims) });
  const set = (value) => admin.realms.update({ realm }, { attributes: { [setting]: value } });
  return { ...app, realm, ref, id, password, issuer, root, token, userinfo, key, send, set, client_id, form };
}
async function challenge(response, resource = false) {
  assert.equal(response.status, resource ? 401 : 400);
  assert.equal((await response.json()).error, 'use_dpop_nonce');
  assert.equal(response.headers.get('www-authenticate'), resource ? 'DPoP error="use_dpop_nonce"' : null);
  assert.match(response.headers.get('cache-control'), /no-store/);
  const nonce = response.headers.get('dpop-nonce');
  assert.ok(nonce && /^[\w.-]+$/.test(nonce));
  return nonce;
}

test('nonce policy inherits the server default, accepts a realm override and leaves bearer grants alone', async (t) => {
  const { set, admin, realm, ref, form, send, token } = await setup(t, false);
  assert.equal((await send()).status, 200);
  await set('true');
  await admin.realms.update({ realm }, { attributes: { parRequestUriLifespan: '42' } });
  assert.equal((await admin.realms.export({ realm })).attributes[setting], 'true');
  await assert.rejects(set('yes'), (e) => e.response?.status === 400);
  const nonce = await challenge(await send());
  assert.equal((await send({ nonce })).status, 200);
  const missing = await post(token, form);
  assert.equal((await missing.json()).error, 'invalid_request');
  assert.equal(missing.headers.get('dpop-nonce'), null);
  await admin.clients.update(ref, { attributes: { 'dpop.bound.access.tokens': 'false' } });
  assert.equal((await (await post(token, form)).json()).token_type, 'Bearer');
  await challenge(await send());
  await set('');
  assert.equal((await send()).status, 200);
});
test('nonces are key-bound, reusable with fresh proofs, and distinct for authorization and resources', async (t) => {
  const { send, key, userinfo, id, issuer, form, token, set } = await setup(t);
  const first = await send();
  assert.equal(first.headers.get('access-control-allow-origin'), origin);
  assert.match(first.headers.get('access-control-expose-headers'), /DPoP-Nonce/i);
  const nonce = await challenge(first);
  const other = await signer();
  const next = await challenge(await send({ nonce }, form, other));
  assert.ok(next !== nonce);
  assert.equal((await send({ nonce: next }, form, other)).status, 200);
  for (const wrong of [null, 1, {}, 'bad', nonce + 'extra']) await challenge(await send({ nonce: wrong }));
  const proof = await key.proof(token, 'POST', undefined, { nonce });
  const same = () => post(token, form, { DPoP: proof });
  const { access_token } = await (await same()).json();
  assert.ok(access_token);
  assert.equal((await (await same()).json()).error_description, 'DPoP proof has already been used');
  assert.equal((await send({ nonce })).status, 200);
  const get = async (url, n, from = origin, signing = key) =>
    fetch(url, {
      headers: {
        origin: from,
        authorization: 'DPoP ' + access_token,
        DPoP: await signing.proof(url, 'GET', access_token, { nonce: n }),
      },
    });
  const mismatch = await get(userinfo, nonce, origin, other);
  assert.equal(mismatch.status, 401);
  assert.equal(mismatch.headers.get('dpop-nonce'), null);
  const denied = await get(userinfo, nonce, 'https://unregistered.example.org');
  assert.equal(denied.headers.get('access-control-allow-origin'), null);
  assert.equal(denied.headers.get('access-control-expose-headers'), null);
  const result = await get(userinfo, nonce);
  assert.equal(result.headers.get('access-control-allow-origin'), origin);
  assert.match(result.headers.get('access-control-expose-headers'), /DPoP-Nonce, WWW-Authenticate/i);
  const resource = await challenge(result, true);
  assert.ok(resource !== nonce);
  assert.equal((await (await get(userinfo, resource)).json()).sub, id);
  assert.equal((await get(issuer + '/account', resource)).status, 200);
  await challenge(await send({ nonce: resource }));
  await set('false');
  assert.equal((await send()).status, 200);
  await set(null);
  await challenge(await send());
});

test('a challenged PAR, code or rotating refresh grant can be retried without spending it', async (t) => {
  const { admin, realm, root, send, client_id, password, key } = await setup(t);
  await admin.realms.update({ realm }, { revokeRefreshToken: true, refreshTokenMaxReuse: 0 });
  const par = root + 'ext/par/request';
  const code_verifier = oidc.randomPKCECodeVerifier();
  const params = {
    client_id,
    redirect_uri,
    response_type: 'code',
    scope: 'openid',
    nonce: 'login-nonce',
    code_challenge_method: 'S256',
    code_challenge: await oidc.calculatePKCECodeChallenge(code_verifier),
  };
  const push = async (nonce) =>
    post(par, params, { DPoP: await key.proof(par, 'POST', undefined, { nonce }) });
  const n = await challenge(await push());
  const pushed = await push(n);
  assert.equal(pushed.status, 201);
  const { request_uri } = await pushed.json();
  const page = await fetch(root + 'auth?' + new URLSearchParams({ request_uri, client_id }), {
    redirect: 'manual',
  });
  const result = await submit(page, { username: 'alice', password });
  const code = new URL(result.headers.get('location')).searchParams.get('code');
  assert.ok(code);
  const redeem = { client_id, redirect_uri, grant_type: 'authorization_code', code, code_verifier };
  await challenge(await send({}, redeem));
  const exchange = await send({ nonce: n }, redeem);
  assert.equal(exchange.status, 200);
  const pair = await exchange.json();
  assert.equal(decodeJwt(pair.id_token).nonce, 'login-nonce');
  const refresh = { grant_type: 'refresh_token', client_id, refresh_token: pair.refresh_token };
  const nonce = await challenge(await send({ nonce: 'stale' }, refresh));
  const renewed = await send({ nonce }, refresh);
  assert.equal(renewed.status, 200);
  assert.ok((await renewed.json()).refresh_token !== pair.refresh_token);
  assert.equal((await send({ nonce }, refresh)).status, 400);
});

test('openid-client retries both challenge types at a shared origin', async (t) => {
  const { issuer, client_id, id, password } = await setup(t);
  const config = await oidc.discovery(
    new URL(issuer),
    client_id,
    { token_endpoint_auth_method: 'none' },
    oidc.None(),
    { execute: [oidc.allowInsecureRequests] },
  );
  const seen = [];
  config[oidc.customFetch] = async (...args) => {
    const response = await fetch(...args);
    seen.push(response.status);
    return response;
  };
  const DPoP = oidc.getDPoPHandle(config, await oidc.randomDPoPKeyPair());
  const grant = await oidc.genericGrantRequest(
    config,
    'password',
    { username: 'alice', password, scope: 'openid email' },
    { DPoP },
  );
  assert.equal((await oidc.fetchUserInfo(config, grant.access_token, id, { DPoP })).sub, id);
  const renewed = await oidc.refreshTokenGrant(config, grant.refresh_token, undefined, { DPoP });
  assert.equal(renewed.token_type, 'dpop');
  assert.deepEqual(seen, [400, 200, 401, 200, 400, 200]);
});

test('administrative requests use the token issuer policy and retry across transaction boundaries', async (t) => {
  const { baseUrl, bootstrapAdmin, realm, key, send } = await setup(t);
  const token = baseUrl + '/realms/master/protocol/openid-connect/token';
  const login = async (nonce) =>
    post(
      token,
      { ...bootstrapAdmin, client_id: 'admin-cli', grant_type: 'password' },
      { DPoP: await key.proof(token, 'POST', undefined, { nonce }) },
    );
  const n = await challenge(await login());
  await challenge(await send({ nonce: n }));
  const { access_token } = await (await login(n)).json();
  const url = baseUrl + '/admin/realms/' + realm;
  const read = async (nonce) =>
    fetch(url, {
      headers: {
        authorization: 'DPoP ' + access_token,
        DPoP: await key.proof(url, 'GET', access_token, { nonce }),
      },
    });
  const challengeValue = await challenge(await read(n), true);
  assert.equal((await (await read(challengeValue)).json()).realm, realm);
});

test('a nonce expires at sixty seconds and the next challenge restores synchronization', async (t) => {
  const { send } = await setup(t);
  const nonce = await challenge(await send());
  const { iat, exp } = decodeJwt(nonce);
  assert.equal(exp - iat, 60);
  let time = exp - 1;
  const clock = t.mock.method(Date, 'now', () => time * 1000);
  try {
    assert.equal((await send({ nonce })).status, 200);
    time = exp;
    const replacement = await challenge(await send({ nonce }));
    assert.ok(replacement !== nonce);
    assert.equal((await send({ nonce: replacement })).status, 200);
  } finally {
    clock.mock.restore();
  }
});

test('a nonce remains usable during passive key rotation and renews after the old key is disabled', async (t) => {
  const { admin, realm, send } = await setup(t);
  const providerType = 'org.keycloak.keys.KeyProvider';
  const { id: parentId } = await admin.realms.findOne({ realm });
  const keys = await admin.components.find({ parent: parentId, type: providerType });
  const original = keys.find((c) => c.providerId === 'hmac-generated');
  const nonce = await challenge(await send());
  await admin.components.create({
    providerType,
    parentId,
    providerId: 'hmac-generated',
    name: 'Rotation',
    config: { priority: ['220'], algorithm: ['HS512'] },
  });
  const update = (fields) =>
    admin.components.update({ id: original.id }, { ...original, config: { ...original.config, ...fields } });
  await update({ active: ['false'] });
  assert.equal((await send({ nonce })).status, 200);
  await update({ active: ['false'], enabled: ['false'] });
  const next = await challenge(await send({ nonce }));
  assert.ok(decodeProtectedHeader(next).kid !== decodeProtectedHeader(nonce).kid);
  assert.equal((await send({ nonce: next })).status, 200);
});

test('policy-enforced revocation challenges before changing the session', async (t) => {
  const { admin, send, key, client_id, root, userinfo } = await setup(t);
  const profileEntry = profile('Sender', {
    executor: 'dpop-bind-enforcer',
    configuration: { 'allow-only-refresh-token-binding': true },
  });
  await admin.clientPolicies.createProfiles({ profiles: [profileEntry] });
  await admin.clientPolicies.updatePolicy({ policies: [policy('Proofs', [profileEntry.name])] });
  const nonce = await challenge(await send());
  const { access_token, refresh_token } = await (await send({ nonce })).json();
  const revoke = root + 'revoke';
  const end = async (n) =>
    post(
      revoke,
      { client_id, token: refresh_token },
      { DPoP: await key.proof(revoke, 'POST', undefined, { nonce: n }) },
    );
  const read = async (n) =>
    fetch(userinfo, {
      headers: {
        authorization: 'DPoP ' + access_token,
        DPoP: await key.proof(userinfo, 'GET', access_token, { nonce: n }),
      },
    });
  await challenge(await end());
  const resource = await challenge(await read(), true);
  assert.equal((await read(resource)).status, 200);
  assert.equal((await end(nonce)).status, 200);
  assert.equal((await read(resource)).status, 401);
});

test('CLI nonce setting enables the master realm and rejects unexpected values', async (t) => {
  const password = randomUUID();
  const start = (value) =>
    spawn(process.execPath, [fileURLToPath(new URL('../dist/cli.js', import.meta.url))], {
      env: {
        ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('KC_'))),
        KC_DB_URL: ':memory:',
        KC_HTTP_PORT: '0',
        KC_DPOP_NONCE_REQUIRED: value,
        KC_BOOTSTRAP_ADMIN_USERNAME: 'admin',
        KC_BOOTSTRAP_ADMIN_PASSWORD: password,
      },
    });
  const invalid = start('maybe');
  t.after(() => invalid.kill());
  assert.equal((await once(invalid, 'exit', { signal: AbortSignal.timeout(30000) }))[0], 1);
  const server = start('true');
  const exit = once(server, 'exit');
  t.after(async () => {
    server.kill();
    await exit;
  });
  const [message] = await Promise.race([
    once(server.stdout, 'data', { signal: AbortSignal.timeout(30000) }),
    exit.then(() => {
      throw Error('CLI ended before listening');
    }),
  ]);
  const token =
    message
      .toString()
      .trim()
      .replace(/^Listening on /, '') + '/realms/master/protocol/openid-connect/token';
  const key = await signer();
  const login = async (nonce) =>
    post(
      token,
      { grant_type: 'password', username: 'admin', password, client_id: 'admin-cli' },
      { DPoP: await key.proof(token, 'POST', undefined, { nonce }) },
    );
  const nonce = await challenge(await login());
  assert.equal((await login(nonce)).status, 200);
});
