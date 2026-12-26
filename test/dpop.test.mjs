import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';
import Database from 'better-sqlite3';
import { decodeJwt, SignJWT } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';
import { submit } from './forms.mjs';
import { signer, competingProofs } from './dpop-contract.mjs';
import { policy, profile } from './client-policy-contract.mjs';
import { audienceMapper } from './exchange.mjs';

const redirect_uri = 'https://app.example.org/callback';
async function setup(t, options = {}) {
  const app = await fixture(t, options);
  const { admin, baseUrl } = app;
  const alice = await tenant(admin);
  const issuer = baseUrl + '/realms/teams',
    root = issuer + '/protocol/openid-connect/',
    token = root + 'token';
  const client_id = 'reports',
    client_secret = randomUUID();
  const ref = await admin.clients.create({
    clientId: client_id,
    serviceAccountsEnabled: true,
    directAccessGrantsEnabled: true,
    secret: client_secret,
    redirectUris: [redirect_uri],
    webOrigins: [new URL(redirect_uri).origin],
    attributes: { 'dpop.bound.access.tokens': 'true', 'standard.token.exchange.enabled': 'true' },
    protocolMappers: [audienceMapper(client_id)],
  });
  const key = await signer(),
    auth = { client_id, client_secret };
  const grant = (proof, data = {}) =>
    post(token, { ...auth, grant_type: 'client_credentials', ...data }, proof ? { DPoP: proof } : {});
  const login = async () => {
    const r = await grant(await key.proof(token), {
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid email',
    });
    assert.equal(r.status, 200);
    return r.json();
  };
  return { ...app, issuer, root, token, key, ref, auth, grant, login, alice };
}
test('Every advertised DPoP algorithm binds access to its public key', async (t) => {
  const { issuer, token, grant } = await setup(t);
  const doc = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
  assert.equal(new Set(doc.dpop_signing_alg_values_supported).size, 10);
  for (const alg of doc.dpop_signing_alg_values_supported) {
    const key = await signer(alg);
    const res = await grant(await key.proof(token));
    assert.equal(res.status, 200, alg);
    const access = decodeJwt((await res.json()).access_token);
    assert.equal(access.typ, 'DPoP');
    assert.deepEqual(access.cnf, { jkt: key.thumbprint, 'kc-jkt-type': 'DPoP' });
  }
});
test('DPoP validation checks the protected header, required claims, target and clock before issuing a grant', async (t) => {
  const { token, grant, key, admin, ref } = await setup(t);
  await admin.clients.update(ref, { attributes: { 'dpop.bound.access.tokens': 'false' } });
  assert.equal((await grant()).status, 200);
  const other = await signer();
  const sign = (claims, header) => key.proof(token, 'POST', undefined, claims, header);
  const now = Math.floor(Date.now() / 1000);
  for (const [payload, header] of [
    [{}, { typ: 'JWT' }],
    [{}, { jwk: undefined }],
    [{}, { jwk: other.jwk }],
    [{}, { jwk: { ...key.jwk, use: 'enc' } }],
    [{}, { jwk: { ...key.jwk, d: 'invalid' } }],
    [{ jti: '' }],
    [{ jti: undefined }],
    [{ iat: undefined }],
    [{ htm: undefined }],
    [{ htu: undefined }],
    [{ htu: 'relative' }],
    [{ htu: token + '/other' }],
    [{ htm: 'GET' }],
    [{ iat: now + 45 }],
    [{ iat: now - 60 }],
  ]) {
    const response = await grant(await sign(payload, header));
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'invalid_request');
  }
  const duplicate = await sign();
  assert.equal((await grant(duplicate + ', ' + duplicate)).status, 400);
  assert.equal((await grant(await sign({ htu: token + '?v=2' }))).status, 200);
});
test('Protected resources check the authorization scheme, proof, token hash and path on each request', async (t) => {
  const { issuer, login, key, root, alice } = await setup(t);
  const { access_token } = await login();
  const info = root + 'userinfo',
    account = issuer + '/account';
  const read = (url, proof, scheme = 'DPoP') =>
    fetch(url, {
      headers: {
        authorization: scheme + ' ' + access_token,
        accept: 'application/json',
        ...(proof ? { DPoP: proof } : {}),
      },
    });
  const valid = await key.proof(info, 'GET', access_token);
  assert.equal((await read(info)).status, 401);
  assert.equal((await read(info, valid, 'Bearer')).status, 401);
  assert.equal((await read(info, await key.proof(info, 'GET'))).status, 401);
  assert.equal((await read(info, await key.proof(info, 'GET', 'other'))).status, 401);
  assert.equal((await read(account, valid)).status, 401);
  const response = await read(info + '?query=omitted', valid);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).sub, alice.id);
  assert.equal((await read(info, valid)).status, 401);
  const mine = await read(account, await key.proof(account, 'GET', access_token));
  assert.equal(mine.status, 200);
  assert.equal((await mine.json()).username, 'alice');
  assert.equal((await post(info, { access_token })).status, 401);
  const postInfo = await post(
    info,
    {},
    { authorization: 'DPoP ' + access_token, DPoP: await key.proof(info, 'POST', access_token) },
  );
  assert.equal(postInfo.status, 200);
  const options = await fetch(info, {
    method: 'OPTIONS',
    headers: {
      origin: new URL(redirect_uri).origin,
      'access-control-request-headers': 'DPoP, Authorization',
    },
  });
  assert.match(options.headers.get('access-control-allow-headers'), /DPoP/i);
});
test('Admin API accepts a bound token only with a resource proof for that operation', async (t) => {
  const { bootstrapAdmin, baseUrl } = await fixture(t);
  const key = await signer(),
    token = baseUrl + '/realms/master/protocol/openid-connect/token',
    resource = baseUrl + '/admin/realms/master';
  const r = await post(
    token,
    { ...bootstrapAdmin, client_id: 'admin-cli', grant_type: 'password' },
    { DPoP: await key.proof(token) },
  );
  assert.equal(r.status, 200);
  const { access_token } = await r.json();
  const headers = {
    authorization: 'DPoP ' + access_token,
    DPoP: await key.proof(resource, 'GET', access_token),
  };
  assert.equal((await fetch(resource, { headers: { authorization: 'Bearer ' + access_token } })).status, 401);
  assert.equal((await fetch(resource, { headers })).status, 200);
  assert.equal((await fetch(resource, { headers })).status, 401);
});
test('Exchange retains proof binding and revocation invalidates introspection', async (t) => {
  const { auth, login, key, root, token, grant } = await setup(t);
  const pair = await login();
  const data = {
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    subject_token: pair.access_token,
    scope: 'openid',
  };
  const other = await signer();
  assert.equal((await grant(await other.proof(token), data)).status, 400);
  const r = await grant(await key.proof(token), data);
  assert.equal(r.status, 200);
  const { access_token } = await r.json();
  assert.equal(decodeJwt(access_token).cnf.jkt, key.thumbprint);
  const lookup = async () =>
    (await (await post(root + 'token/introspect', { ...auth, token: access_token })).json()).active;
  assert.equal(await lookup(), true);
  assert.equal((await post(root + 'revoke', { ...auth, token: access_token })).status, 200);
  assert.equal(await lookup(), false);
});
test('Signed authorization requests preserve the key thumbprint through PAR and code exchange', async (t) => {
  const { key, root, token, issuer, grant, auth, alice, ref, admin } = await setup(t);
  await admin.clients.update(ref, { attributes: { 'request.object.signature.alg': 'HS256' } });
  const other = await signer();
  const params = {
    client_id: auth.client_id,
    redirect_uri,
    response_type: 'code',
    scope: 'openid',
    dpop_jkt: key.thumbprint,
  };
  const request = await new SignJWT(params)
    .setIssuer(auth.client_id)
    .setAudience(issuer)
    .setExpirationTime('2m')
    .setProtectedHeader({ alg: 'HS256' })
    .sign(new TextEncoder().encode(auth.client_secret));
  const par = root + 'ext/par/request';
  const push = async (k) => post(par, { ...auth, request }, { DPoP: await k.proof(par) });
  assert.equal((await push(other)).status, 400);
  for (const pushed of [true, false]) {
    const ref = pushed ? { request_uri: (await (await push(key)).json()).request_uri } : { request };
    const page = await fetch(root + 'auth?' + new URLSearchParams({ client_id: auth.client_id, ...ref }), {
      redirect: 'manual',
    });
    assert.equal(page.status, 200);
    const result = await submit(page, { username: 'alice', password: alice.password });
    const code = new URL(result.headers.get('location')).searchParams.get('code');
    assert.ok(code);
    const res = await grant(await other.proof(token), {
      grant_type: 'authorization_code',
      redirect_uri,
      code,
    });
    assert.equal(res.status, 400);
    assert.match((await res.json()).error_description, /does not match dpop_jkt/);
  }
});
test('Required binding excludes front-channel grants and rechecks issuer policy on refresh', async (t) => {
  const { admin, ref, root, auth, token, grant, key, alice } = await setup(t);
  await admin.clients.update(ref, { implicitFlowEnabled: true });
  const authUrl =
    root +
    'auth?' +
    new URLSearchParams({
      client_id: auth.client_id,
      scope: 'openid',
      nonce: 'nonce',
      redirect_uri,
      response_type: 'id_token',
    });
  const response = await fetch(authUrl, { redirect: 'manual' });
  assert.equal(response.status, 302);
  assert.equal(
    new URLSearchParams(new URL(response.headers.get('location')).hash.slice(1)).get('error'),
    'unauthorized_client',
  );
  const client_id = 'native';
  const native = await admin.clients.create({
    clientId: client_id,
    publicClient: true,
    directAccessGrantsEnabled: true,
  });
  const ordinary = await post(token, {
    client_id,
    grant_type: 'password',
    username: 'alice',
    password: alice.password,
  });
  const { refresh_token } = await ordinary.json();
  assert.ok(refresh_token);
  await admin.clients.update(native, { attributes: { 'dpop.bound.access.tokens': 'true' } });
  const upgraded = await post(
    token,
    { client_id, grant_type: 'refresh_token', refresh_token },
    { DPoP: await key.proof(token) },
  );
  assert.equal(upgraded.status, 400);
  assert.equal((await upgraded.json()).error, 'invalid_grant');
  const rules = profile('Require', 'dpop-bind-enforcer');
  await admin.clientPolicies.createProfiles({ profiles: [rules] });
  await admin.clientPolicies.updatePolicy({ policies: [policy('Require', [rules.name])] });
  await assert.rejects(
    admin.clients.create({ clientId: 'other', publicClient: true }),
    (e) => e.response?.status === 400,
  );
  assert.equal((await grant()).status, 400);
});
test('DPoP proof records survive restart, protect the whole acceptance window, and retain no JWT or key', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'proof-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(directory, 'proof.db') },
    bootstrapAdmin = { username: 'admin', password: randomUUID() };
  await competingProofs(storage, bootstrapAdmin);
  const app = await setup(null, { storage, bootstrapAdmin });
  const { issuer, token, key, auth, grant, server } = app;
  const jti = randomUUID(),
    iat = Math.floor(Date.now() / 1000);
  const proof = await key.proof(token, 'POST', undefined, { jti, iat });
  try {
    assert.equal((await grant(proof)).status, 200);
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename, { readonly: true });
  try {
    const rows = db.prepare("select * from tickets where kind='dpop'").all();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].expires, iat + 26);
    for (const val of [jti, key.thumbprint, proof, key.jwk.x]) assert.ok(!JSON.stringify(rows).includes(val));
  } finally {
    db.close();
  }
  await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(issuer).port) });
  const clock = t.mock.method(Date, 'now', () => (iat + 24) * 1000);
  try {
    const response = await post(token, { ...auth, grant_type: 'client_credentials' }, { DPoP: proof });
    assert.equal((await response.json()).error_description, 'DPoP proof has already been used');
  } finally {
    clock.mock.restore();
  }
});
