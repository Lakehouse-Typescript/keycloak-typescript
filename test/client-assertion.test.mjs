import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { randomUUID, createPublicKey } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { fixture, post, tenant } from './fixture.mjs';
import { credential, competingAssertions } from './client-assertion-contract.mjs';
import { profile, policy, confidential, rotating } from './client-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

const root = (issuer) => issuer + '/protocol/openid-connect/';
const issue = (issuer, proof, headers) =>
  post(root(issuer) + 'token', { grant_type: 'client_credentials', ...proof }, headers);
async function configure(admin, c, clientId = c.method, attributes = c.attributes) {
  return admin.clients.create({
    clientId,
    serviceAccountsEnabled: true,
    clientAuthenticatorType: c.provider,
    secret: c.secret,
    attributes,
  });
}
async function setup(t, opts = {}) {
  const app = await fixture(t, opts);
  await tenant(app.admin);
  return { ...app, issuer: app.baseUrl + '/realms/teams' };
}
test('Discovery algorithms accept matching registered client signatures', async (t) => {
  const { admin, issuer } = await setup(t);
  const metadata = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
  const algorithms = metadata.token_endpoint_auth_signing_alg_values_supported;
  assert.equal(new Set(algorithms).size, 13);
  for (const alg of algorithms) {
    const c = await credential(alg.startsWith('HS'), alg);
    await configure(admin, c, alg);
    assert.equal((await issue(issuer, await c.assertion(issuer, alg))).status, 200, alg);
  }
});
test('Only the registered method, algorithm and identity can authenticate a client', async (t) => {
  const { admin, issuer } = await setup(t);
  const c = await credential(true);
  const client_id = c.method;
  const ref = await configure(admin, c);
  const sign = (changes) => c.assertion(issuer, client_id, changes);
  const proof = await sign();
  const basic = { authorization: 'Basic ' + Buffer.from(client_id + ':' + c.secret).toString('base64') };
  assert.equal((await issue(issuer, proof, basic)).status, 401);
  for (const fields of [
    { ...proof, client_secret: c.secret },
    { ...proof, client_id: 'wrong' },
    { ...proof, client_assertion_type: 'other' },
    { ...proof, client_assertion_type: undefined },
    { client_assertion_type: proof.client_assertion_type },
    { client_id, client_secret: c.secret },
    await sign({ iss: 'other' }),
    await sign({ jti: '' }),
    await sign({ aud: [] }),
    await sign({ iat: undefined, exp: Math.floor(Date.now() / 1000) - 1 }),
    await sign({ nbf: Math.floor(Date.now() / 1000) + 120 }),
    await c.assertion(issuer, client_id, {}, undefined, 'HS512'),
  ]) {
    const res = await issue(issuer, fields);
    assert.ok([400, 401].includes(res.status));
    const body = await res.json();
    assert.equal(body.error, 'invalid_client');
    assert.ok(!JSON.stringify(body).includes(c.secret));
  }
  assert.equal((await issue(issuer, proof)).status, 200);
  await admin.clients.update(ref, { clientAuthenticatorType: 'client-secret' });
  assert.equal((await issue(issuer, await sign())).status, 401);
  assert.equal((await issue(issuer, { client_id, client_secret: c.secret })).status, 200);
  await admin.clients.update(ref, { clientAuthenticatorType: 'client-jwt' });
  assert.equal((await issue(issuer, await sign())).status, 400);
  await assert.rejects(admin.clients.update(ref, { clientAuthenticatorType: 'missing' }));
  await assert.rejects(
    admin.clients.update(ref, { attributes: { 'token.endpoint.auth.signing.max.exp': '-1' } }),
  );
});
test('Single-use records coordinate two servers, survive restarts and retain only a digest', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'assertion-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'identity.db') };
  const bootstrapAdmin = { username: 'admin', password: randomUUID() };
  await competingAssertions(storage, bootstrapAdmin);
  const { admin, issuer, server } = await setup(null, { storage, bootstrapAdmin });
  const c = await credential(true),
    jti = randomUUID();
  const proof = await c.assertion(issuer, c.method, { jti });
  try {
    await admin.realms.update({ realm: 'teams' }, { eventsEnabled: true });
    await configure(admin, c);
    const responses = await Promise.all(Array.from({ length: 8 }, () => issue(issuer, proof)));
    assert.deepEqual(responses.map((r) => r.status).sort(), [200, 400, 400, 400, 400, 400, 400, 400]);
    const events = await admin.realms.findEvents({ realm: 'teams', type: ['CLIENT_LOGIN'] });
    assert.ok(events.some((e) => e.details.client_auth_method === c.provider));
    assert.ok(!JSON.stringify(events).includes(proof.client_assertion));
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename, { readonly: true });
  try {
    const rows = db.prepare("select * from tickets where kind='assertion'").all();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].payload, '{}');
    for (const value of [jti, proof.client_assertion, c.secret])
      assert.ok(!JSON.stringify(rows).includes(value));
  } finally {
    db.close();
  }
  await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(issuer).port) });
  const replay = await post(root(issuer) + 'token/introspect', { ...proof, token: 'unknown' });
  assert.equal(replay.status, 400);
  assert.equal((await replay.json()).error_description, 'Token reuse detected');
  assert.equal((await issue(issuer, await c.assertion(issuer, c.method, { jti }))).status, 400);
  assert.equal((await issue(issuer, await c.assertion(issuer, c.method))).status, 200);
});
test('Assertion lifetime and active and rotated secret expiry are independent', async (t) => {
  const { admin, issuer } = await setup(t);
  await admin.clientPolicies.createProfiles({ profiles: [rotating] });
  await admin.clientPolicies.updatePolicy({ policies: [confidential] });
  const c = await credential(true);
  const ref = await configure(admin, c, c.method, {
    ...c.attributes,
    'token.endpoint.auth.signing.max.exp': '20',
  });
  const next = (await admin.clients.generateNewClientSecret(ref)).value;
  const attributes = (await admin.clients.findOne(ref)).attributes;
  const send = async (secret, claims) =>
    (await issue(issuer, await c.assertion(issuer, c.method, claims, new TextEncoder().encode(secret))))
      .status;
  const now = Math.floor(Date.now() / 1000);
  assert.equal(await send(c.secret), 200);
  assert.equal(await send(next, { iat: now - 30 }), 400);
  assert.equal(await send(next, { iat: undefined, exp: now + 10 }), 200);
  assert.equal(await send(next, { iat: undefined, exp: now + 35 }), 400);
  const time = t.mock.method(
    Date,
    'now',
    () => Number(attributes['client.secret.rotated.expiration.time']) * 1000,
  );
  try {
    assert.equal(await send(c.secret), 400);
    assert.equal(await send(next), 200);
    time.mock.mockImplementation(() => Number(attributes['client.secret.expiration.time']) * 1000);
    assert.equal(await send(next), 400);
  } finally {
    time.mock.restore();
  }
});
test('Static and allowlisted rotating keys resolve only from registered locations', async (t) => {
  const c = await credential(false, 'ES256'),
    replacement = await credential(false, 'ES256');
  let jwks = c.jwks;
  const reads = [];
  const http = createServer((req, res) => {
    reads.push(req.url);
    res.end(JSON.stringify(jwks));
  });
  http.listen(0, '127.0.0.1');
  await once(http, 'listening');
  t.after(() => http.close());
  const origin = 'http://127.0.0.1:' + http.address().port;
  const url = { 'use.jwks.url': 'true', 'jwks.url': origin + '/keys' };
  const blocked = await setup(t);
  await configure(blocked.admin, c, c.method, url);
  assert.equal((await issue(blocked.issuer, await c.assertion(blocked.issuer, c.method))).status, 400);
  assert.deepEqual(reads, []);
  const { admin, issuer } = await setup(t, { clientJwksOrigins: [origin] });
  const ref = await configure(admin, c, c.method, url);
  const send = async (k) => (await issue(issuer, await k.assertion(issuer, c.method))).status;
  assert.equal(await send(c), 200);
  jwks = replacement.jwks;
  assert.equal(await send(c), 400);
  assert.equal(await send(replacement), 200);
  const key = c.jwks.keys[0];
  const pem = createPublicKey({ key, format: 'jwk' }).export({ format: 'pem', type: 'spki' });
  await admin.clients.update(ref, {
    attributes: { 'use.jwks.url': 'false', 'jwt.credential.public.key': pem, 'jwt.credential.kid': key.kid },
  });
  assert.equal(await send(c), 200);
  assert.deepEqual(reads, ['/keys', '/keys', '/keys']);
});
test('Signed JWT policies evaluate the verified method and signature and apply to existing clients', async (t) => {
  const { admin, issuer } = await setup(t);
  const weak = await credential(false, 'RS256'),
    strong = await credential(false, 'ES256');
  await configure(admin, weak, 'rsa');
  await configure(admin, strong, 'ec');
  const secret = randomUUID();
  await admin.clients.create({ clientId: 'plain', secret, serviceAccountsEnabled: true });
  const rules = profile('Strict', {
    executor: 'secure-signature-algorithm-signed-jwt',
    configuration: { 'require-client-assertion': true },
  });
  await admin.clientPolicies.createProfiles({ profiles: [rules] });
  await admin.clientPolicies.updatePolicy({ policies: [policy('Service', [rules.name])] });
  assert.equal((await issue(issuer, await strong.assertion(issuer, 'ec'))).status, 200);
  for (const auth of [{ client_id: 'plain', client_secret: secret }, await weak.assertion(issuer, 'rsa')]) {
    const res = await issue(issuer, auth);
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'invalid_request');
  }
});
test('Dynamic registration replaces method, key and algorithm together', async (t) => {
  const { admin, issuer } = await setup(t);
  const { token } = await admin.realms.createClientsInitialAccess({ realm: 'teams' }, { count: 1 });
  const input = {
    redirect_uris: ['https://app.example.org/callback'],
    grant_types: ['client_credentials', 'authorization_code'],
    token_endpoint_auth_method: 'private_key_jwt',
    token_endpoint_auth_signing_alg: 'RS256',
  };
  const create = (data) =>
    registrationRequest('POST', issuer + '/clients-registrations/openid-connect', token, data);
  assert.equal((await create(input)).status, 400);
  const c = await credential(false);
  assert.equal(
    (await create({ ...input, jwks: c.jwks, token_endpoint_auth_signing_alg: 'HS256' })).status,
    400,
  );
  const created = await create({ ...input, jwks: c.jwks });
  assert.equal(created.status, 201);
  const { client_id, registration_client_uri, registration_access_token } = created.data;
  const changed = await registrationRequest('PUT', registration_client_uri, registration_access_token, {
    ...input,
    client_id,
    token_endpoint_auth_method: 'client_secret_jwt',
    token_endpoint_auth_signing_alg: 'HS256',
  });
  assert.equal(changed.status, 200);
  assert.equal(changed.data.jwks, undefined);
  assert.equal(changed.data.token_endpoint_auth_method, 'client_secret_jwt');
  assert.equal((await issue(issuer, await c.assertion(issuer, client_id))).status, 400);
  const shared = await credential(true);
  assert.equal(
    (
      await issue(
        issuer,
        await shared.assertion(issuer, client_id, {}, new TextEncoder().encode(changed.data.client_secret)),
      )
    ).status,
    200,
  );
});
