import assert from 'node:assert/strict';
import { test } from 'node:test';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { exportJWK, exportSPKI, generateKeyPair, SignJWT } from 'jose';
import { randomUUID } from 'node:crypto';
import { setup, realm, redirect_uri } from './session-fixture.mjs';
import { post } from './fixture.mjs';
import { submit } from './forms.mjs';
import { encryptRequest } from './request-object-contract.mjs';
import { providerType } from './key-contract.mjs';
import { policy, profile } from './client-policy-contract.mjs';

async function signing(alg = 'ES256') {
  const { privateKey, publicKey } = await generateKeyPair(alg);
  const jwk = { ...(await exportJWK(publicKey)), use: 'sig', alg, kid: randomUUID() };
  return {
    privateKey,
    publicKey,
    jwk,
    attributes: { 'use.jwks.string': 'true', 'jwks.string': JSON.stringify({ keys: [jwk] }) },
  };
}
async function application(t, options = {}) {
  const key = await signing();
  const app = await setup(t, options, () => ({ attributes: key.attributes }));
  const { issuer, admin, clients } = app;
  const client_id = 'one',
    client_secret = (await admin.clients.getClientSecret({ id: clients.one })).value;
  const root = issuer + '/protocol/openid-connect/';
  const metadata = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
  const update = (attributes) => admin.clients.update({ id: clients.one }, { attributes });
  const visit = (values) => post(root + 'auth', { client_id, ...values });
  const push = (request, outer = {}) =>
    post(root + 'ext/par/request', { client_id, client_secret, request, ...outer });
  const sign = (changes = {}, material = key) => {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({
      iss: client_id,
      aud: issuer,
      iat: now,
      nbf: now,
      exp: now + 120,
      client_id,
      redirect_uri,
      scope: 'openid email',
      response_type: 'code',
      prompt: 'none',
      state: 'from JWT',
      ...changes,
    })
      .setProtectedHeader({ alg: material.jwk.alg, kid: material.jwk.kid, typ: 'oauth-authz-req+jwt' })
      .sign(material.privateKey);
  };
  return { ...app, key, client_secret, metadata, update, visit, push, sign };
}
function outcome(res, error = 'login_required') {
  assert.equal(res.status, 302);
  const q = new URL(res.headers.get('location')).searchParams;
  assert.equal(q.get('error'), error);
  assert.equal(q.get('state'), 'from JWT');
  return q;
}
test('All advertised request signature algorithms work with the corresponding client material', async (t) => {
  const app = await application(t);
  for (const alg of app.metadata.request_object_signing_alg_values_supported) {
    const key = alg.startsWith('HS')
      ? { privateKey: new TextEncoder().encode(app.client_secret), jwk: { alg } }
      : await signing(alg);
    await app.update({ ...key.attributes, 'request.object.signature.alg': alg });
    outcome(await app.visit({ request: await app.sign({}, key) }));
  }
  await app.update({
    'use.jwks.string': 'false',
    'request.object.signature.alg': 'ES256',
    'jwt.credential.public.key': await exportSPKI(app.key.publicKey),
    'jwt.credential.kid': app.key.jwk.kid,
  });
  outcome(await app.visit({ request: await app.sign() }));
});
test('All advertised request encryption combinations use a matching realm key and honor its lifecycle', async (t) => {
  const { admin, metadata, visit, sign } = await application(t);
  const { id: parentId } = await admin.realms.findOne({ realm });
  const request = await sign();
  for (const alg of metadata.request_object_encryption_alg_values_supported) {
    const rsa = alg.startsWith('RSA');
    const providerId = rsa ? 'rsa-enc-generated' : 'ecdh-generated';
    const config = { priority: ['200'], [rsa ? 'algorithm' : 'ecdhAlgorithm']: [alg] };
    const ref = await admin.components.create({ providerId, providerType, parentId, name: alg, config });
    const component = await admin.components.findOne(ref);
    let value;
    for (const enc of metadata.request_object_encryption_enc_values_supported) {
      value = await encryptRequest(metadata, request, enc, alg);
      outcome(await visit({ request: value }));
    }
    const change = (fields) =>
      admin.components.update(ref, { ...component, config: { ...component.config, ...fields } });
    await change({ active: ['false'] });
    outcome(await visit({ request: value }));
    await change({ enabled: ['false'] });
    assert.equal((await visit({ request: value })).status, 400);
  }
});
test('Signed fields bind the client and issuer, enforce time limits, and supply all pushed parameters', async (t) => {
  const { sign, visit, push, update, sessions } = await application(t);
  for (const changes of [
    { client_id: 'two' },
    { iss: 'two' },
    { aud: 'https://other.example' },
    { exp: 1 },
    { nbf: Math.floor(Date.now() / 1000) + 180 },
    { request: 'nested' },
    { request_uri: 'urn:example:other' },
    { client_secret: 'unused' },
    { state: 'a'.repeat(4001) },
    { state: {} },
  ]) {
    const request = await sign(changes);
    assert.equal((await visit({ request })).status, 400);
    const failed = await push(request);
    assert.equal(failed.status, 400);
    assert.equal((await failed.json()).error, 'invalid_request_object');
  }
  const partial = await sign({ redirect_uri: undefined });
  outcome(await visit({ request: partial, redirect_uri }));
  assert.equal((await push(partial, { redirect_uri })).status, 400);
  const request = await sign();
  const response = await push(request, { state: 'other', scope: 'unknown' });
  assert.equal(response.status, 201);
  const { request_uri } = await response.json();
  outcome(await visit({ request_uri }));
  await update((await signing()).attributes);
  assert.equal((await visit({ request_uri })).status, 400);
  assert.equal((await visit({ request })).status, 400);
  assert.equal((await sessions()).length, 0);
});
test('Hosted requests require a registered URL, a permitted server origin and a direct response', async (t) => {
  const reads = [];
  let document;
  const server = createServer((req, res) => {
    reads.push(req.url);
    if (req.url === '/move') {
      res.writeHead(302, { location: '/object' });
      return res.end();
    }
    res.end(document);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const origin = 'http://127.0.0.1:' + server.address().port;
  const request_uri = origin + '/object';
  const attrs = {
    'request.uris': [request_uri, origin + '/move'].join('##'),
    'request.object.required': 'request_uri only',
  };
  const blocked = await application(t, { clientJwksOrigins: [origin] });
  await blocked.update(attrs);
  assert.equal((await blocked.visit({ request_uri })).status, 400);
  const app = await application(t, { clientRequestOrigins: [origin] });
  await app.update(attrs);
  document = await app.sign();
  assert.equal((await app.visit({ request: document })).status, 400);
  assert.equal((await app.visit({ request_uri: request_uri + '?extra' })).status, 400);
  assert.deepEqual(reads, []);
  outcome(await app.visit({ request_uri }));
  assert.equal((await app.visit({ request_uri: origin + '/move' })).status, 400);
  assert.deepEqual(reads, ['/object', '/move']);
});
test('Secure request policy checks matching parameters, validity windows, encryption and pending forms', async (t) => {
  const { admin, sign, visit, password, metadata, sessions } = await application(t);
  const page = await visit({ request: await sign({ prompt: undefined }) });
  assert.equal(page.status, 200);
  const rules = (required) =>
    admin.clientPolicies.createProfiles({
      profiles: [
        profile('Secure', {
          executor: 'secure-request-object',
          configuration: {
            'verify-nbf': true,
            'allowed-clock-skew': '30',
            'available-period': '300',
            'encryption-required': required,
          },
        }),
      ],
    });
  await rules(false);
  await admin.clientPolicies.updatePolicy({ policies: [policy('Browser', ['Secure'])] });
  const now = Math.floor(Date.now() / 1000);
  outcome(await visit({ request: await sign({ nbf: now + 15 }) }));
  for (const changes of [
    { exp: undefined },
    { exp: now + 600 },
    { nbf: undefined },
    { iat: now + 90 },
    { aud: undefined },
  ]) {
    outcome(await visit({ request: await sign(changes) }), 'invalid_request_object');
  }
  const request = await sign();
  outcome(await visit({ request, state: 'other' }), 'invalid_request');
  await rules(true);
  outcome(await visit({ request }), 'invalid_request_object');
  outcome(await visit({ request: await encryptRequest(metadata, request) }));
  assert.equal((await submit(page, { username: 'alice', password })).status, 400);
  assert.equal((await sessions()).length, 0);
});
