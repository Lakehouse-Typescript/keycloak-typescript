import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { fixture, post } from './fixture.mjs';
import { submit } from './forms.mjs';
import {
  intentEndpoint,
  intentContract,
  intentFixture,
  intentRule,
  intentClaim,
} from './intent-binding-contract.mjs';

async function start(t, approve = true) {
  const service = await intentEndpoint();
  t.after(service.close);
  const server = await fixture(
    t,
    approve
      ? { intentBindingOrigins: [service.origin] }
      : {
          clientRequestOrigins: [service.origin],
          clientJwksOrigins: [service.origin],
          identityProviderOrigins: [service.origin],
        },
  );
  return { ...server, service };
}
test('Direct and pushed authorization agree on intent binding and service request contents', async (t) => {
  const { baseUrl, bootstrapAdmin, service } = await start(t);
  await intentContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password, service);
});
test('Only the dedicated origin list authorizes a binding request', async (t) => {
  const { admin, service } = await start(t, false);
  const { configure, rule, outcome, params } = await intentFixture(admin, 'bound', service);
  await configure(rule);
  await outcome(
    { ...params, claims: intentClaim() },
    'server_error',
    'invalid Intent Client Bind Check Endpoint setting',
  );
  assert.deepEqual(service.calls, []);
});
test('Verifier redirects, oversized bodies, failed responses and ambiguous decisions fail closed', async (t) => {
  const { admin, service } = await start(t);
  const { configure, outcome, params } = await intentFixture(admin, 'bound', service);
  for (const path of ['/redirect', '/large', '/error', '/broken', '/invalid']) {
    await configure(intentRule(service.origin + path, 'transfer'));
    await outcome(
      { ...params, claims: intentClaim() },
      'invalid_request',
      'checking intent bound with client failed',
    );
    assert.deepEqual(
      service.calls.splice(0).map((c) => c.path),
      [path],
    );
  }
});
test('The verifier receives the signed intent value and only that value', async (t) => {
  const { admin, service, baseUrl } = await start(t);
  const { publicKey, privateKey } = await generateKeyPair('ES256');
  const jwk = { ...(await exportJWK(publicKey)), use: 'sig', alg: 'ES256', kid: randomUUID() };
  const { configure, rule, params, outcome } = await intentFixture(admin, 'bound', service, {
    'use.jwks.string': 'true',
    'jwks.string': JSON.stringify({ keys: [jwk] }),
  });
  await configure(rule);
  const request = await new SignJWT({ ...params, claims: JSON.parse(intentClaim('deny')) })
    .setIssuer(params.client_id)
    .setAudience(baseUrl + '/realms/bound')
    .setIssuedAt()
    .setExpirationTime('2m')
    .setProtectedHeader({ alg: 'ES256', kid: jwk.kid, typ: 'oauth-authz-req+jwt' })
    .sign(privateKey);
  await outcome(
    { client_id: params.client_id, request, claims: intentClaim() },
    'invalid_request',
    'The intent is not bound with the client',
  );
  assert.deepEqual(
    service.calls.map((c) => c.body),
    [{ client_id: 'consumer', intent_id: 'deny' }],
  );
});
test('A sign-in checks its intent once and completes only with the approved configuration', async (t) => {
  const { admin, service } = await start(t);
  const { configure, rule, params, visit, user, root, client_secret } = await intentFixture(
    admin,
    'bound',
    service,
  );
  const { prompt, ...input } = params;
  const page = () => visit({ ...input, claims: intentClaim() });
  const login = async (page) => submit(page, { username: 'alice', password: user.password });
  const prior = await page();
  await configure(rule);
  assert.equal((await login(prior)).status, 400);
  assert.equal(service.calls.length, 0);
  const pending = await page();
  assert.equal(service.calls.length, 1);
  await configure(intentRule(service.origin + '/new', 'transfer'));
  assert.equal((await login(pending)).status, 400);
  assert.equal(service.calls.length, 1);
  assert.deepEqual(await admin.users.listSessions({ id: user.id }), []);
  const completed = await login(await page());
  assert.equal(completed.status, 302);
  const code = new URL(completed.headers.get('location')).searchParams.get('code');
  assert.ok(code);
  const response = await post(root + 'token', {
    code,
    grant_type: 'authorization_code',
    client_id: params.client_id,
    client_secret,
    redirect_uri: params.redirect_uri,
  });
  assert.equal(response.status, 200);
  assert.ok((await response.json()).access_token);
  assert.deepEqual(
    service.calls.map((c) => c.path),
    ['/check', '/new'],
  );
});
test('Multiple checks must all approve before sign-in and share only their own claim', async (t) => {
  const { admin, service } = await start(t);
  const { configure, rule, params, outcome } = await intentFixture(admin, 'bound', service);
  await configure(rule, intentRule(service.origin + '/second', 'purchase'));
  const claims = JSON.stringify({
    id_token: { transfer: { essential: true, value: 'allow' }, purchase: { essential: true, value: 'deny' } },
  });
  await outcome({ ...params, claims }, 'invalid_request', 'The intent is not bound with the client');
  assert.deepEqual(
    service.calls.map((c) => [c.path, c.body.intent_id]),
    [
      ['/check', 'allow'],
      ['/second', 'deny'],
    ],
  );
});

test('A changed verifier invalidates pending consent before any permissions are recorded', async (t) => {
  const { admin, service } = await start(t);
  const { configure, rule, params, visit, user, app } = await intentFixture(admin, 'bound', service);
  await admin.clients.update(app, { consentRequired: true });
  await configure(rule);
  const { prompt, ...input } = params;
  const login = await visit({ ...input, claims: intentClaim() });
  const consent = await submit(login, { username: 'alice', password: user.password });
  assert.equal(consent.status, 200);
  assert.match(await consent.clone().text(), /name="accept"/);
  await configure(intentRule(service.origin + '/second', 'transfer'));
  const submitted = await submit(consent, { accept: 'yes' });
  assert.equal(submitted.status, 400);
  assert.equal((await admin.users.listConsents({ id: user.id })).length, 0);
  assert.equal(service.calls.length, 1);
});
