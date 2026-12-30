import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { providerType } from './key-contract.mjs';
import { brokerAuth } from '../dist/broker/broker-auth.js';
import { alias, clientId, example } from './broker-auth-fixture.mjs';

test('Pinned broker keys verify ID tokens and signed UserInfo independently and follow explicit JWKS selection', async (t) => {
  const {
    admin,
    keys: [first, second],
    mock,
    login,
    set,
  } = await example(t);
  mock.identity = second;
  await login(400);
  assert.deepEqual(mock.paths, ['/token']);
  mock.identity = first;
  mock.profile = second;
  await login(400);
  assert.deepEqual(mock.paths, ['/token', '/token', '/info']);
  assert.equal((await admin.users.find({ username: 'river' })).length, 0);
  mock.profile = first;
  await set({ useJwksUrl: 'false', publicKeySignatureVerifierKeyId: second.kid });
  await login(400);
  await set({ useJwksUrl: 'false', publicKeySignatureVerifierKeyId: first.kid });
  await login();
  const [user] = await admin.users.find({ username: 'river' });
  assert.equal(user.firstName, 'River');
  const inline = JSON.stringify({ keys: [first.jwk, second.jwk] });
  await set({ publicKeySignatureVerifier: inline });
  mock.identity = second;
  await login();
  assert.equal(await admin.identityProviders.reloadKeys({ alias }), false);
  assert.ok(!mock.paths.includes('/certs'));
  await set({ useJwksUrl: 'true' });
  await login();
  assert.ok(mock.paths.includes('/certs'));
  assert.equal((await admin.users.find({ username: 'river' }))[0].id, user.id);
});

test('Signed UserInfo always binds the issuer, client and identity to the verified ID token', async (t) => {
  const { login, mock, set, admin } = await example(t);
  for (const useJwksUrl of ['false', 'true']) {
    await set({ useJwksUrl });
    for (const profileFields of [
      { iss: undefined },
      { aud: undefined },
      { iss: 'https://elsewhere.example.org' },
      { aud: 'wrong-client' },
      { sub: 'different-member' },
    ]) {
      mock.profileFields = profileFields;
      await login(400);
    }
  }
  assert.deepEqual(await admin.users.find({ username: 'river' }), []);
  mock.profileFields = { aud: [clientId, 'another-client'] };
  await login();
});

test('Broker private client assertions use the active realm key, audience, certificate thumbprint and code lifespan', async (t) => {
  const { admin, issuer, realm, origin, mock, login, set, start } = await example(t);
  const published = async () => (await fetch(issuer + '/protocol/openid-connect/certs')).json();
  const ids = new Set();
  const check = async (alg = 'RS256', audience = origin + '/token') => {
    const { body, header } = mock.calls.at(-1);
    assert.equal(header, undefined);
    assert.ok(!body.has('client_secret'));
    assert.equal(body.get('client_id'), clientId);
    assert.equal(body.get('client_assertion_type'), 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
    const jwks = await published();
    const { payload, protectedHeader } = await jwtVerify(
      body.get('client_assertion'),
      createLocalJWKSet(jwks),
      {
        issuer: clientId,
        subject: clientId,
        audience,
        algorithms: [alg],
      },
    );
    assert.equal(payload.exp - payload.iat, 43);
    assert.ok(payload.jti && !ids.has(payload.jti));
    ids.add(payload.jti);
    assert.equal(protectedHeader.typ, 'JWT');
    const found = jwks.keys.find((k) => k.kid === protectedHeader.kid);
    if (alg.startsWith('RS')) {
      assert.ok(found.x5t);
      assert.equal(protectedHeader.x5t, found.x5t);
    } else assert.equal(protectedHeader.x5t, undefined);
    return found.kid;
  };
  await login();
  const initial = await check();
  const finish = await start();
  const { id: parentId } = await admin.realms.findOne({ realm });
  await admin.components.create({
    parentId,
    name: 'New signing key',
    providerType,
    providerId: 'rsa-generated',
    config: { priority: ['300'], keySize: ['2048'] },
  });
  assert.equal((await finish()).status, 302);
  assert.notEqual(await check(), initial);
  await set({ clientAssertionSigningAlg: 'ES256', clientAssertionAudience: origin });
  await login();
  await check('ES256', origin);
});

test('Broker shared client assertions use the selected HMAC and protect masked client settings', async (t) => {
  const { admin, origin, mock, set, login } = await example(t);
  const secret = randomUUID() + randomUUID();
  for (const alg of ['HS256', 'HS384', 'HS512']) {
    await set({
      clientAuthMethod: 'client_secret_jwt',
      clientSecret: secret,
      ...(alg === 'HS256' ? {} : { clientAssertionSigningAlg: alg }),
    });
    await login();
    const { body, header } = mock.calls.at(-1);
    assert.equal(header, undefined);
    assert.ok(!body.has('client_secret'));
    const { protectedHeader, payload } = await jwtVerify(
      body.get('client_assertion'),
      new TextEncoder().encode(secret),
      {
        algorithms: [alg],
        issuer: clientId,
        subject: clientId,
        audience: origin + '/token',
      },
    );
    assert.equal(protectedHeader.kid, undefined);
    assert.equal(protectedHeader.x5t, undefined);
    assert.equal(payload.exp - payload.iat, 43);
  }
  const api = admin.identityProviders;
  const saved = await api.findOne({ alias });
  assert.equal(saved.config.clientSecret, '**********');
  for (const changed of [
    { clientAssertionAudience: 'urn:another' },
    { clientAssertionSigningAlg: 'HS256' },
  ]) {
    await assert.rejects(
      api.update({ alias }, { ...saved, config: { ...saved.config, ...changed } }),
      (e) => e.response?.status === 400,
    );
  }
  await login();
});

test('Provider configuration requires public signing material and compatible authentication methods', async (t) => {
  const {
    set,
    keys: [key],
  } = await example(t);
  for (const changes of [
    { useJwksUrl: 'true', jwksUrl: '' },
    { useJwksUrl: 'false', publicKeySignatureVerifier: '' },
    { publicKeySignatureVerifier: 'invalid' },
    ...[{ use: 'enc' }, { key_ops: ['encrypt'] }, { d: 'private' }].map((fields) => ({
      publicKeySignatureVerifier: JSON.stringify({ keys: [{ ...key.jwk, ...fields }] }),
    })),
  ])
    await assert.rejects(set(changes), (e) => e.response?.status === 400);
  for (const config of [
    { clientAuthMethod: 'client_secret_jwt' },
    { clientAuthMethod: 'private_key_jwt', clientAssertionSigningAlg: 'HS256' },
    { clientAuthMethod: 'client_secret_jwt', clientSecret: randomUUID(), clientAssertionSigningAlg: 'RS256' },
  ])
    assert.throws(
      () => brokerAuth({}, config, 'https://login.example.org/token'),
      (e) => e.status === 400,
    );
  const secret = 'with :+ spaces',
    client = { client_id: 'shop + name' };
  const headers = new Headers();
  const auth = brokerAuth(
    {},
    { clientAuthMethod: 'client_secret_basic_unencoded', clientSecret: secret },
    'https://login.example.org/token',
  );
  await auth({}, client, new URLSearchParams(), headers);
  assert.equal(
    headers.get('authorization'),
    'Basic ' + Buffer.from(client.client_id + ':' + secret).toString('base64'),
  );
});
