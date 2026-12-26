import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { mkdtemp, rm } from 'node:fs/promises';
import { generateKeyPair, exportJWK, decodeJwt } from 'jose';
import { fixture, post } from './fixture.mjs';
import { alias, grantFixture, grant, prefix, concurrentGrants } from './jwt-grant-contract.mjs';

async function local(t, options = {}) {
  const { admin } = await fixture(t, options);
  return grantFixture(admin, 'university');
}
async function ready(t) {
  const f = await local(t);
  await f.admin.identityProviders.create(f.provider);
  await f.link();
  return f;
}
test('Simultaneous JWT grants share one proof reservation and no persistent sessions', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'jwt-grant-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await concurrentGrants({ type: 'sqlite', filename: join(dir, 'test.sqlite') });
});
test('Discovery and token issuance follow the JWT authorization feature switch', async (t) => {
  const { issuer, call, admin } = await local(t, { oidc: { jwtAuthorizationGrant: false } });
  for (const path of ['openid-configuration', 'uma2-configuration']) {
    const metadata = await (await fetch(issuer + '/.well-known/' + path)).json();
    assert.equal(metadata.grant_types_supported.includes(grant), false);
  }
  const info = await admin.serverInfo.find();
  assert.equal(info.features.find((f) => f.name === 'JWT_AUTHORIZATION_GRANT').enabled, false);
  assert.equal((await call()).error, 'unsupported_grant_type');
});
test('OIDC grant opt-in, claim filter, audience selection, assertion reuse and consent', async (t) => {
  const { admin, provider, client, link, call, sign, id, iss } = await local(t);
  const config = {
    ...provider.config,
    authorizationUrl: iss + '/auth',
    tokenUrl: iss + '/token',
    clientId: 'reports',
    validateSignature: 'true',
    allowClientIdAsAudience: 'true',
    filteredByClaim: 'true',
    claimFilterName: 'campus',
    claimFilterValue: 'west',
  };
  const oidc = { ...provider, providerId: 'oidc', config };
  await admin.identityProviders.create(oidc);
  await link();
  const claims = { campus: 'west', aud: 'reports' };
  assert.equal((await call(claims)).error, 'invalid_grant');
  Object.assign(config, {
    jwtAuthorizationGrantEnabled: 'true',
    jwtAuthorizationGrantAssertionReuseAllowed: 'true',
  });
  await admin.identityProviders.update({ alias }, oidc);
  assert.equal((await call({ campus: 'west' })).error_description, 'Invalid token audience');
  assert.equal((await call({ aud: 'reports' })).error_description, 'Claim campus not found');
  assert.equal((await call({ ...claims, campus: 'east' })).error, 'invalid_grant');
  const assertion = await sign({ ...claims, jti: undefined });
  for (let i = 0; i < 2; i++) assert.equal((await call({}, { assertion })).status, 200);
  await admin.clients.update(client, { consentRequired: true });
  assert.equal((await call(claims)).error, 'invalid_scope');
  await admin.clients.update(client, { consentRequired: false });
  await admin.users.update({ id }, { requiredActions: ['UPDATE_PASSWORD'] });
  assert.equal((await call(claims)).error_description, 'Account is not fully set up');
  await admin.users.update({ id }, { requiredActions: [], enabled: false });
  assert.equal((await call(claims)).error_description, 'User is not enabled');
});
test('Provider keys follow the configured JWKS origin and refresh on rotation', async (t) => {
  let keys = [],
    requests = 0;
  const server = createServer((req, res) => {
    requests++;
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ keys }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  const issuer = 'http://127.0.0.1:' + server.address().port;
  for (const allowed of [false, true]) {
    const { admin, provider, link, publicKey, call, sign } = await local(t, {
      identityProviderOrigins: allowed ? [issuer] : [],
    });
    provider.config = {
      issuer,
      jwksUrl: issuer + '/certs',
      useJwksUrl: 'true',
      jwtAuthorizationGrantAssertionSignatureAlg: 'RS256',
    };
    keys = [{ ...(await exportJWK(publicKey)), kid: 'partner', alg: 'RS256', use: 'sig' }];
    await admin.identityProviders.create(provider);
    await link();
    const first = await call({ iss: issuer });
    if (!allowed) {
      assert.equal(first.error, 'invalid_grant');
      assert.equal(requests, 0);
      continue;
    }
    assert.equal(first.status, 200);
    assert.equal((await call({ iss: issuer })).status, 200);
    assert.equal(requests, 1);
    const next = await generateKeyPair('RS256');
    keys = [{ ...(await exportJWK(next.publicKey)), kid: 'replacement', use: 'sig', alg: 'RS256' }];
    const assertion = await sign({ iss: issuer }, 'replacement', next.privateKey);
    assert.equal((await call({}, { assertion })).status, 200);
    assert.equal(requests, 2);
  }
});
test('Transient pairwise grants support UserInfo, introspection, account suspension and revocation', async (t) => {
  const { admin, id, client, call, intro, root, auth } = await ready(t);
  await admin.clients.update(client, { redirectUris: ['https://reports.example.org/callback'] });
  await admin.clients.addProtocolMapper(client, {
    name: 'pairwise',
    protocol: 'openid-connect',
    protocolMapper: 'oidc-sha256-pairwise-sub-mapper',
    config: { pairwiseSubAlgorithmSalt: randomUUID() },
  });
  const result = await call();
  assert.equal(result.status, 200);
  const token = result.access_token;
  const { sub } = decodeJwt(token);
  assert.ok(sub);
  assert.notEqual(sub, id);
  assert.equal(decodeJwt(result.id_token).sub, sub);
  assert.equal((await intro(token)).sub, sub);
  const info = await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + token } });
  assert.equal((await info.json()).sub, sub);
  await admin.users.update({ id }, { enabled: false });
  assert.equal((await intro(token)).active, false);
  await admin.users.update({ id }, { enabled: true });
  assert.equal((await intro(token)).active, true);
  const revoke = await post(root + 'revoke', { ...auth, token });
  await revoke.arrayBuffer();
  assert.equal(revoke.status, 200);
  assert.equal((await intro(token)).active, false);
  assert.deepEqual(await admin.users.listSessions({ id }), []);
});
test('JWT providers check linked subjects, client registration, pinned algorithm and assertion lifetime', async (t) => {
  const { admin, client, provider, attributes, call, sign, id } = await ready(t);
  const time = Math.floor(Date.now() / 1000);
  for (const params of [
    { iat: time - 400 },
    { iat: undefined, exp: time + 400 },
    { exp: time - 2 },
    { nbf: time + 90 },
  ]) {
    assert.equal((await call(params)).error, 'invalid_grant');
  }
  await admin.clients.update(client, { attributes: { ...attributes, [prefix + 'enabled']: 'false' } });
  assert.equal(
    (await call()).error_description,
    'JWT Authorization Grant is not supported for the requested client',
  );
  await admin.clients.update(client, { attributes });
  const config = { ...provider.config, jwtAuthorizationGrantAssertionSignatureAlg: 'PS256' };
  await admin.identityProviders.update({ alias }, { ...provider, config });
  assert.equal((await call()).error_description, 'Invalid signature algorithm');
  await admin.identityProviders.update({ alias }, provider);
  const assertion = await sign({}, 'unregistered');
  assert.equal((await call({}, { assertion })).error_description, 'Invalid signature');
  await admin.users.delFromFederatedIdentity({ id, federatedIdentityId: alias });
  assert.equal((await call()).error_description, 'User not found');
});

test('The replay reservation covers the full configured clock tolerance', async (t) => {
  const { admin, provider, call, sign } = await ready(t);
  await admin.identityProviders.update(
    { alias },
    {
      ...provider,
      config: {
        ...provider.config,
        jwtAuthorizationGrantMaxAllowedAssertionExpiration: '10',
        jwtAuthorizationGrantAllowedClockSkew: '5',
      },
    },
  );
  const base = Math.floor(Date.now() / 1000);
  let current = base;
  const clock = t.mock.method(Date, 'now', () => current * 1000);
  try {
    const assertion = await sign({ iat: base + 5, exp: base + 100 });
    assert.equal((await call({}, { assertion })).status, 200);
    current += 15;
    assert.equal((await call({}, { assertion })).error_description, 'Token reuse detected');
    current++;
    assert.equal(
      (await call({}, { assertion })).error_description,
      'Token was issued too far in the past to be used now',
    );
  } finally {
    clock.mock.restore();
  }
});
