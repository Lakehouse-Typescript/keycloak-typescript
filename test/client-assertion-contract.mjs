import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import * as oidc from 'openid-client';
import { masterAdmin, tenant, post, fixture } from './fixture.mjs';
import { profile, policy } from './client-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

export async function credential(shared, alg = shared ? 'HS256' : 'RS256') {
  const secret = randomUUID() + randomUUID(),
    kid = randomUUID();
  const pair = shared ? undefined : await generateKeyPair(alg);
  const key = shared ? new TextEncoder().encode(secret) : pair.privateKey;
  const jwks = shared
    ? undefined
    : { keys: [{ ...(await exportJWK(pair.publicKey)), alg, kid, use: 'sig' }] };
  const method = shared ? 'client_secret_jwt' : 'private_key_jwt';
  const provider = shared ? 'client-secret-jwt' : 'client-jwt';
  const attributes = {
    'token.endpoint.auth.signing.alg': alg,
    ...(jwks ? { 'use.jwks.string': 'true', 'jwks.string': JSON.stringify(jwks) } : {}),
  };
  const config = (issuer, clientId) =>
    oidc.discovery(
      new URL(issuer),
      clientId,
      { token_endpoint_auth_method: method, token_endpoint_auth_signing_alg: alg },
      shared ? oidc.ClientSecretJwt(secret) : oidc.PrivateKeyJwt({ key, kid }),
      { execute: [oidc.allowInsecureRequests] },
    );
  const assertion = async (issuer, clientId, changes = {}, signingKey = key, algorithm = alg) => {
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: clientId,
      sub: clientId,
      aud: issuer,
      iat: now,
      exp: now + 60,
      jti: randomUUID(),
      ...changes,
    };
    return {
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: await new SignJWT(claims)
        .setProtectedHeader({ alg: algorithm, ...(shared ? {} : { kid }) })
        .sign(signingKey),
    };
  };
  return { provider, method, alg, attributes, secret, jwks, config, assertion };
}

export async function clientAssertionContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'assertion-' + randomUUID();
  await tenant(admin, realm);
  try {
    const issuer = baseUrl + '/realms/' + realm;
    const providers = await admin.authenticationManagement.getClientAuthenticatorProviders();
    const initial = await admin.realms.createClientsInitialAccess({ realm }, { count: 2, expiration: 300 });
    for (const shared of [false, true]) {
      const c = await credential(shared);
      const client_id = c.method;
      const redirect_uri = 'https://portal.example.org/finish';
      assert.equal(providers.find((p) => p.id === c.provider)?.supportsSecret, shared);
      const { id } = await admin.clients.create({
        clientId: client_id,
        secret: c.secret,
        clientAuthenticatorType: c.provider,
        serviceAccountsEnabled: true,
        protocolMappers: [
          {
            name: 'self',
            protocol: 'openid-connect',
            protocolMapper: 'oidc-audience-mapper',
            config: { 'included.client.audience': client_id, 'access.token.claim': 'true' },
          },
        ],
        redirectUris: [redirect_uri],
        attributes: { ...c.attributes, 'oauth2.device.authorization.grant.enabled': 'true' },
      });
      assert.equal((await admin.clients.findOne({ id })).clientAuthenticatorType, c.provider);
      const config = await c.config(issuer, client_id);
      const metadata = config.serverMetadata();
      for (const name of ['token', 'introspection', 'revocation']) {
        assert.ok(metadata[name + '_endpoint_auth_methods_supported'].includes(c.method));
        assert.ok(metadata[name + '_endpoint_auth_signing_alg_values_supported'].includes(c.alg));
      }
      const response = await oidc.clientCredentialsGrant(config);
      assert.ok((await oidc.tokenIntrospection(config, response.access_token)).active);
      await oidc.tokenRevocation(config, response.access_token);
      assert.ok((await oidc.initiateDeviceAuthorization(config, { scope: 'openid' })).device_code);
      const par = await oidc.buildAuthorizationUrlWithPAR(config, { scope: 'openid', redirect_uri });
      assert.ok(par.searchParams.has('request_uri'));
      const grant_type = 'client_credentials';
      const send = (fields) => post(metadata.token_endpoint, { grant_type, ...fields });
      const signed = (changes) => c.assertion(issuer, client_id, changes);
      const proof = await signed({ aud: metadata.token_endpoint });
      assert.equal((await send(proof)).status, 200);
      const concurrent = await signed();
      const attempts = await Promise.all([send(concurrent), send(concurrent)]);
      assert.deepEqual(attempts.map((r) => r.status).sort(), [200, 400]);
      const replay = await send(proof);
      assert.equal(replay.status, 400);
      assert.equal((await replay.json()).error, 'invalid_client');
      const now = Math.floor(Date.now() / 1000);
      for (const claims of [
        { jti: undefined },
        { exp: undefined },
        { iat: now + 120 },
        { iat: now - 120 },
        { aud: issuer + '/other' },
        { aud: [issuer, metadata.token_endpoint] },
        { iat: undefined, exp: now + 300 },
      ]) {
        const result = await send({ client_id, ...(await signed(claims)) });
        assert.equal(result.status, 400, JSON.stringify(claims));
        assert.equal((await result.json()).error, 'invalid_client');
      }
      const basicFallback = await send({ client_id, client_secret: c.secret });
      assert.equal(basicFallback.status, 400);
      assert.equal((await basicFallback.json()).error, 'invalid_client');
      const registration = await registrationRequest('POST', metadata.registration_endpoint, initial.token, {
        redirect_uris: [redirect_uri],
        token_endpoint_auth_method: c.method,
        token_endpoint_auth_signing_alg: c.alg,
        jwks: c.jwks,
        grant_types: ['client_credentials', 'authorization_code'],
      });
      assert.equal(registration.status, 201, registration.data.error_description);
      const registered = registration.data;
      assert.equal(Boolean(registered.client_secret), shared);
      assert.equal(registered.token_endpoint_auth_method, c.method);
      assert.equal(registered.token_endpoint_auth_signing_alg, c.alg);

      const signedRegistration = await c.assertion(
        issuer,
        registered.client_id,
        {},
        shared ? new TextEncoder().encode(registered.client_secret) : undefined,
      );
      assert.equal((await send(signedRegistration)).status, 200);
    }
    const secure = profile('Require proof', 'secure-client-authentication-assertion', {
      executor: 'secure-signature-algorithm-signed-jwt',
      configuration: { 'require-client-assertion': true },
    });
    const registrationPolicy = profile(
      'Private credentials',
      {
        executor: 'secure-client-authenticator',
        configuration: {
          'allowed-client-authenticators': ['client-jwt'],
          'default-client-authenticator': 'client-jwt',
        },
      },
      { executor: 'secure-signature-algorithm', configuration: { 'default-algorithm': 'PS256' } },
    );
    await admin.clientPolicies.createProfiles({ profiles: [secure, registrationPolicy] });
    await admin.clientPolicies.updatePolicy({
      policies: [policy('Apply', [secure.name, registrationPolicy.name])],
    });
    const clientId = 'policy';
    const c = await credential(false, 'PS256');
    const attrs = { ...c.attributes };
    delete attrs['token.endpoint.auth.signing.alg'];
    const ref = await admin.clients.create({
      clientId,
      attributes: attrs,
      serviceAccountsEnabled: true,
      redirectUris: ['https://portal.example.org/finish'],
    });
    const configured = await admin.clients.findOne(ref);
    assert.equal(configured.clientAuthenticatorType, c.provider);
    assert.equal(configured.attributes['token.endpoint.auth.signing.alg'], 'PS256');
    const endpoint = issuer + '/protocol/openid-connect/token';
    const issue = async (name, auth) =>
      post(endpoint, { client_id: name, grant_type: 'client_credentials', ...auth });
    assert.equal((await issue(clientId, await c.assertion(issuer, clientId))).status, 200);
    const par = issuer + '/protocol/openid-connect/ext/par/request';
    const denied = await post(par, {
      client_id: clientId,
      response_type: 'code',
      redirect_uri: configured.redirectUris[0],
      ...(await c.assertion(issuer, clientId, { aud: par })),
    });
    assert.equal(denied.status, 400);
    assert.equal((await denied.json()).error, 'invalid_request');
    return 'Signed JWT client authentication, service grants, registration, single use and client policies passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function competingAssertions(storage, bootstrapAdmin) {
  const options = { storage, bootstrapAdmin, workflowIntervalMs: 0 };
  const first = await fixture(null, options);
  const realm = 'shared-' + randomUUID();
  const { admin } = first;
  let second;
  try {
    second = await fixture(null, {
      ...options,
      hostname: first.baseUrl,
      bootstrapAdmin: first.bootstrapAdmin,
    });
    await tenant(admin, realm);
    const clientId = 'worker',
      c = await credential(true);
    await admin.clients.create({
      clientId,
      serviceAccountsEnabled: true,
      clientAuthenticatorType: c.provider,
      secret: c.secret,
      attributes: c.attributes,
    });
    const path = '/realms/' + realm,
      issuer = first.baseUrl + path;
    const send = (base, proof) =>
      post(base + path + '/protocol/openid-connect/token', { grant_type: 'client_credentials', ...proof });
    assert.equal((await send(second.baseUrl, await c.assertion(issuer, clientId))).status, 200);
    const proof = await c.assertion(issuer, clientId);
    const attempts = await Promise.all(
      Array.from({ length: 8 }, (_, index) => send(index % 2 ? first.baseUrl : second.baseUrl, proof)),
    );
    assert.deepEqual(attempts.map((r) => r.status).sort(), [200, 400, 400, 400, 400, 400, 400, 400]);
    for (const response of attempts)
      if (!response.ok) assert.equal((await response.json()).error_description, 'Token reuse detected');
    await admin.realms.del({ realm });
    return 'Two server instances accepted a shared JWT client assertion exactly once';
  } finally {
    await second?.server.close();
    await first.server.close();
  }
}
