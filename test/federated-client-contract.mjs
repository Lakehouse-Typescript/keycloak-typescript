import { checkClientMethod } from './client-auth-flow-check.mjs';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { SignJWT, generateKeyPair, exportJWK, exportSPKI, decodeJwt } from 'jose';
import { fixture, post } from './fixture.mjs';

export const type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
export async function authority() {
  const calls = [];
  let key, jwk;
  async function rotate() {
    key = await generateKeyPair('RS256');
    jwk = { ...(await exportJWK(key.publicKey)), kid: randomUUID(), alg: 'RS256', use: 'sig' };
  }
  await rotate();
  let origin;
  const server = createServer((req, res) => {
    calls.push(req.url);
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/keys') return res.end(JSON.stringify({ keys: [jwk] }));
    if (req.url === '/cluster/.well-known/openid-configuration')
      return res.end(JSON.stringify({ issuer: origin + '/cluster', jwks_uri: origin + '/keys' }));
    res.writeHead(404).end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  origin = 'http://127.0.0.1:' + server.address().port;
  return {
    origin,
    calls,
    rotate,
    async pinned() {
      return {
        publicKeySignatureVerifier: (await exportSPKI(key.publicKey)).replace(/-----[^-]+-----|\s/g, ''),
        publicKeySignatureVerifierKeyId: jwk.kid,
        useJwksUrl: 'false',
      };
    },
    sign(claims) {
      const t = Math.floor(Date.now() / 1000);
      return new SignJWT({ iat: t, exp: t + 120, jti: randomUUID(), ...claims })
        .setProtectedHeader({ kid: jwk.kid, alg: 'RS256', typ: 'JWT' })
        .sign(key.privateKey);
    },
    async close() {
      server.close();
      server.closeAllConnections();
      await once(server, 'close');
    },
  };
}

export async function setup(admin, keys, realm = 'workloads-' + randomUUID()) {
  if (realm !== 'master') await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  const issuer = admin.baseUrl + '/realms/' + realm,
    base = issuer + '/protocol/openid-connect/';
  const oidc = {
    alias: 'build',
    providerId: 'oidc',
    enabled: true,
    config: {
      issuer: keys.origin + '/build',
      clientId: 'pipeline',
      authorizationUrl: keys.origin + '/authorize',
      tokenUrl: keys.origin + '/token',
      supportsClientAssertions: 'true',
      validateSignature: 'true',
      ...(await keys.pinned()),
    },
  };
  const kube = {
    alias: 'cluster',
    providerId: 'kubernetes',
    enabled: true,
    config: { issuer: keys.origin + '/cluster' },
  };
  const subject = 'system:serviceaccount:team:worker';
  const client = (id, alias, sub) => ({
    clientId: id,
    serviceAccountsEnabled: true,
    clientAuthenticatorType: 'federated-jwt',
    attributes: {
      'jwt.credential.issuer': alias,
      'jwt.credential.sub': sub,
      'allow.token.introspection.without.audience.check': 'true',
    },
  });
  const sign = (extra = {}) => keys.sign({ iss: oidc.config.issuer, sub: 'build-42', aud: issuer, ...extra });
  const call = async (assertion, fields = {}, endpoint = 'token', target = base) => {
    const response = await post(target + endpoint, {
      ...(endpoint === 'token' ? { grant_type: 'client_credentials' } : {}),
      client_assertion_type: type,
      client_assertion: assertion,
      ...fields,
    });
    const text = await response.text();
    const data = text ? JSON.parse(text) : {};
    return { ...data, status: response.status };
  };
  return { admin, realm, issuer, base, oidc, kube, client, sign, call, subject };
}

export async function federatedContract(admin, keys) {
  const { realm, issuer, oidc, kube, client, sign, call, subject } = await setup(admin, keys);
  try {
    const info = await admin.serverInfo.find();
    for (const name of ['CLIENT_AUTH_FEDERATED', 'KUBERNETES_SERVICE_ACCOUNTS'])
      assert.equal(info.features.find((f) => f.name === name)?.enabled, true, name);
    const details = async (path) =>
      (
        await fetch(admin.baseUrl + '/admin/realms/' + realm + '/authentication/' + path, {
          headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) },
        })
      ).json();
    const advertised = (await details('client-authenticator-providers')).find(
      (p) => p.id === 'federated-jwt',
    );
    const configuration = (await details('per-client-config-description'))['federated-jwt'];
    const component = info.componentTypes['org.keycloak.authentication.ClientAuthenticator'].find(
      (c) => c.id === 'federated-jwt',
    );
    assert.deepEqual(component.clientProperties, configuration);
    assert.equal(advertised.displayName, 'Signed JWT - Federated');
    assert.equal(advertised.supportsSecret, false);
    assert.deepEqual(
      configuration.map((p) => [p.name, p.required, p.secret, p.readOnly]),
      [
        ['jwt.credential.issuer', true, false, false],
        ['jwt.credential.sub', true, false, false],
      ],
    );
    await admin.identityProviders.create(oidc);
    const app = client('build-local', 'build', 'build-42');
    const redirect_uri = 'https://reports.example.org/return';
    const savedClient = await admin.clients.create({
      ...app,
      redirectUris: [redirect_uri],
      attributes: { ...app.attributes, 'oauth2.device.authorization.grant.enabled': 'true' },
    });
    const credential = await admin.clients.getClientSecret(savedClient);
    assert.equal(credential.type, 'secret');
    assert.ok(credential.value);
    const success = async (jwt, id, fields = {}) => {
      const result = await call(jwt, fields);
      assert.equal(result.status, 200, id + ' ' + result.error + ' ' + result.error_description);
      const token = decodeJwt(result.access_token);
      assert.equal(token.azp, id);
      assert.equal(token.iss, issuer);
      return result.access_token;
    };
    const refused = async (jwt, reason, fields = {}) => {
      const result = await call(jwt, fields);
      assert.equal(result.status, reason ? 400 : 401);
      assert.equal(result.error_description, reason || 'Invalid client or Invalid client credentials');
      assert.equal(result.error, 'invalid_client');
    };
    await checkClientMethod(admin, realm, 'federated-jwt', async () => call(await sign()));
    const jwt = await sign();
    const token = await success(jwt, 'build-local');
    await refused(jwt, 'Token reuse detected');
    await refused(await sign({ sub: 'other-workload' }));
    await refused(await sign({ exp: undefined }), 'Token exp claim is required');
    await refused(await sign({ iat: Math.floor(Date.now() / 1000) + 40 }), 'Token was issued in the future');
    await refused(await sign({ nbf: Math.floor(Date.now() / 1000) + 40 }), 'Token is not active');
    await success(await sign(), 'build-local', { client_id: 'build-local' });
    const inspected = await call(await sign(), { token }, 'token/introspect');
    assert.equal(inspected.active, true);
    assert.equal(inspected.client_id, 'build-local');
    const device = await call(await sign(), { client_id: app.clientId, scope: 'openid' }, 'auth/device');
    assert.equal(device.status, 200, device.error_description);
    assert.ok(device.device_code);
    const par = await call(
      await sign(),
      { client_id: app.clientId, scope: 'openid', response_type: 'code', redirect_uri },
      'ext/par/request',
    );
    assert.equal(par.status, 201, par.error_description);
    assert.ok(par.request_uri);
    assert.equal((await call(await sign(), { token }, 'revoke')).status, 200);
    await refused(await sign({ aud: issuer + '/protocol/openid-connect/token' }), 'Invalid token audience');
    await refused(await sign({ aud: [issuer, 'second'] }), 'Multiple audiences not allowed');
    await refused(await sign({ jti: undefined }), 'Token jti claim is required');
    await refused(
      await sign({ iat: undefined, exp: Math.floor(Date.now() / 1000) + 900 }),
      'Token expiration is too far in the future and iat claim not present in token',
    );
    await refused(await sign(), undefined, { client_id: 'build-42' });
    const update = async (extra) =>
      admin.identityProviders.update({ alias: 'build' }, { ...oidc, config: { ...oidc.config, ...extra } });
    await update({ allowClientIdAsAudience: 'true', supportsClientAssertionReuse: 'true' });
    const reusable = await sign({ aud: 'pipeline', jti: undefined });
    await success(reusable, 'build-local');
    await success(reusable, 'build-local');
    await refused(await sign(), 'Invalid token audience');
    await update({ fedClientAssertionMaxExp: '10' });
    await refused(
      await sign({ iat: Math.floor(Date.now() / 1000) - 40 }),
      'Token was issued too far in the past to be used now',
    );
    console.log(
      'Federated OIDC assertions passed for service tokens, introspection, revocation, device authorization, PAR, subject mapping, audience, expiration and reuse.',
    );
    await admin.identityProviders.create(kube);
    await admin.clients.create(client('local-worker', 'cluster', subject));
    const service = () =>
      sign({
        iss: kube.config.issuer,
        sub: subject,
        jti: undefined,
        iat: Math.floor(Date.now() / 1000) - 400,
      });
    const projected = await service();
    await success(projected, 'local-worker');
    await success(projected, 'local-worker');
    assert.ok(keys.calls.includes('/cluster/.well-known/openid-configuration'));
    assert.ok(keys.calls.includes('/keys'));
    await admin.identityProviders.update(
      { alias: 'cluster' },
      { ...kube, config: { issuerDiscoveryUrl: keys.origin + '/cluster' } },
    );
    const provider = await admin.identityProviders.findOne({ alias: 'cluster' });
    assert.deepEqual(provider.types, ['CLIENT_ASSERTION']);
    assert.equal(provider.hideOnLogin, true);
    assert.equal(provider.config.issuer, kube.config.issuer);
    assert.equal(provider.config.jwksUrl, keys.origin + '/keys');
    await success(await service(), 'local-worker');
    console.log('Kubernetes assertions passed for issuer discovery, projected subjects, JWKS and reuse.');
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function concurrentFederated(
  storage,
  bootstrapAdmin = { username: 'admin', password: randomUUID() },
) {
  const first = await fixture(null, { storage, bootstrapAdmin });
  const keys = await authority();
  let second, realm;
  try {
    const f = await setup(first.admin, keys);
    realm = f.realm;
    await first.admin.identityProviders.create(f.oidc);
    await first.admin.clients.create(f.client('release', 'build', 'build-42'));
    second = await fixture(null, { storage, bootstrapAdmin, hostname: first.baseUrl });
    const remote = f.base.replace(first.baseUrl, second.baseUrl);
    const jwt = await f.sign();
    const results = await Promise.all([f.call(jwt), f.call(jwt, {}, 'token', remote)]);
    assert.deepEqual(results.map((r) => r.status).sort(), [200, 400]);
    assert.equal(results.find((r) => r.status === 400).error_description, 'Token reuse detected');
    await second.server.close();
    second = undefined;
    second = await fixture(null, { storage, bootstrapAdmin, hostname: first.baseUrl });
    const restarted = f.base.replace(first.baseUrl, second.baseUrl);
    assert.equal((await f.call(jwt, {}, 'token', restarted)).error_description, 'Token reuse detected');
    assert.equal((await f.call(await f.sign(), {}, 'token', restarted)).status, 200);
    return 'Two servers accepted one federated assertion and preserved the mapping and receipt across restart.';
  } finally {
    try {
      if (realm) await first.admin.realms.del({ realm });
    } finally {
      await second?.server.close();
      await first.server.close();
      await keys.close();
    }
  }
}
