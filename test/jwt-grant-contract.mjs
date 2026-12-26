import { signer } from './dpop-contract.mjs';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { SignJWT, generateKeyPair, exportSPKI, createRemoteJWKSet, jwtVerify } from 'jose';
import { fixture, masterAdmin, tenant, post } from './fixture.mjs';
import { policy, profile } from './client-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

export const grant = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
export const prefix = 'oauth2.jwt.authorization.grant.';
export const alias = 'campus',
  sub = 'student-01';
export async function grantFixture(admin, realm) {
  const { id } = await tenant(admin, realm);
  const issuer = admin.baseUrl + '/realms/' + realm,
    root = issuer + '/protocol/openid-connect/',
    iss = 'https://campus.example.org';
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const config = {
    issuer: iss,
    publicKeySignatureVerifier: (await exportSPKI(publicKey)).replace(/-----[^-]+-----|\s/g, ''),
    publicKeySignatureVerifierKeyId: 'partner',
    useJwksUrl: 'false',
    jwtAuthorizationGrantAssertionSignatureAlg: 'RS256',
    jwtAuthorizationGrantLimitAccessTokenExp: 'true',
  };
  const provider = { alias, providerId: 'jwt-authorization-grant', enabled: true, config };
  const link = async (name = alias) =>
    admin.users.addToFederatedIdentity({
      id,
      federatedIdentityId: name,
      federatedIdentity: { identityProvider: name, userId: sub, userName: 'Alice' },
    });
  const attributes = {
    [prefix + 'enabled']: 'true',
    [prefix + 'idp']: alias,
    'allow.token.introspection.without.audience.check': 'true',
  };
  const auth = { client_id: 'reader', client_secret: randomUUID() };
  const client = await admin.clients.create({
    clientId: auth.client_id,
    secret: auth.client_secret,
    attributes,
  });
  const sign = (params = {}, kid = 'partner', key = privateKey, alg = 'RS256') => {
    const t = Math.floor(Date.now() / 1000);
    return new SignJWT({ iss, sub, iat: t, exp: t + 100, jti: randomUUID(), aud: issuer, ...params })
      .setProtectedHeader({ alg, kid, typ: 'JWT' })
      .sign(key);
  };
  const call = async (params = {}, extra = {}, target = root) => {
    const r = await post(target + 'token', {
      ...auth,
      scope: 'openid',
      grant_type: grant,
      assertion: await sign(params),
      ...extra,
    });
    return { status: r.status, ...(await r.json()) };
  };
  const rules = async (names, ...executors) => {
    await admin.clientPolicies.createProfiles({ profiles: [profile('Check', ...executors)] });
    await admin.clientPolicies.updatePolicy({
      policies: [
        policy('Verify issuer', ['Check'], 'identity-provider-alias', { identity_provider_aliases: names }),
      ],
    });
  };
  const intro = async (token) => (await post(root + 'token/introspect', { ...auth, token })).json();
  return {
    admin,
    realm,
    client,
    attributes,
    issuer,
    root,
    auth,
    iss,
    id,
    link,
    sign,
    call,
    provider,
    rules,
    intro,
    publicKey,
    privateKey,
  };
}
export async function jwtGrantContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'grants-' + randomUUID();
  try {
    const {
      client,
      issuer,
      root,
      attributes,
      id,
      link,
      sign,
      call,
      provider,
      rules,
      intro,
      auth: flowAuth,
    } = await grantFixture(admin, realm);
    const metadata = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
    assert.ok(metadata.grant_types_supported.includes(grant));
    const verify = createRemoteJWKSet(new URL(metadata.jwks_uri));
    const reject = async (params, reason, extra) => {
      const r = await call(params, extra);
      assert.equal(r.status, 400);
      assert.equal(r.error, 'invalid_grant');
      assert.equal(r.error_description, reason);
    };
    await reject({}, 'No Identity Provider for provided issuer');
    await admin.identityProviders.create(provider);
    assert.deepEqual((await admin.identityProviders.findOne({ alias })).types, ['JWT_AUTHORIZATION_GRANT']);
    await assert.rejects(
      admin.identityProviders.create({ ...provider, alias: 'copy' }),
      (e) => e.response?.status === 400,
    );
    await reject({}, 'User not found');
    await link();
    const assertion = await sign();
    const result = await call({}, { assertion });
    assert.equal(result.status, 200);
    assert.equal(result.session_state, undefined);
    assert.equal(result.refresh_token, undefined);
    const access = (await jwtVerify(result.access_token, verify, { issuer })).payload;
    const identity = (await jwtVerify(result.id_token, verify, { issuer, audience: 'reader' })).payload;
    for (const token of [access, identity]) {
      assert.equal(token.sid, undefined);
      assert.equal(token.auth_time, undefined);
      assert.equal(token.sub, id);
    }
    assert.match(access.jti, /^trrtag:/);
    assert.ok(access.exp - access.iat <= 100);
    assert.ok(identity.exp > access.exp);
    const profile = await fetch(root + 'userinfo', {
      headers: { authorization: 'Bearer ' + result.access_token },
    });
    assert.equal(profile.status, 200);
    assert.equal((await profile.json()).sub, id);
    assert.equal((await intro(result.access_token)).active, true);
    await reject({}, 'Token reuse detected', { assertion });
    await reject({ iss: undefined }, 'Missing claim: iss');
    await reject({ sub: undefined }, 'Missing claim: sub');
    await reject({ sub: sub.toUpperCase() }, 'User not found');
    await reject({ aud: [issuer, 'extra'] }, 'Multiple audiences not allowed');
    await reject({ aud: 'unused' }, 'Invalid token audience');
    await reject({ jti: undefined }, 'Token jti claim is required');
    await reject({ exp: undefined }, 'Token exp claim is required');
    await reject({ iat: Math.floor(Date.now() / 1000) + 120 }, 'Token was issued in the future');
    assert.equal((await call({ aud: root + 'token', iat: undefined })).status, 200);
    await admin.clients.update(client, { attributes: { ...attributes, [prefix + 'idp']: 'other' } });
    await reject({}, 'Identity Provider is not allowed for the client');
    const audiences = JSON.stringify([
      { key: alias, value: 'reports' },
      { key: alias, value: 'orders' },
    ]);
    await admin.clients.update(client, {
      attributes: { ...attributes, [prefix + 'idp']: 'other##' + alias, [prefix + 'audience']: audiences },
    });
    await reject({}, 'Invalid token audience');
    for (const aud of ['reports', 'orders']) assert.equal((await call({ aud })).status, 200);
    await admin.clients.update(client, { attributes: { ...attributes, [prefix + 'audience']: null } });
    await rules(['other'], 'downscope-assertion-grant-enforcer');
    assert.equal((await call()).status, 200);
    await rules([alias], 'downscope-assertion-grant-enforcer');
    assert.equal((await call()).error, 'invalid_scope');
    const narrow = await call({ scope: 'openid email' });
    assert.equal(narrow.status, 200);
    assert.deepEqual(narrow.scope.split(' ').sort(), ['email', 'openid']);
    await rules([alias], {
      executor: 'jwt-claim-enforcer',
      configuration: { 'claim-name': 'department', 'allowed-value': 'sales' },
    });
    assert.equal((await call({ department: 'billing' })).error, 'invalid_request');
    assert.equal((await call({ department: 'sales' })).status, 200);
    await admin.clientPolicies.updatePolicy({ policies: [] });
    await admin.identityProviders.update({ alias }, { ...provider, linkOnly: true });
    await reject({}, 'Identity Provider is not allowed to perform a login');
    await admin.identityProviders.update({ alias }, { ...provider, enabled: false });
    await reject({}, 'No Identity Provider for provided issuer');
    const registration = await admin.realms.createClientsInitialAccess({ realm }, { count: 1 });
    const r = await registrationRequest(
      'POST',
      issuer + '/clients-registrations/openid-connect',
      registration.token,
      { grant_types: [grant] },
    );
    assert.equal(r.status, 201);
    assert.deepEqual(r.data.grant_types, [grant]);
    // A second provider uses its OIDC client ID as the audience and requires
    // a matching claim. DPoP binds the resulting access token to the requester.
    const other = 'secondary';
    const config = {
      ...provider.config,
      clientId: 'reports',
      authorizationUrl: provider.config.issuer + '/auth',
      tokenUrl: provider.config.issuer + '/token',
      validateSignature: 'true',
      jwtAuthorizationGrantEnabled: 'true',
      allowClientIdAsAudience: 'true',
      filteredByClaim: 'true',
      claimFilterName: 'department',
      claimFilterValue: 'sales',
    };
    await admin.identityProviders.create({ alias: other, providerId: 'oidc', enabled: true, config });
    await link(other);
    await admin.clients.update(client, { attributes: { ...attributes, [prefix + 'idp']: other } });
    await reject({ aud: 'reports' }, 'Claim department not found');
    await reject({ department: 'sales' }, 'Invalid token audience');
    await admin.clients.update(client, {
      attributes: { ...attributes, [prefix + 'idp']: other, 'dpop.bound.access.tokens': 'true' },
    });
    const { proof, thumbprint } = await signer();
    const token = root + 'token',
      info = root + 'userinfo';
    const response = await post(
      token,
      {
        ...flowAuth,
        grant_type: grant,
        assertion: await sign({ aud: 'reports', department: 'sales' }),
        scope: 'openid',
      },
      { dpop: await proof(token) },
    );
    const bound = await response.json();
    assert.equal(response.status, 200);
    assert.equal(bound.token_type, 'DPoP');
    assert.equal((await jwtVerify(bound.access_token, verify, { issuer })).payload.cnf.jkt, thumbprint);
    const who = await fetch(info, {
      headers: {
        authorization: 'DPoP ' + bound.access_token,
        dpop: await proof(info, 'GET', bound.access_token),
      },
    });
    assert.equal(who.status, 200);
    assert.equal((await who.json()).sub, id);
    assert.deepEqual(await admin.users.listSessions({ id }), []);
    return 'JWT authorization, registered issuers, linked subjects, transient tokens, alias policies and audiences passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
export async function concurrentGrants(
  storage,
  bootstrapAdmin = { username: 'admin', password: randomUUID() },
) {
  const realm = 'assertions-' + randomUUID(),
    first = await fixture(null, { storage, bootstrapAdmin });
  let second;
  try {
    const { admin } = first;
    const { provider, link, root, call, sign, id } = await grantFixture(admin, realm);
    await admin.identityProviders.create(provider);
    await link();
    second = await fixture(null, { storage, bootstrapAdmin, hostname: first.baseUrl });
    const assertion = await sign();
    const remote = root.replace(first.baseUrl, second.baseUrl);
    const results = await Promise.all([call({}, { assertion }), call({}, { assertion }, remote)]);
    assert.deepEqual(results.map((r) => r.status).sort(), [200, 400]);
    assert.equal(results.find((r) => r.status === 400).error_description, 'Token reuse detected');
    const token = results.find((r) => r.status === 200).access_token;
    for (const target of [root, remote]) {
      const info = await fetch(target + 'userinfo', { headers: { authorization: 'Bearer ' + token } });
      assert.equal(info.status, 200);
      assert.equal((await info.json()).sub, id);
    }
    assert.deepEqual(await admin.users.listSessions({ id }), []);
    return 'Concurrent JWT authorization issued one transient token usable on both servers';
  } finally {
    try {
      if (first.admin.realmName === realm) await first.admin.realms.del({ realm });
    } finally {
      await second?.server.close();
      await first.server.close();
    }
  }
}
