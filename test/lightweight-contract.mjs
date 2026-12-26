import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createRemoteJWKSet, decodeJwt, jwtVerify } from 'jose';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { audienceMapper } from './exchange.mjs';
import { policy, profile } from './client-policy-contract.mjs';
import { submit } from './forms.mjs';

export const light = 'client.use.lightweight.access.token.enabled',
  allowInfo = 'allow.userinfo.with.lightweight.access.token',
  supportJwt = 'client.introspection.response.allow.jwt.claim.enabled';

export function fixedClaim(name, destinations) {
  return {
    name,
    protocol: 'openid-connect',
    protocolMapper: 'oidc-hardcoded-claim-mapper',
    config: {
      'claim.name': name,
      'claim.value': name + '-value',
      'jsonType.label': 'String',
      'access.token.claim': 'false',
      'introspection.token.claim': 'false',
      ...destinations,
    },
  };
}
export async function lightweightContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'light-' + randomUUID(),
    alice = await tenant(admin, realm);
  const issuer = base + '/realms/' + realm,
    root = issuer + '/protocol/openid-connect/';
  const keys = createRemoteJWKSet(new URL(root + 'certs'), { cooldownDuration: 0 });
  const app = { client_id: 'app', client_secret: randomUUID() },
    api = { client_id: 'reports', client_secret: randomUUID() };
  const redirect_uri = 'https://app.example.org/finish';
  const attrs = {
    [light]: 'true',
    'access.token.signed.response.alg': 'ES256',
    'standard.token.exchange.enabled': 'true',
  };
  try {
    const recipient = await admin.clients.create({ clientId: api.client_id, secret: api.client_secret });
    const ref = await admin.clients.create({
      clientId: app.client_id,
      secret: app.client_secret,
      serviceAccountsEnabled: true,
      directAccessGrantsEnabled: true,
      redirectUris: [redirect_uri],
      webOrigins: ['https://app.example.org'],
      attributes: attrs,
      protocolMappers: [
        audienceMapper(api.client_id),
        fixedClaim('small', { 'lightweight.claim': 'true' }),
        fixedClaim('ordinary', { 'access.token.claim': 'true' }),
        fixedClaim('detail', { 'introspection.token.claim': 'true' }),
      ],
    });
    const issue = async (fields) => {
      const r = await post(root + 'token', { ...app, ...fields }),
        data = await r.json();
      assert.equal(r.status, 200, data.error_description);
      return data;
    };
    const login = (scope = 'openid email profile') =>
      issue({ grant_type: 'password', username: 'alice', password: alice.password, scope });
    const introspect = async (token, auth = api, accept = 'application/jwt') => {
      const r = await post(root + 'token/introspect', { ...auth, token }, { accept });
      assert.equal(r.status, 200);
      assert.match(r.headers.get('content-type'), /^application\/json/);
      return r.json();
    };
    const read = (access) => fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + access } });
    const checkLight = async (token, prefix) => {
      const { payload } = await jwtVerify(token, keys, { issuer, algorithms: ['ES256'] });
      assert.equal(payload.jti.slice(0, 7), prefix + ':');
      assert.equal(payload.small, 'small-value');
      assert.equal(payload.azp, app.client_id);
      assert.equal(payload.typ, 'Bearer');
      for (const field of [
        'name',
        'email',
        'ordinary',
        'detail',
        'realm_access',
        'resource_access',
        'allowed-origins',
        'aud',
        'preferred_username',
        'acr',
        'auth_time',
      ])
        assert.equal(payload[field], undefined, field);
      if (prefix.startsWith('tr')) {
        assert.equal(payload.sid, undefined);
        assert.ok(payload.sub);
      } else {
        assert.ok(payload.sid);
        assert.equal(payload.sub, undefined);
      }
      return payload;
    };
    const pair = await login(),
      access = await checkLight(pair.access_token, 'onltro');
    assert.equal(decodeJwt(pair.refresh_token).sub, undefined);
    const identity = decodeJwt(pair.id_token);
    assert.equal(identity.sub, alice.id);
    assert.equal(identity.email, 'alice@example.org');
    assert.equal(identity.small, undefined);
    assert.equal(identity.auth_time, undefined);
    const preview = await admin.clients.evaluateGenerateAccessToken({
      ...ref,
      userId: alice.id,
      scope: 'openid email',
    });
    assert.equal(preview.small, access.small);
    assert.equal(preview.sub, undefined);
    assert.equal(preview.jti.slice(0, 7), 'onltna:');
    const denied = await read(pair.access_token);
    assert.equal(denied.status, 401);
    assert.match(
      denied.headers.get('www-authenticate'),
      /Lightweight access token not allowed for userinfo endpoint/,
    );
    assert.deepEqual(await introspect(pair.access_token, app), { active: false });
    assert.equal((await introspect(pair.access_token)).jwt, undefined);
    await admin.clients.update(recipient, {
      attributes: { [supportJwt]: 'true', 'access.token.signed.response.alg': 'PS256' },
    });
    assert.equal((await introspect(pair.access_token, api, 'application/json')).jwt, undefined);
    const full = await introspect(pair.access_token);
    assert.equal(full.active, true);
    assert.equal(full.client_id, app.client_id);
    assert.equal(full.username, 'alice');
    assert.equal(full.token_type, 'Bearer');
    const { payload: signed } = await jwtVerify(full.jwt, keys, {
      issuer,
      algorithms: ['PS256'],
      audience: api.client_id,
    });
    for (const field of [
      'sub',
      'sid',
      'exp',
      'iat',
      'jti',
      'aud',
      'scope',
      'resource_access',
      'realm_access',
      'allowed-origins',
      'detail',
      'email',
    ])
      assert.deepEqual(signed[field], full[field], field);
    for (const field of [
      'sub',
      'email',
      'name',
      'detail',
      'preferred_username',
      'realm_access',
      'resource_access',
    ])
      assert.ok(signed[field], field);
    for (const field of [
      'active',
      'username',
      'token_type',
      'client_id',
      'jwt',
      'small',
      'ordinary',
      'auth_time',
    ])
      assert.equal(signed[field], undefined, field);
    assert.equal(signed.sub, alice.id);
    assert.equal(signed.jti, access.jti);
    assert.equal(signed.exp, access.exp);
    assert.deepEqual(signed['allowed-origins'], ['https://app.example.org']);
    assert.equal(signed.detail, 'detail-value');
    assert.equal((await introspect(pair.refresh_token, app)).sub, alice.id);
    const next = await issue({ grant_type: 'refresh_token', refresh_token: pair.refresh_token });
    await checkLight(next.access_token, 'onltrt');
    const offline = await login('openid offline_access');
    await checkLight(offline.access_token, 'ofltro');
    const exchanged = await issue({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      subject_token: next.access_token,
      scope: 'openid',
    });
    await checkLight(exchanged.access_token, 'onltte');
    const service = await issue({ grant_type: 'client_credentials' });
    const serviceClaims = await checkLight(service.access_token, 'trltcc');
    assert.equal((await introspect(service.access_token)).sub, serviceClaims.sub);
    const page = await fetch(
      root +
        'auth?' +
        new URLSearchParams({
          client_id: app.client_id,
          redirect_uri,
          response_type: 'code',
          scope: 'openid email',
        }),
    );
    const result = await submit(page, { username: 'alice', password: alice.password });
    const code = new URL(result.headers.get('location')).searchParams.get('code');
    assert.ok(code);
    const browser = await issue({ grant_type: 'authorization_code', code, redirect_uri });
    await checkLight(browser.access_token, 'onltac');
    await admin.clients.update(ref, { attributes: { ...attrs, [light]: 'false' } });
    assert.equal((await read(pair.access_token)).status, 401);
    const ordinary = await login(),
      regular = decodeJwt(ordinary.access_token);
    assert.equal(regular.ordinary, 'ordinary-value');
    assert.equal(regular.small, undefined);
    assert.equal(regular.detail, undefined);
    assert.equal(regular.sub, alice.id);
    assert.equal((await read(ordinary.access_token)).status, 200);
    await admin.clients.update(ref, { attributes: { ...attrs, [allowInfo]: 'true', [supportJwt]: 'true' } });
    assert.equal((await (await read(pair.access_token)).json()).sub, alice.id);
    const refreshMetadata = await introspect(next.refresh_token, app);
    assert.equal(refreshMetadata.active, true);
    assert.equal(
      (await jwtVerify(refreshMetadata.jwt, keys, { issuer, algorithms: ['ES256'] })).payload.typ,
      'Refresh',
    );
    await admin.clients.addProtocolMapper(ref, {
      ...audienceMapper('app'),
      config: {
        'included.client.audience': 'app',
        'lightweight.claim': 'true',
        'introspection.token.claim': 'true',
      },
    });
    const explicit = await login();
    assert.equal(decodeJwt(explicit.access_token).aud, 'app');
    assert.deepEqual(await introspect(explicit.access_token), { active: false });
    assert.equal((await introspect(explicit.access_token, app)).active, true);
    const revoke = await post(root + 'revoke', { ...app, token: pair.access_token });
    assert.equal(revoke.status, 200);
    assert.deepEqual(await introspect(pair.access_token), { active: false });
    await admin.clients.update(ref, { attributes: { ...attrs, [light]: 'false' } });
    const rule = profile('Small', 'use-lightweight-access-token');
    await admin.clientPolicies.createProfiles({ profiles: [rule] });
    await admin.clientPolicies.updatePolicy({
      policies: [policy('Lightweight by grant', [rule.name], 'grant-type', { grant_types: ['password'] })],
    });
    const controlled = await login();
    assert.equal(decodeJwt(controlled.access_token).small, 'small-value');
    assert.equal(decodeJwt(controlled.access_token).sub, undefined);
    const renewed = await issue({ grant_type: 'refresh_token', refresh_token: controlled.refresh_token });
    assert.equal(decodeJwt(renewed.access_token).ordinary, 'ordinary-value');
    return 'Lightweight access tokens, mapper selection, UserInfo, code flow, refresh, service grants, exchange and signed introspection passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
