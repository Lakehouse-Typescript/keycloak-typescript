import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';

export const mapper = (type, config, name = type) => ({
  protocol: 'openid-connect',
  protocolMapper: 'oidc-' + type + '-mapper',
  name,
  config,
});
export const requestedMappers = () => [
  mapper('claims-param-token', { 'id.token.claim': 'true', 'userinfo.token.claim': 'true' }),
  mapper('claims-param-value-idtoken', { 'id.token.claim': 'true', 'claim.name': 'request.label' }),
  mapper('hardcoded-claim', {
    'claim.name': 'app.lifetime',
    'claim.value': '17',
    'jsonType.label': 'int',
    'access.tokenResponse.claim': 'true',
  }),
];
const yes = { essential: true };
export const requested = {
  id_token: {
    given_name: yes,
    family_name: { essential: false },
    preferred_username: null,
    email: yes,
    'request.label': { essential: true, value: 'red' },
  },
  userinfo: { name: yes, preferred_username: yes, email_verified: yes, email: null },
};
export async function claimsFixture(
  admin,
  realm,
  protocolMappers = requestedMappers(),
  defaultClientScopes = ['basic'],
) {
  const alice = await tenant(admin, realm);
  const issuer = admin.baseUrl + '/realms/' + realm;
  const root = issuer + '/protocol/openid-connect/';
  const redirect_uri = 'https://portal.example.org/finish';
  const register = async (client_id, mappers) => {
    const client_secret = randomUUID();
    const { id } = await admin.clients.create({
      clientId: client_id,
      secret: client_secret,
      redirectUris: [redirect_uri],
      protocolMappers: mappers,
      defaultClientScopes,
      directAccessGrantsEnabled: true,
      implicitFlowEnabled: true,
      serviceAccountsEnabled: true,
    });
    return { id, credentials: { client_id, client_secret } };
  };
  const app = await register('dashboard', protocolMappers);
  async function grant(fields, client = app) {
    const res = await post(root + 'token', { ...client.credentials, ...fields });
    assert.equal(res.status, 200);
    return res.json();
  }
  async function login(claims, client = app, prior = '', params = {}) {
    const url =
      root +
      'auth?' +
      new URLSearchParams({
        client_id: client.credentials.client_id,
        scope: 'openid',
        response_type: 'code',
        redirect_uri,
        ...(claims === undefined
          ? {}
          : { claims: typeof claims === 'string' ? claims : JSON.stringify(claims) }),
        ...(prior ? { prompt: 'none' } : {}),
        ...params,
      });
    const page = await fetch(url, { redirect: 'manual', headers: prior ? { cookie: prior } : {} });
    const finish = prior ? page : await submit(page, { username: 'alice', password: alice.password });
    assert.equal(finish.status, 302);
    const callback = new URL(finish.headers.get('location'));
    assert.equal(callback.searchParams.get('error'), null);
    if (params.response_type) return new URLSearchParams(callback.hash.slice(1));
    const code = callback.searchParams.get('code');
    assert.ok(code);
    const tokens = await grant({ grant_type: 'authorization_code', code, redirect_uri }, client);
    return { tokens, cookie: cookie(finish) };
  }
  async function info(tokens) {
    const res = await fetch(root + 'userinfo', {
      headers: { authorization: 'Bearer ' + tokens.access_token },
    });
    assert.equal(res.status, 200);
    return res.json();
  }
  const renew = (tokens, extra = {}) =>
    grant({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, ...extra });
  return { issuer, alice, app, register, grant, login, info, renew };
}

export async function requestedClaimsContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'claims-' + randomUUID();
  const providers = (await admin.serverInfo.find()).protocolMapperTypes['openid-connect'];
  const props = (type) => providers.find((m) => m.id === 'oidc-' + type + '-mapper').properties;
  assert.deepEqual(
    props('claims-param-token')
      .map((p) => p.name)
      .sort(),
    ['id.token.claim', 'userinfo.token.claim'],
  );
  assert.deepEqual(
    props('claims-param-value-idtoken')
      .map((p) => p.name)
      .sort(),
    ['claim.name', 'id.token.claim'],
  );
  assert.equal(
    props('hardcoded-claim').find((p) => p.name === 'access.tokenResponse.claim').defaultValue,
    'false',
  );
  assert.ok(
    props('hardcoded-claim')
      .find((p) => p.name === 'jsonType.label')
      .options.includes('JSON'),
  );
  try {
    const { issuer, login, renew, info, grant, alice, register } = await claimsFixture(admin, realm);
    const discovery = async (path) => (await fetch(issuer + '/.well-known/' + path)).json();
    const oidc = await discovery('openid-configuration');
    assert.equal(oidc.claims_parameter_supported, true);
    assert.deepEqual(oidc.claims_supported, [
      'iss',
      'sub',
      'aud',
      'exp',
      'iat',
      'auth_time',
      'name',
      'given_name',
      'family_name',
      'preferred_username',
      'email',
      'acr',
      'azp',
      'nonce',
    ]);
    const uma = await discovery('uma2-configuration');
    assert.equal(uma.claims_parameter_supported, undefined);
    assert.equal(uma.claims_supported, undefined);
    const selected = (obj) =>
      Object.fromEntries(
        Object.entries(obj).filter(([key]) =>
          [
            'name',
            'given_name',
            'family_name',
            'preferred_username',
            'email',
            'email_verified',
            'request',
            'request.label',
            'app',
          ].includes(key),
        ),
      );
    const original = await login(requested);
    for (const tokens of [original.tokens, await renew(original.tokens)]) {
      assert.deepEqual(tokens.app, { lifetime: 17 });
      assert.deepEqual(selected(decodeJwt(tokens.id_token)), {
        given_name: 'A',
        email: 'alice@example.org',
        request: { label: 'red' },
      });
      assert.deepEqual(selected(decodeJwt(tokens.access_token)), {});
      assert.deepEqual(selected(await info(tokens)), { name: 'A B', preferred_username: 'alice' });
    }
    const silent = await register('other', requestedMappers());
    const unconfigured = await register('plain', []);
    for (const { tokens } of [
      await login(undefined, silent, original.cookie),
      await login(requested, unconfigured),
      await login('invalid'),
      await login({
        id_token: { name: { essential: 'true' }, 'request.label': { essential: true, values: ['red'] } },
        userinfo: { email: { essential: false } },
      }),
    ]) {
      assert.deepEqual(selected(decodeJwt(tokens.id_token)), {});
      assert.deepEqual(selected(await info(tokens)), {});
    }
    for (const fields of [
      { grant_type: 'password', username: 'alice', password: alice.password },
      { grant_type: 'client_credentials' },
    ]) {
      const tokens = await grant({ ...fields, scope: 'openid', claims: JSON.stringify(requested) });
      assert.deepEqual(tokens.app, { lifetime: 17 });
      assert.deepEqual(selected(decodeJwt(tokens.id_token)), {});
      assert.deepEqual(selected(decodeJwt(tokens.access_token)), {});
    }
    return 'Requested ID token and UserInfo claims, refresh, client isolation and typed response fields passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
