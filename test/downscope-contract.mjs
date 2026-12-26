import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { policy, profile } from './client-policy-contract.mjs';
import { audienceMapper } from './exchange.mjs';

export const reduceScopes = 'downscope-assertion-grant-enforcer';
export async function downscopeFixture(admin, realm, gateway = {}) {
  const baseUrl = admin.baseUrl;
  const user = await tenant(admin, realm);
  const root = baseUrl + '/realms/' + realm + '/protocol/openid-connect/',
    endpoint = root + 'token';
  const grant_type = 'urn:ietf:params:oauth:grant-type:token-exchange';
  const client_secret = randomUUID(),
    client_id = 'gateway';
  const mapper = (name) => ({
    name,
    protocol: 'openid-connect',
    protocolMapper: 'oidc-hardcoded-claim-mapper',
    config: {
      'claim.name': name,
      'claim.value': 'yes',
      'jsonType.label': 'String',
      'access.token.claim': 'true',
      'id.token.claim': 'true',
      'userinfo.token.claim': 'true',
      'introspection.token.claim': 'true',
    },
  });
  const gw = await admin.clients.create({
    clientId: client_id,
    secret: client_secret,
    attributes: {
      'standard.token.exchange.enabled': 'true',
      'allow.token.introspection.without.audience.check': 'true',
    },
    protocolMappers: [mapper('direct')],
    ...gateway,
  });
  const term = await admin.clients.create({
    clientId: 'terminal',
    publicClient: true,
    directAccessGrantsEnabled: true,
    protocolMappers: [audienceMapper(client_id)],
  });
  for (const [name, visible] of [
    ['billing', true],
    ['internal', false],
    ['shared', true],
    ['extra', true],
  ]) {
    const { id: clientScopeId } = await admin.clientScopes.create({
      name,
      protocol: 'openid-connect',
      attributes: { 'include.in.token.scope': String(visible) },
    });
    await admin.clientScopes.addProtocolMapper({ id: clientScopeId }, mapper(name));
    await admin.clients[name === 'extra' ? 'addOptionalClientScope' : 'addDefaultClientScope']({
      id: gw.id,
      clientScopeId,
    });
    if (['shared', 'extra'].includes(name))
      await admin.clients.addOptionalClientScope({ id: term.id, clientScopeId });
  }

  const getToken = async (scope) => {
    const response = await post(endpoint, {
      client_id: 'terminal',
      grant_type: 'password',
      username: 'alice',
      password: user.password,
      scope,
    });
    assert.equal(response.status, 200);
    return (await response.json()).access_token;
  };
  const auth = { client_id, client_secret };
  const exchange = async (subject_token, scope, options = {}) => {
    const response = await post(endpoint, {
      ...auth,
      subject_token,
      grant_type,
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      ...(scope === undefined ? {} : { scope }),
      ...options,
    });
    return { status: response.status, body: await response.json() };
  };
  const enable = async (...rules) => {
    await admin.clientPolicies.createProfiles({ profiles: [profile('Reduce', ...rules)] });
    await admin.clientPolicies.updatePolicy({
      policies: [policy('Inbound', ['Reduce'], 'grant-type', { grant_types: [grant_type] })],
    });
  };
  const disable = () => admin.clientPolicies.updatePolicy({ policies: [] });
  return { getToken, exchange, enable, disable, root, auth, gw, user, mapper };
}
export async function downscopeContract(baseUrl, username, password) {
  const realm = 'downscope-' + randomUUID();
  const admin = await masterAdmin(baseUrl, username, password);
  try {
    const { getToken, exchange, enable, disable, gw } = await downscopeFixture(admin, realm);
    const original = await getToken('openid extra');
    const accepted = async (subject, scope, options) => {
      const { body, status } = await exchange(subject, scope, options);
      assert.equal(status, 200, body.error_description);
      const access = decodeJwt(body.access_token);
      if (access.typ === 'Bearer')
        assert.deepEqual(new Set(body.scope.split(' ')), new Set(access.scope.split(' ')));
      assert.ok(!body.refresh_token);
      return { access, id: body.id_token && decodeJwt(body.id_token) };
    };
    const before = await accepted(original, 'openid');
    for (const name of ['direct', 'billing', 'shared', 'internal']) assert.equal(before.access[name], 'yes');
    await enable(reduceScopes);
    const check = (claims, expected) => {
      assert.equal(claims.internal, 'yes');
      for (const name of ['extra', 'shared', 'billing', 'direct']) {
        assert.equal(claims[name], expected.includes(name) ? 'yes' : undefined, name);
      }
    };
    for (const scope of [undefined, 'openid', 'openid openid', 'openid ', 'extra', 'openid extra']) {
      const { access, id } = await accepted(original, scope);
      const expected = scope?.includes('extra') ? ['extra'] : [];
      check(access, expected);
      const oidc = !!scope?.includes('openid');
      assert.equal(!!id, oidc);
      if (id) check(id, expected);
      assert.deepEqual(
        new Set(access.scope.split(' ')),
        new Set(['profile', 'email', ...expected, ...(oidc ? ['openid'] : [])]),
      );
    }
    const deny = async (subject, scope, missing) => {
      const { status, body } = await exchange(subject, scope);
      assert.equal(status, 400);
      assert.equal(body.error, 'invalid_scope');
      assert.ok(
        body.error_description.startsWith(
          'Scopes [' + missing + '] not present in the initial access token [',
        ),
        body.error_description,
      );
      assert.ok(!body.access_token);
    };
    for (const missing of ['billing', 'internal', 'unknown', '']) await deny(original, missing, missing);
    await deny(original, 'openid  extra', '');
    await deny(await getToken('profile'), 'openid', 'openid');
    await deny(await getToken('openid'), 'extra extra', 'extra');
    const shared = await getToken('openid shared');
    check((await accepted(shared, 'openid')).access, ['shared']);
    const identity = await accepted(original, 'openid', {
      requested_token_type: 'urn:ietf:params:oauth:token-type:id_token',
    });
    assert.equal(identity.access.typ, 'ID');
    check(identity.access, []);
    assert.equal(identity.id, undefined);
    await admin.clients.update(gw, { name: 'extra' });
    check((await accepted(original, 'openid')).access, ['direct']);
    check((await accepted(shared, 'openid')).access, ['shared']);
    await disable();
    assert.equal((await accepted(original, 'openid')).access.billing, 'yes');
    return 'Token exchange restricted explicit scopes, visible defaults, dedicated mappers and ID tokens';
  } finally {
    await admin.realms.del({ realm });
  }
}
