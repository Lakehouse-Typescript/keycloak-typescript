import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import * as oidc from 'openid-client';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { registrationRequest } from './registration-contract.mjs';
import { policy, profile } from './client-policy-contract.mjs';
import { visitPushed, submit } from './forms.mjs';

export async function parContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'par-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const client_id = 'portal',
      client_secret = randomUUID(),
      redirect_uri = 'https://portal.example.org/finish';
    const issuer = baseUrl + '/realms/' + realm;
    const attributes = { 'require.pushed.authorization.requests': 'true' };
    await admin.clients.create({
      clientId: client_id,
      secret: client_secret,
      redirectUris: [redirect_uri],
      attributes,
    });
    await admin.clients.create({ clientId: 'public', publicClient: true, redirectUris: [redirect_uri] });
    const config = await oidc.discovery(
      new URL(issuer),
      client_id,
      client_secret,
      oidc.ClientSecretBasic(client_secret),
      { execute: [oidc.allowInsecureRequests] },
    );
    const metadata = config.serverMetadata();
    const par = metadata.pushed_authorization_request_endpoint,
      auth = metadata.authorization_endpoint;
    assert.equal(par, issuer + '/protocol/openid-connect/ext/par/request');
    assert.equal(metadata.require_pushed_authorization_requests, false);
    assert.equal(metadata.request_uri_parameter_supported, true);
    assert.equal((await admin.realms.findOne({ realm })).attributes.parRequestUriLifespan, '60');
    await admin.realms.update({ realm }, { attributes: { parRequestUriLifespan: '43' } });
    const params = {
      client_id,
      redirect_uri,
      scope: 'openid email',
      response_type: 'code',
      state: 'pushed state',
    };
    const push = async (options = {}) => post(par, { ...params, client_secret, ...options });
    const get = async (values) => fetch(auth + '?' + new URLSearchParams(values), { redirect: 'manual' });
    const raw = await get({ ...params, prompt: 'none' });
    assert.equal(raw.status, 302);
    const error = new URL(raw.headers.get('location')).searchParams;
    assert.equal(error.get('error'), 'invalid_request');
    assert.equal(error.get('error_description'), 'Pushed Authorization Request is only allowed.');
    assert.equal(error.get('state'), params.state);
    for (const [changes, reason, status = 400] of [
      [{ client_secret: 'invalid' }, 'Authentication failed.', 401],
      [{ redirect_uri: redirect_uri + '/other' }, 'Invalid parameter: redirect_uri'],
      [{ scope: 'openid unknown' }, 'Invalid scopes: openid unknown'],
      [{ request_uri: 'urn:example:test' }, 'It is not allowed to include request_uri to PAR.'],
      [{ code_challenge_method: 'S256' }, 'Missing parameter: code_challenge'],
      [{ code_challenge: 'bad', code_challenge_method: 'S256' }, 'Invalid parameter: code_challenge'],
      [{ response_type: 'unknown' }, 'Unsupported response type'],
      [{ response_mode: 'other' }, 'Invalid parameter: response_mode'],
      [{ state: 'a'.repeat(4001) }, "The size of OIDC parameter 'state' is longer than allowed."],
    ]) {
      const response = await push(changes);
      assert.equal(response.status, status, reason);
      const result = await response.json();
      assert.equal(result.error, 'invalid_request');
      assert.equal(result.error_description, reason);
    }
    const duplicate = new URLSearchParams({ ...params, client_secret });
    duplicate.append('state', 'extra');
    const repeated = await post(par, duplicate);
    assert.equal(repeated.status, 400);
    assert.equal((await repeated.json()).error_description, 'duplicated parameter');
    const make = async (options) => {
      const res = await push(options);
      assert.equal(res.status, 201);
      const data = await res.json();
      assert.equal(data.expires_in, 43);
      assert.ok(data.request_uri.startsWith('urn:ietf:params:oauth:request_uri:'));
      return { client_id, request_uri: data.request_uri };
    };
    const reference = await make({ prompt: 'none', 'par.client.id': 'public', 'par.created.time': '0' });
    assert.equal((await get({ request_uri: reference.request_uri })).status, 400);
    assert.equal((await get({ ...reference, client_id: 'public' })).status, 400);
    for (const extra of [
      { state: 'changed', prompt: 'login', redirect_uri: 'https://other.example.org' },
      {},
    ]) {
      const res = await get({ ...reference, ...extra });
      assert.equal(res.status, 302);
      const url = new URL(res.headers.get('location'));
      assert.equal(url.origin + url.pathname, redirect_uri);
      assert.equal(url.searchParams.get('state'), params.state);
      assert.equal(url.searchParams.get('error'), 'login_required');
    }
    const pkceCodeVerifier = oidc.randomPKCECodeVerifier(),
      expectedNonce = oidc.randomNonce(),
      expectedState = oidc.randomState();
    const url = await oidc.buildAuthorizationUrlWithPAR(config, {
      redirect_uri,
      scope: 'openid email',
      nonce: expectedNonce,
      state: expectedState,
      code_challenge_method: 'S256',
      code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
    });
    assert.deepEqual([...url.searchParams.keys()].sort(), ['client_id', 'request_uri']);
    const visit = () => visitPushed(url, issuer);
    const { page, prior } = await visit();
    assert.equal(page.status, 200);
    const otherTab = await visit();
    assert.equal(otherTab.page.status, 200);
    const result = await submit(page, { username: 'alice', password: alice.password }, prior);
    assert.equal(result.status, 302);
    const grant = await oidc.authorizationCodeGrant(config, new URL(result.headers.get('location')), {
      pkceCodeVerifier,
      expectedNonce,
      expectedState,
    });
    assert.ok(grant.claims().sub === alice.id);
    const replay = await submit(
      otherTab.page,
      { username: 'alice', password: alice.password },
      otherTab.prior,
    );
    assert.equal(replay.status, 400);
    assert.equal((await fetch(url, { redirect: 'manual' })).status, 400);
    const initial = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 300 });
    const registration = {
      redirect_uris: [redirect_uri],
      token_endpoint_auth_method: 'none',
      require_pushed_authorization_requests: true,
    };
    const created = await registrationRequest(
      'POST',
      metadata.registration_endpoint,
      initial.token,
      registration,
    );
    assert.equal(created.status, 201);
    assert.equal(created.data.require_pushed_authorization_requests, true);
    const { registration_client_uri, registration_access_token } = created.data;
    const registered = (await admin.clients.find({ clientId: created.data.client_id }))[0];
    assert.equal(
      (await admin.clients.findOne({ id: registered.id })).attributes[
        'require.pushed.authorization.requests'
      ],
      'true',
    );
    const updated = await registrationRequest('PUT', registration_client_uri, registration_access_token, {
      ...registration,
      client_id: created.data.client_id,
      require_pushed_authorization_requests: false,
    });
    assert.equal(updated.status, 200);
    assert.equal(updated.data.require_pushed_authorization_requests, false);
    await admin.clientPolicies.createProfiles({ profiles: [profile('Pushed', 'secure-par-content')] });
    await admin.clientPolicies.updatePolicy({ policies: [policy('Browser', ['Pushed'])] });
    const secure = await make({ prompt: 'none' });
    assert.equal((await get({ ...secure, login_hint: 'extra' })).status, 400);
    assert.equal((await get(secure)).status, 400);
    return 'Pushed authorization discovery, validation, client binding, authorization code redemption, registration and client policy passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
