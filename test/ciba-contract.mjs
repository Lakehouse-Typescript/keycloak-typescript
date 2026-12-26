import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createRemoteJWKSet, jwtVerify, generateKeyPair, SignJWT, exportJWK } from 'jose';
import { masterAdmin, post, tenant, fixture } from './fixture.mjs';
import { policy, profile } from './client-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

export const grant = 'urn:openid:params:grant-type:ciba';
export const attrs = { 'oidc.ciba.grant.enabled': 'true' };
export const alg = 'ciba.backchannel.auth.request.signing.alg';
export const ping = (service) => ({
  ...attrs,
  'ciba.backchannel.token.delivery.mode': 'ping',
  'ciba.backchannel.client.notification.endpoint': service.origin + '/notify',
});
export async function channelFixture(port = 0) {
  const service = { calls: [], status: 201, notify: 204 };
  const server = createServer(async (req, res) => {
    if (req.url === '/signed') {
      res.writeHead(200, { 'content-type': 'application/jwt' }).end(service.signed);
      return;
    }
    let data = '';
    for await (const chunk of req) data += chunk;
    service.calls.push({ path: req.url, bearer: req.headers.authorization, body: JSON.parse(data) });
    res.writeHead(req.url === '/approve' ? service.status : service.notify, { location: '/redirect' }).end();
  });
  server.listen(port, '127.0.0.1');
  await once(server, 'listening');
  service.origin = 'http://127.0.0.1:' + server.address().port;
  service.options = {
    cibaAuthenticationChannel: service.origin + '/approve',
    cibaNotificationOrigins: [service.origin],
  };
  service.close = async () => {
    const closed = once(server, 'close');
    server.close();
    server.closeAllConnections();
    await closed;
  };
  return service;
}
export async function cibaFixture(admin, realm) {
  const user = await tenant(admin, realm);
  const issuer = admin.baseUrl + '/realms/' + realm,
    root = issuer + '/protocol/openid-connect/',
    endpoint = root + 'ext/ciba/auth',
    auth = { client_id: 'reader', client_secret: randomUUID() };
  const client = await admin.clients.create({
    clientId: auth.client_id,
    secret: auth.client_secret,
    attributes: attrs,
  });
  const call = async (url, d) => {
    const r = await post(url, d);
    return { status: r.status, ...(await r.json()) };
  };
  const start = (d = {}) => call(endpoint, { ...auth, login_hint: 'alice', scope: 'openid', ...d });
  const poll = (auth_req_id, base = root, fields = {}) =>
    call(base + 'token', { ...auth, grant_type: grant, auth_req_id, ...fields });
  const decide = async (status, entry, base = root) => {
    const r = await fetch(base + 'ext/ciba/auth/callback', {
      method: 'POST',
      headers: { authorization: entry.bearer, 'content-type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    await r.arrayBuffer();
    return r.status;
  };
  const rules = async (...executors) => {
    await admin.clientPolicies.createProfiles({ profiles: [profile('Check', ...executors)] });
    await admin.clientPolicies.updatePolicy({ policies: [policy('Active', ['Check'])] });
  };
  return { issuer, root, endpoint, auth, client, user, call, start, poll, decide, rules };
}
export async function signer(admin, { client, issuer }, extra = {}) {
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'auth', alg: 'ES256', use: 'sig' };
  await admin.clients.update(client, {
    attributes: {
      ...attrs,
      'ciba.backchannel.token.delivery.mode': 'poll',
      'use.jwks.string': 'true',
      'jwks.string': JSON.stringify({ keys: [jwk] }),
      [alg]: 'ES256',
      ...extra,
    },
  });
  return (params = {}) => {
    const t = Math.floor(Date.now() / 1000);
    return new SignJWT({
      iss: 'reader',
      aud: issuer,
      nbf: t - 3,
      iat: t,
      jti: randomUUID(),
      exp: t + 120,
      scope: 'openid',
      binding_message: 'approved',
      login_hint: 'alice',
      ...params,
    })
      .setProtectedHeader({ alg: 'ES256', kid: 'auth', typ: 'openid-authentication-request+jwt' })
      .sign(privateKey);
  };
}
export async function cibaContract(baseUrl, username, password, service) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'ciba-' + randomUUID();
  try {
    const flow = await cibaFixture(admin, realm);
    const { issuer, root, endpoint, auth, client, user, call, start, poll, decide, rules } = flow;
    const discovery = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
    assert.equal(discovery.backchannel_authentication_endpoint, endpoint);
    assert.ok(discovery.grant_types_supported.includes(grant));
    assert.deepEqual(discovery.backchannel_token_delivery_modes_supported.sort(), ['ping', 'poll']);
    assert.ok(discovery.backchannel_authentication_request_signing_alg_values_supported.includes('ES256'));
    const keys = createRemoteJWKSet(new URL(discovery.jwks_uri));
    const verify = async (jwt, audience) => (await jwtVerify(jwt, keys, { issuer, audience })).payload;
    for (const input of [auth, { ...auth, login_hint: 'alice' }])
      assert.equal((await call(endpoint, input)).error, 'invalid_request');
    for (const input of [
      { login_hint: 'unrecognized' },
      { client_notification_token: 'unexpected' },
      { user_code: '123' },
      { requested_expiry: 'bad' },
    ])
      assert.equal((await start(input)).error, 'invalid_request');
    assert.equal((await start({ binding_message: 'hello world' })).error, 'invalid_binding_message');
    assert.equal((await start({ scope: 'unknown' })).error, 'invalid_scope');
    await admin.clients.create({ clientId: 'plain', secret: auth.client_secret });
    assert.equal((await start({ client_id: 'plain' })).error, 'invalid_grant');
    await admin.clients.create({ clientId: 'public', publicClient: true, attributes: attrs });
    assert.equal(
      (await call(endpoint, { client_id: 'public', scope: 'openid', login_hint: 'alice' })).error,
      'invalid_client',
    );
    assert.equal(service.calls.length, 0);
    for (const status of ['PENDING', 'SUCCEED', 'CANCELLED', 'UNAUTHORIZED']) {
      const { auth_req_id, interval, expires_in } = await start({
        login_hint: 'alice@example.org',
        binding_message: 'ABC-12',
        requested_expiry: '24',
        acr_values: '1',
        custom: 'yes',
        nonce: 'abc',
      });
      assert.ok(auth_req_id);
      assert.equal(interval, 5);
      assert.equal(expires_in, 120);
      const entry = service.calls.at(-1);
      assert.equal(entry.path, '/approve');
      assert.deepEqual(
        { ...entry.body, scope: entry.body.scope.split(' ').sort() },
        {
          scope: ['email', 'openid', 'profile', 'roles'],
          login_hint: 'alice',
          is_consent_required: false,
          binding_message: 'ABC-12',
          acr_values: '1',
          custom: 'yes',
        },
      );
      const proof = await verify(entry.bearer.slice(7), issuer);
      assert.equal(proof.azp, auth.client_id);
      assert.equal(proof.sub, user.id);
      assert.equal(proof.typ, 'Bearer');
      assert.equal(proof.exp - proof.iat, 24);
      if (status !== 'PENDING') assert.equal(await decide(status, entry), 200);
      const result = await poll(auth_req_id);
      if (status === 'SUCCEED') {
        assert.equal(result.status, 200);
        const access = await verify(result.access_token);
        assert.match(access.jti, /^onrtci:/);
        assert.equal(access.sub, user.id);
        assert.equal((await verify(result.id_token, auth.client_id)).sub, user.id);
        assert.ok(result.refresh_token);
        assert.equal((await poll(auth_req_id)).error, 'invalid_grant');
        assert.equal(
          (
            await call(root + 'token', {
              ...auth,
              grant_type: 'refresh_token',
              refresh_token: result.refresh_token,
            })
          ).status,
          200,
        );
      } else {
        assert.equal(result.error, status === 'PENDING' ? 'authorization_pending' : 'access_denied');
        assert.equal((await poll(auth_req_id)).error, 'slow_down');
      }
    }
    await admin.realms.update({ realm }, { attributes: { cibaExpiresIn: '59', cibaInterval: '1' } });
    await admin.clients.update(client, { attributes: ping(service) });
    assert.equal((await start()).error, 'invalid_request');
    const client_notification_token = randomUUID();
    const info = await start({ client_notification_token });
    assert.equal(info.interval, 1);
    assert.equal(info.expires_in, 59);
    assert.equal(await decide('SUCCEED', service.calls.at(-1)), 200);
    assert.deepEqual(service.calls.at(-1), {
      path: '/notify',
      bearer: 'Bearer ' + client_notification_token,
      body: { auth_req_id: info.auth_req_id },
    });
    assert.equal((await poll(info.auth_req_id)).status, 200);
    const iat = await admin.realms.createClientsInitialAccess({ realm }, { count: 3 });
    for (const extra of [
      {},
      { backchannel_token_delivery_mode: 'poll', backchannel_authentication_request_signing_alg: 'PS256' },
      {
        backchannel_token_delivery_mode: 'ping',
        backchannel_client_notification_endpoint: 'https://notify.example/ciba',
      },
    ]) {
      const r = await registrationRequest(
        'POST',
        issuer + '/clients-registrations/openid-connect',
        iat.token,
        { grant_types: [grant, 'refresh_token'], ...extra },
      );
      assert.equal(r.status, 201);
      assert.deepEqual(r.data.grant_types.sort(), ['refresh_token', grant]);
      for (const [k, v] of Object.entries(extra)) assert.equal(r.data[k], v);
    }
    await rules('secure-ciba-req-sig-algorithm');
    const a = await admin.clients.create({ clientId: 'default-ciba' });
    assert.equal((await admin.clients.findOne(a)).attributes[alg], 'PS256');
    const sign = await signer(admin, flow);
    await rules('secure-ciba-session');
    assert.equal((await start()).error, 'invalid_request');
    assert.equal((await start({ binding_message: '123' })).status, 200);
    await admin.clientPolicies.updatePolicy({ policies: [policy('Active', ['fapi-ciba'])] });
    assert.equal((await start({ binding_message: '123' })).error, 'invalid_request');
    for (const key of ['exp', 'nbf', 'aud', 'iat', 'jti', 'binding_message']) {
      const request = await sign({ [key]: undefined });
      assert.equal((await call(endpoint, { ...auth, request })).error, 'invalid_request', key);
    }
    const valid = await call(endpoint, { ...auth, request: await sign() });
    assert.equal(valid.status, 200);
    assert.equal(await decide('SUCCEED', service.calls.at(-1)), 200);
    assert.equal((await poll(valid.auth_req_id)).status, 200);
    return 'CIBA discovery, signed requests, policy enforcement, registration, poll, ping and refresh passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function cibaConcurrency(
  storage,
  bootstrapAdmin = { username: 'admin', password: randomUUID() },
) {
  const service = await channelFixture();
  const realm = 'approval-' + randomUUID();
  let first, second;
  try {
    first = await fixture(null, { storage, bootstrapAdmin, ...service.options });
    const { admin } = first;
    const { client, start, poll, decide, user, root } = await cibaFixture(admin, realm);
    await admin.realms.update({ realm }, { attributes: { cibaInterval: '0' } });
    await admin.clients.update(client, { attributes: ping(service) });
    const { auth_req_id } = await start({ client_notification_token: randomUUID() });
    assert.ok(auth_req_id);
    second = await fixture(null, {
      storage,
      bootstrapAdmin: first.bootstrapAdmin,
      hostname: first.baseUrl,
      ...service.options,
    });
    const remote = root.replace(first.baseUrl, second.baseUrl),
      entry = service.calls.at(-1);
    const attempts = await Promise.all([decide('SUCCEED', entry, remote), decide('SUCCEED', entry)]);
    assert.deepEqual(attempts.sort(), [200, 403]);
    assert.deepEqual(
      service.calls.map((e) => e.path),
      ['/approve', '/notify'],
    );
    const results = await Promise.all([poll(auth_req_id), poll(auth_req_id, remote)]);
    assert.deepEqual(results.map((r) => r.status).sort(), [200, 400]);
    assert.equal(results.filter((r) => r.access_token).length, 1);
    assert.equal((await admin.users.listSessions({ id: user.id })).length, 1);
    return 'Two servers accepted one approval, sent one ping and issued one session';
  } finally {
    try {
      if (first?.admin.realmName === realm) await first.admin.realms.del({ realm });
    } finally {
      await second?.server.close();
      await first?.server.close();
      await service.close();
    }
  }
}
