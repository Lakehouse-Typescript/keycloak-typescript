import { registrationRequest } from '../test/registration-contract.mjs';
import { createLocalJWKSet, jwtVerify, decodeJwt } from 'jose';
import { bindLimit, limits, evict } from '../test/session-count.mjs';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { chromium } from 'playwright-core';
import { createKeycloakServer } from '../dist/index.js';
import { masterAdmin, tenant, post } from '../test/fixture.mjs';

const {
  REFERENCE_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
  TEST_ADMIN_PASSWORD,
} = process.env;
if (
  type &&
  (!['mysql', 'postgres'].includes(type) ||
    !url ||
    !new URL(url).pathname.endsWith('_test') ||
    !TEST_ADMIN_PASSWORD)
)
  throw Error('Use a dedicated test database');
const realm = 'backchannel-' + randomUUID();
const received = [];
const callback = createServer(async (req, res) => {
  if (req.method === 'GET') return res.end('Signed in');
  let body = '';
  for await (const chunk of req) body += chunk;
  const data = new URLSearchParams(body);
  received.push({
    method: req.method,
    url: req.url,
    type: req.headers['content-type'],
    auth: req.headers.authorization,
    fields: [...data.keys()],
    token: data.get('logout_token'),
  });
  res.writeHead(204).end();
});
callback.listen(0, '127.0.0.1');
await once(callback, 'listening');
const origin = 'http://127.0.0.1:' + callback.address().port;
let browser,
  server,
  admin,
  created = false;
try {
  const bootstrapAdmin = {
    username: REFERENCE_USER ?? 'local-check',
    password: REFERENCE_PASSWORD ?? TEST_ADMIN_PASSWORD ?? randomUUID(),
  };
  let base = REFERENCE_URL;
  if (base) {
    if (!['127.0.0.1', 'localhost'].includes(new URL(base).hostname)) throw Error('Use a loopback reference');
  } else {
    server = await createKeycloakServer({
      port: 0,
      clientAdminOrigins: [origin],
      bootstrapAdmin,
      ...(type ? { storage: { type, url } } : {}),
    });
    base = await server.listen();
  }
  admin = await masterAdmin(base, bootstrapAdmin.username, bootstrapAdmin.password);
  const { id, password } = await tenant(admin, realm);
  created = true;
  const redirect_uri = 'http://127.0.0.1:' + callback.address().port + '/finish';
  const issuer = base + '/realms/' + realm,
    root = issuer + '/protocol/openid-connect/';
  const discovery = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
  assert.equal(discovery.backchannel_logout_supported, true);
  assert.equal(discovery.backchannel_logout_session_supported, true);
  const ticket = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 300 });
  const settings = {
    backchannel_logout_uri: origin + '/notify',
    backchannel_logout_session_required: false,
    backchannel_logout_revoke_offline_tokens: true,
  };
  const registration = await registrationRequest('POST', discovery.registration_endpoint, ticket.token, {
    redirect_uris: [redirect_uri],
    token_endpoint_auth_method: 'none',
    ...settings,
  });
  assert.equal(registration.status, 201);
  for (const [name, value] of Object.entries(settings)) assert.equal(registration.data[name], value, name);
  const updated = await registrationRequest(
    'PUT',
    registration.data.registration_client_uri,
    registration.data.registration_access_token,
    {
      client_id: registration.data.client_id,
      redirect_uris: [redirect_uri],
      token_endpoint_auth_method: 'none',
    },
  );
  assert.equal(updated.status, 200);
  assert.equal(updated.data.backchannel_logout_uri, settings.backchannel_logout_uri);
  assert.equal(updated.data.backchannel_logout_session_required, true);
  assert.equal(updated.data.backchannel_logout_revoke_offline_tokens, false);
  console.log('Discovery and dynamic client registration passed');
  const secret = randomUUID(),
    clients = {};
  for (const clientId of ['one', 'two']) {
    const attributes = {
      'backchannel.logout.session.required': 'true',
      'backchannel.logout.url': origin + '/' + clientId,
      'post.logout.redirect.uris': '+',
      ...(clientId === 'two'
        ? {
            'id.token.signed.response.alg': 'RS512',
            'backchannel.logout.session.required': 'false',
            'backchannel.logout.revoke.offline.tokens': 'true',
          }
        : {}),
    };
    clients[clientId] = await admin.clients.create({
      clientId,
      secret,
      frontchannelLogout: false,
      attributes,
      directAccessGrantsEnabled: true,
      redirectUris: [redirect_uri],
    });
  }
  const call = (client_id, path, params) =>
    post(root + path, { client_id, client_secret: secret, ...params });
  const issue = async (client, fields) => {
    const result = await call(client, 'token', fields);
    assert.equal(result.status, 200);
    return result.json();
  };
  const grant = (client = 'one', scope = 'openid') =>
    issue(client, { grant_type: 'password', username: 'alice', password, scope });
  let requireBoth = false;
  const seen = new Set();
  async function check(expected) {
    const messages = received.splice(0);

    assert.equal(messages.length, expected.length);
    const keys = createLocalJWKSet(await (await fetch(root + 'certs')).json());
    for (const m of messages) {
      const client = m.url.slice(1);
      assert.equal(m.method, 'POST');
      assert.match(m.type, /^application\/x-www-form-urlencoded/);
      assert.equal(m.auth, undefined);
      assert.deepEqual(m.fields, ['logout_token']);
      const { payload: p, protectedHeader: h } = await jwtVerify(m.token, keys, {
        issuer,
        audience: client,
        algorithms: [client === 'two' ? 'RS512' : 'RS256'],
        typ: 'logout+jwt',
      });
      assert.equal(p.typ, 'Logout');
      assert.equal(p.aud, client);
      assert.ok(h.kid);
      assert.equal(p.sub, id);
      assert.equal(p.nonce, undefined);
      assert.ok(p.jti && !seen.has(p.jti));
      seen.add(p.jti);
      assert.equal(p.exp - p.iat, 120);
      assert.deepEqual(p.events, {
        'http://schemas.openid.net/event/backchannel-logout': {},
        ...(client === 'two' ? { revoke_offline_access: true } : {}),
      });
      const index = expected.findIndex(
        ([name, sid]) =>
          name === client && (client === 'two' && !requireBoth ? p.sid === undefined : p.sid === sid),
      );
      assert.ok(index >= 0, 'Expected the session ID from the ID token');
      expected.splice(index, 1);
    }
  }
  const direct = await grant();
  const logout = await call('one', 'logout', { refresh_token: direct.refresh_token });
  assert.equal(logout.status, 204);
  await check([['one', direct.session_state]]);
  const disabledGrant = await grant();
  await admin.users.update({ id }, { enabled: false });
  const during = await call('one', 'logout', { refresh_token: disabledGrant.refresh_token });
  assert.equal(during.status, 204);
  assert.equal((await admin.users.listSessions({ id })).length, 0);
  await admin.users.update({ id }, { enabled: true });
  await admin.users.logout({ id });
  await check([['one', disabledGrant.session_state]]);
  const revokeWhileDisabled = await grant();
  await admin.users.update({ id }, { enabled: false });
  const revoked = await call('one', 'revoke', { token: revokeWhileDisabled.refresh_token });
  assert.equal(revoked.status, 200);
  assert.equal((await admin.users.listSessions({ id })).length, 0);
  await admin.users.update({ id }, { enabled: true });
  await admin.users.logout({ id });
  await check([]);
  const a = await grant(),
    b = await grant('two');
  await admin.realms.deleteSession({ realm, session: a.session_state, isOffline: false });
  await check([['one', a.session_state]]);
  await admin.users.logout({ id });
  await check([['two', b.session_state]]);
  console.log('Direct, admin session and user logout passed');
  const offline = await grant('one', 'openid offline_access');
  await admin.realms.deleteSession({ realm, session: offline.session_state, isOffline: true });
  await check([['one', offline.session_state]]);
  console.log('Offline session logout passed');
  await bindLimit(admin, realm, 'direct grant', limits(1, 0, evict));
  const old = await grant(),
    fresh = await grant();
  await check([['one', old.session_state]]);
  await admin.users.logout({ id });
  await check([['one', fresh.session_state]]);
  console.log('Session eviction passed');
  const other = await admin.clients.findOne(clients.two);
  await admin.clients.update(clients.two, {
    ...other,
    attributes: { ...other.attributes, 'backchannel.logout.session.required': 'true' },
  });
  requireBoth = true;
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  const page = await browser.newPage();
  page.setDefaultTimeout(20000);
  async function login(client_id, first = false) {
    await page.goto(
      root +
        'auth?' +
        new URLSearchParams({
          client_id,
          redirect_uri,
          response_type: 'code',
          scope: 'openid',
          state: 'login',
        }),
    );
    if (first) {
      await page.locator('#username').fill('alice');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
    }
    await page.waitForURL(redirect_uri + '*');
    const code = new URL(page.url()).searchParams.get('code');
    assert.ok(code);
    return issue(client_id, { grant_type: 'authorization_code', code, redirect_uri });
  }
  const first = await login('one', true),
    second = await login('two'),
    again = await login('one');
  const sid = decodeJwt(first.id_token).sid;
  for (const tokens of [first, second, again]) {
    assert.equal(tokens.session_state, sid);
    assert.equal(decodeJwt(tokens.id_token).sid, sid);
    assert.equal(decodeJwt(tokens.access_token).sid, sid);
    assert.equal(decodeJwt(tokens.refresh_token).sid, sid);
  }
  await page.goto(
    root +
      'logout?' +
      new URLSearchParams({
        id_token_hint: again.id_token,
        post_logout_redirect_uri: redirect_uri,
        state: 'done',
      }),
  );
  await page.waitForURL(redirect_uri + '*');
  await check([
    ['one', sid],
    ['two', sid],
  ]);
  assert.equal((await admin.users.listSessions({ id })).length, 0);
  console.log('Shared browser sign-in and end-session callbacks passed');
  const browserGrant = await login('one', true);
  const silentUrl =
    root +
    'auth?' +
    new URLSearchParams({
      client_id: 'one',
      redirect_uri,
      response_type: 'code',
      scope: 'openid',
      state: 'silent',
      prompt: 'none',
    });
  await admin.users.update({ id }, { enabled: false });
  await admin.users.update({ id }, { enabled: true });
  await page.goto(silentUrl);
  await page.waitForURL(redirect_uri + '*');
  const pending = new URL(page.url()).searchParams.get('code');
  assert.ok(pending);
  await admin.users.update({ id }, { enabled: false });
  const blocked = await call('one', 'token', {
    grant_type: 'authorization_code',
    code: pending,
    redirect_uri,
  });
  assert.equal(blocked.status, 400);
  const denial = await blocked.json();
  assert.equal(denial.error, 'invalid_grant');
  assert.equal(denial.error_description, 'User disabled');
  async function silent() {
    await page.goto(silentUrl);
    await page.waitForURL(redirect_uri + '*');
    const q = new URL(page.url()).searchParams;
    assert.equal(q.has('code'), false);
    assert.equal(q.get('error'), 'login_required');
    assert.deepEqual(
      (await admin.users.listSessions({ id })).map((s) => s.id),
      [browserGrant.session_state],
    );
    await check([]);
  }
  await silent();
  await admin.users.update({ id }, { enabled: true });
  await silent();
  await admin.users.update({ id }, { enabled: false });
  await admin.users.logout({ id });
  await check([['one', browserGrant.session_state]]);
  await admin.users.update({ id }, { enabled: true });
  const endGrant = await login('one', true);
  await admin.users.update({ id }, { enabled: false });
  await page.goto(
    root +
      'logout?' +
      new URLSearchParams({
        id_token_hint: endGrant.id_token,
        post_logout_redirect_uri: redirect_uri,
        state: 'done',
      }),
  );
  await page.waitForURL(redirect_uri + '*');
  await check([['one', endGrant.session_state]]);
  await admin.users.update({ id }, { enabled: true });
  console.log('Browser suspension, re-enablement and explicit revocation passed');
  const appOne = await login('one', true);
  const setClient = (enabled) => admin.clients.update(clients.one, { enabled });
  const refresh = (name, grant) =>
    call(name, 'token', { grant_type: 'refresh_token', refresh_token: grant.refresh_token });
  await setClient(false);
  await check([]);
  assert.equal((await refresh('one', appOne)).status, 401);
  const appTwo = await login('two');
  assert.equal(appTwo.session_state, appOne.session_state);
  const [shared] = await admin.users.listSessions({ id });
  assert.deepEqual(Object.values(shared.clients).sort(), ['one', 'two']);
  assert.equal((await refresh('two', appTwo)).status, 200);
  await setClient(true);
  const resumed = await refresh('one', appOne);
  assert.equal(resumed.status, 200);
  assert.equal((await resumed.json()).session_state, appOne.session_state);
  await setClient(false);
  await admin.users.logout({ id });
  await check([['two', appTwo.session_state]]);
  await setClient(true);
  assert.equal((await refresh('one', appOne)).status, 400);
  console.log('Shared browser sign-in across client suspension passed');
  const realmGrant = await login('one', true);
  await admin.realms.update({ realm }, { enabled: false });
  await check([]);
  const stopped = await page.goto(silentUrl);
  assert.equal(stopped.status(), 400);
  await admin.realms.update({ realm }, { enabled: true });
  const returned = await login('two');
  assert.equal(returned.session_state, realmGrant.session_state);
  await admin.realms.update({ realm }, { enabled: false });
  await page.goto(
    root +
      'logout?' +
      new URLSearchParams({
        id_token_hint: returned.id_token,
        post_logout_redirect_uri: redirect_uri,
        state: 'done',
      }),
  );
  await page.waitForURL(redirect_uri + '*');
  await check([
    ['one', returned.session_state],
    ['two', returned.session_state],
  ]);
  await admin.realms.update({ realm }, { enabled: true });
  assert.equal((await refresh('two', returned)).status, 400);
  console.log('Browser sign-in and explicit logout across realm suspension passed');
  await grant();
  await admin.users.del({ id });
  await check([]);
  console.log('User deletion without a logout callback passed');
} catch (error) {
  console.error(
    error.name,
    error.code,
    error.response?.status,
    error.message.split('\n')[0].slice(0, 80),
    error.stack?.split('\n').find((l) => l.includes('backchannel-logout.mjs')),
  );
  process.exitCode = 1;
} finally {
  await browser?.close();
  callback.close();
  try {
    if (created) await admin.realms.del({ realm });
  } finally {
    await server?.close();
  }
}
