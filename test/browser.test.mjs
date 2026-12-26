import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import * as oidc from 'openid-client';
import { fixture, tenant, post } from './fixture.mjs';
import { createKeycloakServer } from '../dist/index.js';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { jwtVerify, createLocalJWKSet } from 'jose';

test('authorization code with PKCE, SSO, end session and prompt=none', async (t) => {
  const { baseUrl, admin } = await fixture(t),
    { password, id } = await tenant(admin);
  const clientId = 'browser',
    redirect_uri = 'https://app.example/callback';
  await admin.clients.create({
    clientId,
    publicClient: true,
    redirectUris: [redirect_uri],
    attributes: { 'post.logout.redirect.uris': '+' },
  });
  const issuer = new URL(baseUrl + '/realms/teams');
  const cfg = await oidc.discovery(issuer, clientId, { token_endpoint_auth_method: 'none' }, oidc.None(), {
    execute: [oidc.allowInsecureRequests],
  });
  const verifier = oidc.randomPKCECodeVerifier(),
    state = oidc.randomState(),
    nonce = oidc.randomNonce();
  const url = oidc.buildAuthorizationUrl(cfg, {
    redirect_uri,
    scope: 'openid email',
    code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
    code_challenge_method: 'S256',
    state,
    nonce,
  });
  const page = await fetch(url);
  assert.equal(page.status, 200);
  const cookie = page.headers.get('set-cookie').split(';')[0];
  const action = (await page.text()).match(/action="([^"]+)"/)[1];
  const result = await post(action, { username: 'alice', password }, { cookie });
  assert.equal(result.status, 302);
  const sso = result.headers
    .getSetCookie()
    .find((c) => c.startsWith('KEYCLOAK_IDENTITY='))
    .split(';')[0];
  const redirect = new URL(result.headers.get('location'));
  assert.equal(redirect.origin, 'https://app.example');
  const grant = await oidc.authorizationCodeGrant(cfg, redirect, {
    pkceCodeVerifier: verifier,
    expectedState: state,
    expectedNonce: nonce,
    idTokenExpected: true,
  });
  assert.equal(grant.claims().sub, id);
  assert.equal((await oidc.fetchUserInfo(cfg, grant.access_token, id)).email, 'alice@example.org');
  url.searchParams.set('prompt', 'none');
  async function silent() {
    const response = await fetch(url, { headers: { cookie: sso }, redirect: 'manual' });
    assert.equal(response.status, 302);
    return new URL(response.headers.get('location')).searchParams;
  }
  assert.ok((await silent()).get('code'));
  const end = oidc.buildEndSessionUrl(cfg, {
    id_token_hint: grant.id_token,
    post_logout_redirect_uri: redirect_uri,
    state,
  });
  const loggedOut = await fetch(end, { redirect: 'manual', headers: { cookie: sso } });
  assert.equal(new URL(loggedOut.headers.get('location')).searchParams.get('state'), state);
  assert.equal((await silent()).get('error'), 'login_required');
});
test('SQLite restart preserves issuer keys, client settings, users and refresh sessions', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'identity-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'server.sqlite') };
  const { server, admin, baseUrl } = await fixture(null, { storage });
  let stopped = false;
  t.after(async () => {
    if (!stopped) await server.close();
  });
  const { password, id } = await tenant(admin);
  await admin.clients.create({ clientId: 'reader', publicClient: true, directAccessGrantsEnabled: true });
  const issuer = baseUrl + '/realms/teams',
    oidcBase = issuer + '/protocol/openid-connect/';
  const keys = await (await fetch(oidcBase + 'certs')).json();
  const saml = await (await fetch(issuer + '/protocol/saml/descriptor')).text();
  assert.ok(saml.includes('X509Certificate'));
  assert.deepEqual(Object.keys(keys.keys[0]).sort(), [
    'alg',
    'e',
    'kid',
    'kty',
    'n',
    'use',
    'x5c',
    'x5t',
    'x5t#S256',
  ]);
  const grant = await (
    await post(oidcBase + 'token', {
      client_id: 'reader',
      grant_type: 'password',
      username: 'alice',
      password,
    })
  ).json();
  assert.ok(grant.refresh_token);
  await server.close();
  stopped = true;
  const next = await createKeycloakServer({ storage, port: Number(new URL(baseUrl).port) });
  await next.listen();
  try {
    assert.deepEqual(await (await fetch(oidcBase + 'certs')).json(), keys);
    assert.equal(await (await fetch(issuer + '/protocol/saml/descriptor')).text(), saml);
    const updated = await (
      await post(oidcBase + 'token', {
        grant_type: 'refresh_token',
        client_id: 'reader',
        refresh_token: grant.refresh_token,
      })
    ).json();
    assert.equal(
      (await jwtVerify(updated.access_token, createLocalJWKSet(keys), { issuer })).payload.sub,
      id,
    );
  } finally {
    await next.close();
  }
});
test('a temporary password prompts for a replacement before the code is issued', async (t) => {
  const { baseUrl, admin } = await fixture(t),
    { password, id } = await tenant(admin);
  await admin.users.resetPassword({ id, credential: { type: 'password', value: password, temporary: true } });
  const redirect_uri = 'https://app.example/return';
  await admin.clients.create({ clientId: 'signup', enabled: true, redirectUris: [redirect_uri] });
  const url =
    baseUrl +
    '/realms/teams/protocol/openid-connect/auth?' +
    new URLSearchParams({ client_id: 'signup', response_type: 'code', scope: 'openid', redirect_uri });
  async function submit(page, fields) {
    const cookie = page.headers.get('set-cookie').split(';')[0];
    const action = (await page.text()).match(/action="([^"]+)"/)[1];
    return post(action, fields, { cookie });
  }
  const page = await fetch(url);
  const update = await submit(page, { username: 'alice', password });
  assert.equal(update.status, 200);
  assert.match(await update.clone().text(), /Update password/);
  await admin.realms.update({ realm: 'teams' }, { passwordPolicy: 'length(16) and notContainsUsername' });
  const retry = await submit(update, { 'password-new': 'tooShort', 'password-confirm': 'tooShort' });
  assert.match(await retry.clone().text(), /at least 16 characters/);
  assert.deepEqual((await admin.users.findOne({ id })).requiredActions, ['UPDATE_PASSWORD']);
  const replacement = oidc.randomPKCECodeVerifier();
  const response = await submit(retry, { 'password-new': replacement, 'password-confirm': replacement });
  assert.equal(response.status, 302);
  assert.ok(new URL(response.headers.get('location')).searchParams.get('code'));
  assert.deepEqual((await admin.users.findOne({ id })).requiredActions, []);
  const login = await submit(await fetch(url), { username: 'alice', password: replacement });
  assert.equal(login.status, 302);
});
test('authenticator enrollment, browser challenge, and direct grant use the same realm policy', async (t) => {
  const { TOTP } = await import('otpauth');
  const { admin, baseUrl } = await fixture(t);
  const { id, password } = await tenant(admin);
  await admin.realms.update(
    { realm: 'teams' },
    {
      otpPolicyCodeReusable: true,
      otpPolicyDigits: 8,
      otpPolicyPeriod: 60,
      otpPolicyAlgorithm: 'HmacSHA256',
    },
  );
  await admin.users.update({ id }, { requiredActions: ['CONFIGURE_TOTP'] });
  const redirect_uri = 'https://client.example/return';
  const secret = oidc.randomPKCECodeVerifier();
  await admin.clients.create({
    clientId: 'app',
    enabled: true,
    directAccessGrantsEnabled: true,
    secret,
    redirectUris: [redirect_uri],
  });
  const endpoint = baseUrl + '/realms/teams/protocol/openid-connect/';
  const login = () =>
    fetch(
      endpoint +
        'auth?' +
        new URLSearchParams({ client_id: 'app', redirect_uri, scope: 'openid', response_type: 'code' }),
    );
  async function submit(page, values) {
    const cookie = page.headers.get('set-cookie').split(';')[0];
    const action = (await page.text()).match(/action="([^"]+)"/)[1];
    return post(action, values, { cookie });
  }
  const setup = await submit(await login(), { username: 'alice', password });
  const html = await setup.clone().text();
  const key = html.match(/id="kc-totp-secret-key">([A-Z2-7]+)</)[1];
  const device = new TOTP({ secret: key, period: 60, digits: 8, algorithm: 'SHA256' });
  assert.ok(html.includes('data:image/png;base64,'));
  const finished = await submit(setup, { otp: device.generate(), userLabel: 'Personal device' });
  assert.equal(finished.status, 302);
  const credentials = await admin.users.getCredentials({ id });
  const record = credentials.find((c) => c.type === 'otp');
  assert.equal(record.userLabel, 'Personal device');
  assert.equal(JSON.stringify(credentials).includes(key), false);
  await admin.users.moveCredentialPositionUp({ id, credentialId: record.id });
  await admin.users.resetPassword({
    id,
    credential: { type: 'password', value: password, temporary: false },
  });
  const reordered = await admin.users.getCredentials({ id });
  assert.deepEqual(
    reordered.map((c) => c.type),
    ['otp', 'password'],
  );
  await admin.users.moveCredentialPositionDown({
    id,
    credentialId: record.id,
    newPreviousCredentialId: reordered[1].id,
  });
  assert.deepEqual(
    (await admin.users.getCredentials({ id })).map((c) => c.type),
    ['password', 'otp'],
  );
  const challenge = await submit(await login(), { username: 'alice', password });
  assert.match(await challenge.clone().text(), /One-time code/);
  const response = await submit(challenge, { otp: device.generate() });
  assert.equal(response.status, 302);
  const grant = {
    client_id: 'app',
    client_secret: secret,
    username: 'alice',
    password,
    grant_type: 'password',
  };
  assert.equal((await post(endpoint + 'token', grant)).status, 400);
  assert.equal((await post(endpoint + 'token', { ...grant, totp: device.generate() })).status, 200);
});
test('device authorization requires explicit confirmation, supports manual code entry, and reports denial', async (t) => {
  const { deviceClient, pendingDevice } = await import('./device.mjs');
  const { admin, baseUrl } = await fixture(t);
  const { id, password } = await tenant(admin);
  const client = await deviceClient(admin, baseUrl + '/realms/teams');
  for (const scenario of ['approve', 'deny', 'revoke']) {
    const decision = scenario === 'deny' ? 'deny' : 'approve';
    const response = await pendingDevice(client);
    const entry =
      decision === 'approve'
        ? await fetch(response.verification_uri_complete)
        : await post(response.verification_uri, { user_code: response.user_code });
    async function submit(page, values) {
      const cookie = page.headers.get('set-cookie').split(';')[0];
      const action = (await page.text()).match(/action="([^"]+)"/)[1];
      return post(action, values, { cookie });
    }
    const consent = await submit(entry, { username: 'alice', password });
    assert.equal(consent.status, 200);
    const summary = await consent.clone().text();
    assert.ok(summary.includes('terminal-device') && summary.includes(response.user_code));
    const outcome = await submit(consent, { decision });
    assert.equal(outcome.status, 200);
    const [saved] = await admin.users.listConsents({ id });
    assert.equal(saved.clientId, 'terminal-device');
    assert.deepEqual(saved.grantedClientScopes.sort(), ['email', 'profile', 'roles']);
    if (scenario === 'revoke') {
      await admin.users.revokeConsent({ id, clientId: 'terminal-device' });
      assert.deepEqual(await admin.users.listConsents({ id }), []);
    }
    const ready = oidc.pollDeviceAuthorizationGrant(
      client,
      response,
      {},
      { signal: AbortSignal.timeout(8000) },
    );
    if (decision === 'deny') await assert.rejects(ready, (e) => e.error === 'access_denied');
    else if (scenario === 'revoke') await assert.rejects(ready, (e) => e.error === 'invalid_grant');
    else assert.equal((await ready).claims().sub, id);
  }
});

test('registration validates policy and profile before persisting an account with realm defaults', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const realm = 'join';
  await admin.realms.create({
    realm,
    enabled: true,
    passwordPolicy: 'length(14) and notEmail',
    eventsEnabled: true,
  });
  admin.setConfig({ realmName: realm });
  const redirect_uri = 'https://app.example/callback';
  await admin.clients.create({ clientId: 'signup', enabled: true, redirectUris: [redirect_uri] });
  const { id: group } = await admin.groups.create({ name: 'members' });
  const root = baseUrl + '/admin/realms/' + realm;
  const headers = { authorization: 'Bearer ' + admin.accessToken };
  assert.equal((await fetch(root + '/default-groups/' + group, { headers, method: 'PUT' })).status, 204);
  const start = () =>
    fetch(
      baseUrl +
        '/realms/' +
        realm +
        '/protocol/openid-connect/registrations?' +
        new URLSearchParams({
          client_id: 'signup',
          redirect_uri,
          state: 'join-state',
          response_type: 'code',
          scope: 'openid email',
        }),
      { redirect: 'manual' },
    );
  const disabled = await start();
  assert.equal(new URL(disabled.headers.get('location')).searchParams.get('error'), 'access_denied');
  await admin.realms.update({ realm }, { registrationAllowed: true });
  const value = oidc.randomPKCECodeVerifier();
  const data = {
    username: 'jamie',
    email: 'jamie@example.org',
    firstName: 'Jamie',
    lastName: 'Tester',
    password: value,
    'password-confirm': value,
  };
  const submit = async (page, fields) => {
    const cookie = page.headers.get('set-cookie').split(';')[0];
    const action = (await page.text()).match(/action="([^"]+)"/)[1];
    return post(action, fields, { cookie });
  };
  let page = await start();
  for (const fields of [
    { 'password-confirm': 'different' },
    { password: 'small', 'password-confirm': 'small' },
    { password: data.email, 'password-confirm': data.email },
    { email: 'bad' },
  ]) {
    page = await submit(page, { ...data, ...fields });
    assert.equal(page.status, 200);
    const html = await page.clone().text();
    assert.match(html, /role="alert"/);
    assert.ok(!html.includes(value));
    assert.equal((await admin.users.find()).length, 0);
  }
  const result = await submit(page, data);
  assert.equal(result.status, 302);
  const callback = new URL(result.headers.get('location'));
  assert.ok(callback.searchParams.get('code'));
  assert.equal(callback.searchParams.get('state'), 'join-state');
  const [created] = await admin.users.find();
  assert.equal(created.emailVerified, false);
  assert.equal((await admin.users.listGroups({ id: created.id }))[0].id, group);
  assert.equal(
    (await (await fetch(root + '/events?type=REGISTER', { headers })).json())[0].userId,
    created.id,
  );
  const duplicate = await submit(await start(), { ...data, username: 'another' });
  assert.match(await duplicate.text(), /role="alert"/);
  assert.equal((await admin.users.find()).length, 1);
  const beforeChange = await start();
  await admin.realms.update({ realm }, { registrationAllowed: false });
  assert.equal(
    (await submit(beforeChange, { ...data, username: 'other', email: 'other@example.org' })).status,
    403,
  );
  assert.equal((await admin.users.find()).length, 1);
});

test('active authentication flows preserve required profile and credential checks', async (t) => {
  const { admin } = await fixture(t);
  const realm = 'bindings';
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  const api = admin.authenticationManagement;
  for (const [source, setting, provider] of [
    ['registration', 'registrationFlow', 'registration-password-action'],
    ['direct grant', 'directGrantFlow', 'direct-grant-validate-password'],
    ['browser', 'browserFlow', 'auth-username-password-form'],
  ]) {
    const flow = 'Test ' + source;
    await api.copyFlow({ flow: source, newName: flow });
    await admin.realms.update({ realm }, { [setting]: flow });
    const step = (await api.getExecutions({ flow })).find((e) => e.providerId === provider);
    await assert.rejects(api.delExecution({ id: step.id }), (e) => e.response.status === 400);
    assert.ok((await api.getExecutions({ flow })).some((e) => e.id === step.id));
  }
  await assert.rejects(
    admin.realms.update({ realm }, { passwordPolicy: 'length(20) and maxLength(10)' }),
    (e) => e.response.status === 400,
  );
});
