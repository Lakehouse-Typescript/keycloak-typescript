import { usernameFirst } from './username-first-flow.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decodeJwt, SignJWT } from 'jose';
import { alias, clientId, example, redirect } from './broker-auth-fixture.mjs';
import { cookie } from './forms.mjs';
import { post } from './fixture.mjs';

const destination = (response) => new URL(response.headers.get('location'));
const base = { client_id: 'portal', redirect_uri: redirect, scope: 'openid', response_type: 'code' };
const timestamp = () => Math.floor(Date.now() / 1000);

async function application(context) {
  const { admin, issuer } = context;
  const [{ id }] = await admin.clients.find({ clientId: base.client_id });
  const client_secret = (await admin.clients.getClientSecret({ id })).value;
  const root = issuer + '/protocol/openid-connect/';
  const get = (params, identity = '') =>
    fetch(root + 'auth?' + new URLSearchParams(params), {
      redirect: 'manual',
      headers: { cookie: identity },
    });
  async function redeem(done) {
    assert.equal(done.status, 302);
    const code = destination(done).searchParams.get('code');
    assert.ok(code);
    const res = await post(root + 'token', {
      client_id: base.client_id,
      client_secret,
      redirect_uri: redirect,
      grant_type: 'authorization_code',
      code,
    });
    assert.equal(res.status, 200);
    return decodeJwt((await res.json()).id_token);
  }
  return { id, root, get, client_secret, redeem };
}

test('Broker selects provider parameters once, preserves application state and resolves the local language', async (t) => {
  const { admin, realm, issuer, set, start, mock } = await example(t);
  const fields = {
    acr_values: 'silver gold',
    prompt: 'select_account',
    login_hint: 'river+campus@example.org',
    ui_locales: 'de-AT fr',
    max_age: '0180',
    school: 'A & B + Zürich=1',
    other: 'not selected',
    state: 'app state',
    nonce: 'app nonce',
    code_challenge: 'Z'.repeat(43),
    code_challenge_method: 'S256',
    display: 'page',
  };
  await start(fields);
  assert.equal(mock.request.get('acr_values'), fields.acr_values);
  assert.equal(mock.request.get('prompt'), fields.prompt);
  for (const k of ['ui_locales', 'max_age', 'login_hint', 'school', 'other', 'display'])
    assert.ok(!mock.request.has(k));
  await admin.realms.update(
    { realm },
    { internationalizationEnabled: true, supportedLocales: ['en', 'de'], defaultLocale: 'en' },
  );
  await set({
    loginHint: 'TRUE',
    uiLocales: 'true',
    prompt: 'login',
    passMaxAge: 'true',
    forwardParameters:
      'school, display, school, otherMissing, state, nonce, code_challenge, client_id, redirect_uri, scope, login_hint, max_age, prompt, client_secret, password, request_uri',
  });
  const go = await start({ ...fields, client_secret: 'ignored', password: 'ignored' });
  const params = mock.request;
  for (const [k, value] of Object.entries({
    login_hint: fields.login_hint,
    ui_locales: 'de',
    prompt: 'login',
    school: fields.school,
    max_age: '180',
    display: 'page',
    client_id: clientId,
    redirect_uri: issuer + '/broker/' + alias + '/endpoint',
  }))
    assert.deepEqual(params.getAll(k), [value], k);
  for (const k of ['password', 'client_secret', 'other', 'acr_values', 'request_uri'])
    assert.ok(!params.has(k), k);
  for (const k of ['state', 'nonce', 'code_challenge']) {
    assert.equal(params.getAll(k).length, 1);
    assert.notEqual(params.get(k), fields[k]);
  }
  mock.idFields = { auth_time: timestamp() };
  assert.equal(destination(await go()).searchParams.get('state'), fields.state);
});

test('Provider selection on the login page uses the application hint and selected provider allowlist', async (t) => {
  const context = await example(t);
  const { get } = await application(context);
  const { admin, config, set } = context;
  await admin.identityProviders.create({
    alias: 'other',
    providerId: 'oidc',
    enabled: true,
    config: { ...config, forwardParameters: 'other-campus' },
  });
  await set({ forwardParameters: 'campus', loginHint: 'true' });
  const page = await get({ ...base, login_hint: 'river', campus: 'North', 'other-campus': 'South' });
  const next = (await page.text()).match(/id="social-work" href="([^"]+)"/)[1];
  const selected = await fetch(next.replaceAll('&amp;', '&'), {
    redirect: 'manual',
    headers: { cookie: cookie(page) },
  });
  assert.equal(selected.status, 302);
  const params = destination(selected).searchParams;
  assert.equal(params.get('campus'), 'North');
  assert.equal(params.get('login_hint'), 'river');
  assert.ok(!params.has('other-campus'));
  const [portal] = await admin.clients.find({ clientId: base.client_id });
  await admin.authenticationManagement.copyFlow({ flow: 'browser', newName: 'Updated login' });
  const binding = (await admin.authenticationManagement.getFlows()).find((f) => f.alias === 'Updated login');
  const callback = await context.start();
  await admin.clients.update(
    { id: portal.id },
    { authenticationFlowBindingOverrides: { browser: binding.id } },
  );
  assert.equal((await callback()).status, 400);
  assert.deepEqual(context.mock.paths, []);
  assert.deepEqual(await admin.users.find({ username: 'river' }), []);
});

test('Signed and pushed requests preserve selected extensions and take precedence over browser values', async (t) => {
  const context = await example(t);
  const { get, client_secret, root, id } = await application(context);
  const { admin, set, issuer } = context;
  await set({ forwardParameters: 'campus,client_secret,par.client.id', loginHint: 'true' });
  await admin.clients.update({ id }, { attributes: { 'request.object.signature.alg': 'HS256' } });
  const input = { ...base, kc_idp_hint: alias, login_hint: 'river', campus: 'East & West' };
  const request = await new SignJWT({ ...input, iss: base.client_id, aud: issuer })
    .setIssuedAt()
    .setExpirationTime('2m')
    .setProtectedHeader({ alg: 'HS256' })
    .sign(new TextEncoder().encode(client_secret));
  const check = async (args) => {
    const response = await get({
      client_id: base.client_id,
      campus: 'outside',
      login_hint: 'outer',
      ...args,
    });
    assert.equal(response.status, 302);
    const params = destination(response).searchParams;
    assert.equal(params.get('campus'), input.campus);
    assert.equal(params.get('login_hint'), 'river');
    assert.ok(
      !params.has('request') &&
        !params.has('request_uri') &&
        !params.has('client_secret') &&
        !params.has('par.client.id'),
    );
  };
  await check({ request });
  for (const form of [input, { request }]) {
    const saved = await post(root + 'ext/par/request', { client_id: base.client_id, client_secret, ...form });
    assert.equal(saved.status, 201);
    await check({ request_uri: (await saved.json()).request_uri });
  }
});

test('A forwarded maximum age requires recent ID token authentication before profile lookup or linking', async (t) => {
  const { admin, set, start, mock } = await example(t);
  await set({ passMaxAge: 'true' });
  mock.profileFields = { auth_time: timestamp() };
  for (const value of [undefined, null, -1, 0, timestamp() - 300, timestamp() + 300, 1.25, 'invalid']) {
    mock.idFields = { auth_time: value };
    const proceed = await start({ max_age: '60' });
    assert.equal((await proceed()).status, 400, String(value));
  }
  mock.idFields = { auth_time: timestamp() - 2 };
  const again = await start({ max_age: '0' });
  assert.equal(mock.request.get('max_age'), '0');
  assert.equal((await again()).status, 400);
  assert.ok(!mock.paths.includes('/info'));
  assert.deepEqual(await admin.users.find({ username: 'river' }), []);
  await set({});
  const fresh = await start({ max_age: '0' });
  assert.ok(!mock.request.has('max_age'));
  assert.equal((await fresh()).status, 302);
});

test('Upstream auth_time survives token issuance and SSO without backdating the local session', async (t) => {
  const context = await example(t);
  const { get, redeem } = await application(context);
  const { admin, set, start, mock } = context;
  await set({ passMaxAge: 'true' });
  const before = timestamp();
  const old = before - 86400;
  mock.idFields = { auth_time: old };
  mock.profileFields = { auth_time: before };
  const done = await (await start())();
  const identity = cookie(done);
  assert.equal((await redeem(done)).auth_time, old);
  const [user] = await admin.users.find({ username: 'river' });
  const [session] = await admin.users.listSessions({ id: user.id });
  assert.ok(session.start >= before * 1000);
  const repeat = await get({ ...base, prompt: 'none' }, identity);
  assert.equal((await redeem(repeat)).auth_time, old);
  const expired = await get({ ...base, prompt: 'none', max_age: '60' }, identity);
  assert.equal(destination(expired).searchParams.get('error'), 'login_required');
  mock.idFields = {};
  const current = await redeem(await (await start())());
  assert.ok(current.auth_time >= before);
});

test('Silent sign-in requires a compatible provider and returns upstream errors to the application', async (t) => {
  const ctx = await example(t);
  const { get } = await application(ctx);
  const { set, origin } = ctx;
  const flags = { acceptsPromptNoneForwardFromClient: 'true' };
  const attempt = () => get({ ...base, prompt: 'none', kc_idp_hint: alias, state: 'portal-state' });
  for (const config of [{}, { ...flags, prompt: 'login' }]) {
    await set(config);
    const response = destination(await attempt());
    assert.equal(response.origin + response.pathname, redirect);
    assert.equal(response.searchParams.get('error'), 'login_required');
    assert.equal(response.searchParams.get('state'), 'portal-state');
  }
  await set(flags);
  for (const error of ['login_required', 'interaction_required', 'access_denied', 'other']) {
    const begin = await attempt();
    const provider = destination(begin);
    assert.equal(provider.origin, origin);
    assert.equal(provider.searchParams.get('prompt'), 'none');
    const back = new URL(provider.searchParams.get('redirect_uri'));
    back.searchParams.set('state', provider.searchParams.get('state'));
    back.searchParams.set('error', error);
    back.searchParams.set('error_description', 'issuer details');
    const answer = destination(await fetch(back, { redirect: 'manual', headers: { cookie: cookie(begin) } }));
    assert.equal(answer.origin + answer.pathname, redirect);
    assert.equal(answer.searchParams.get('state'), 'portal-state');
    assert.equal(answer.searchParams.get('error'), error === 'other' ? 'access_denied' : error);
    assert.ok(!answer.searchParams.has('code') && !answer.searchParams.has('error_description'));
  }
});

test('Silent sign-in stops at local account confirmation and consent', async (t) => {
  const ctx = await example(t);
  const { admin, set, start, mock } = ctx;
  const { id } = await application(ctx);
  await set({ acceptsPromptNoneForwardFromClient: 'true' });
  const local = await admin.users.create({
    username: 'resident',
    enabled: true,
    email: 'river@example.org',
    emailVerified: true,
  });
  const silent = async () => {
    const response = await (await start({ prompt: 'none', state: 'quiet' }))();
    assert.equal(response.status, 302);
    const answer = destination(response);
    assert.equal(answer.searchParams.get('error'), 'interaction_required');
    assert.equal(answer.searchParams.get('state'), 'quiet');
    assert.ok(!answer.searchParams.has('code'));
  };
  await silent();
  assert.deepEqual(await admin.users.listFederatedIdentities(local), []);
  await admin.clients.update({ id }, { consentRequired: true });
  mock.profileFields = { email: 'new@example.org' };
  await silent();
  const [user] = await admin.users.find({ username: 'river' });
  assert.deepEqual(await admin.users.listSessions({ id: user.id }), []);
});

test('A linked account can repeat provider sign-in from Username Form and retain its session', async (t) => {
  const context = await example(t);
  const { admin, realm, login, mock } = context;
  const { get, redeem } = await application(context);
  const { alias: flow } = await usernameFirst(admin);
  await admin.realms.update({ realm }, { browserFlow: flow });
  const original = await login();
  const current = await redeem(original);
  const prior = cookie(original);
  const repeat = async () => {
    const page = await get({ ...base, prompt: 'login' }, prior);
    const markup = await page.text();
    assert.doesNotMatch(markup, /id="username"|id="password"/);
    const href = markup.match(/id="social-work" href="([^"]+)"/)[1];
    const transit = await fetch(href.replaceAll('&amp;', '&'), {
      headers: { cookie: [cookie(page), prior].join('; ') },
      redirect: 'manual',
    });
    assert.equal(transit.status, 302);
    const request = destination(transit).searchParams;
    mock.nonce = request.get('nonce');
    const callback = new URL(request.get('redirect_uri'));
    callback.searchParams.set('code', 'test');
    callback.searchParams.set('state', request.get('state'));
    return fetch(callback, { headers: { cookie: [cookie(transit), prior].join('; ') }, redirect: 'manual' });
  };
  mock.idFields = { sub: 'other' };
  mock.profileFields = { sub: 'other', email: 'other@example.org', preferred_username: 'other' };
  assert.equal((await repeat()).status, 400);
  assert.equal((await admin.users.find({ username: 'other' })).length, 0);
  mock.idFields = {};
  mock.profileFields = {};
  const result = await redeem(await repeat());
  assert.equal(result.sub, current.sub);
  assert.equal(result.sid, current.sid);
  assert.equal((await admin.users.listSessions({ id: current.sub })).length, 1);
});
