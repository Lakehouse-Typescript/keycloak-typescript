import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { realm, setup, redirect_uri, success } from './session-fixture.mjs';
import { post } from './fixture.mjs';
import { submit, cookie } from './forms.mjs';
import { keyFlow, passwordless } from './passkey-primary.mjs';
import { execution } from './post-broker-contract.mjs';
import { methodMapper } from './role-method-contract.mjs';
import { deviceClient, pendingDevice } from './device.mjs';

const markup = (page) => page.clone().text();
const invalid = (e) => e.response?.status === 400;
const button = /id="authenticateWebAuthnButton"/;
const credentials = /id="username"|id="password"|id="kc-login"/;
function begin(issuer, client_id = 'one', extra = {}, prior = '') {
  return fetch(
    issuer +
      '/protocol/openid-connect/auth?' +
      new URLSearchParams({ client_id, redirect_uri, scope: 'openid', response_type: 'code', ...extra }),
    { redirect: 'manual', headers: { cookie: prior } },
  );
}
async function realmWithKeys(t, options = {}) {
  const app = await setup(t);
  const { admin, issuer, token, clients } = app;
  const flow = await keyFlow(admin, 'Key login', options);
  await admin.realms.update(
    { realm },
    { browserFlow: flow.alias, rememberMe: true, resetPasswordAllowed: true },
  );
  await admin.clients.addProtocolMapper({ id: clients.one }, methodMapper);
  const finish = async (page) => {
    assert.equal(page.status, 302);
    const code = new URL(page.headers.get('location')).searchParams.get('code');
    assert.ok(code);
    return decodeJwt(
      (await success(await token('one', { grant_type: 'authorization_code', code, redirect_uri }))).id_token,
    );
  };
  return { ...app, flow, start: () => begin(issuer), finish };
}

test('Dedicated passkey-only sign-in requires the WebAuthn ceremony independently of the ordinary passkey setting', async (t) => {
  const { admin, issuer, start, password, sessions, grant } = await realmWithKeys(t);
  for (const enabled of [false, true]) {
    await admin.realms.update({ realm }, { webAuthnPolicyPasswordlessPasskeysEnabled: enabled });
    const page = await start();
    const html = await markup(page);
    assert.match(html, button);
    assert.doesNotMatch(html, credentials);
    assert.doesNotMatch(html, /id="try-another-way"|id="rememberMe"|id="kc-reset-password"/);
    assert.equal((await submit(page, { username: 'alice', password })).status, 400);
    assert.equal((await submit(page, {})).status, 400);
    const silent = await begin(issuer, 'one', { prompt: 'none' });
    assert.equal(new URL(silent.headers.get('location')).searchParams.get('error'), 'login_required');
  }
  assert.deepEqual(await sessions(), []);
  await success(await grant());
});

test('An identified account gets its available password alternative and the correct method references', async (t) => {
  const { start, finish, password, id, sessions, flow } = await realmWithKeys(t, {
    identify: true,
    choice: true,
  });
  const account = async () => submit(await start(), { username: 'alice', rememberMe: 'on' });
  const challenge = await account();
  const html = await markup(challenge);
  assert.match(html, /id="password"/);
  assert.doesNotMatch(html, button);
  assert.doesNotMatch(html, /id="try-another-way"/);
  assert.deepEqual(await sessions(), []);
  assert.equal((await submit(await account(), { authenticationExecution: flow.key })).status, 400);
  const response = await submit(challenge, { password });
  const claims = await finish(response);
  assert.equal(claims.sub, id);
  assert.deepEqual(claims.amr, ['user', 'pwd']);
  assert.equal((await sessions())[0].rememberMe, true);
});

test('Required passwordless selection stops at an account without a registered passkey', async (t) => {
  const { start, password, sessions } = await realmWithKeys(t, { identify: true });
  const first = await start();
  assert.match(await markup(first), /id="username"/);
  assert.doesNotMatch(await markup(first), button);
  const result = await submit(first, { username: 'alice', password });
  assert.equal(result.status, 400);
  assert.doesNotMatch(await markup(result), /id="password"/);
  assert.deepEqual(await sessions(), []);
});

test('A copied browser flow offers the configured alternatives and keeps the active SSO cookie', async (t) => {
  const { admin, issuer, id, password, token } = await setup(t);
  const api = admin.authenticationManagement;
  const alias = 'Passkey or forms';
  await api.copyFlow({ flow: 'browser', newName: alias });
  const key = await execution(admin, alias, passwordless, 'ALTERNATIVE');
  const forms = (await api.getExecutions({ flow: alias })).find(
    (s) => s.providerId === 'auth-username-password-form',
  );
  await admin.realms.update({ realm }, { browserFlow: alias });
  const first = await begin(issuer);
  assert.match(await markup(first), /id="password"/);
  const menu = await submit(first, { tryAnotherWay: 'on' });
  const choices = await markup(menu);
  assert.ok(choices.includes(key) && choices.includes(forms.id));
  assert.doesNotMatch(choices, credentials);
  const selected = await submit(menu, { authenticationExecution: key });
  assert.match(await markup(selected), button);
  assert.doesNotMatch(await markup(selected), credentials);
  const again = await submit(selected, { tryAnotherWay: 'on' });
  const back = await submit(again, { authenticationExecution: forms.id });
  const result = await submit(back, { username: 'alice', password });
  const code = new URL(result.headers.get('location')).searchParams.get('code');
  assert.equal(
    decodeJwt(
      (await success(await token('one', { grant_type: 'authorization_code', code, redirect_uri }))).id_token,
    ).sub,
    id,
  );
  const silent = await begin(issuer, 'one', { prompt: 'none' }, cookie(result));
  assert.ok(new URL(silent.headers.get('location')).searchParams.has('code'));
});

test('Client bindings, realm import and device approval preserve the dedicated execution', async (t) => {
  const { admin, issuer, clients, sessions } = await setup(t);
  const flow = await keyFlow(admin, 'Hardware key');
  const overrides = { authenticationFlowBindingOverrides: { browser: flow.id } };
  await admin.clients.update({ id: clients.one }, overrides);
  const pending = await begin(issuer);
  assert.match(await markup(pending), button);
  assert.match(await markup(await begin(issuer, 'two')), /id="password"/);
  const snapshot = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true });
  const copy = 'restore-' + randomUUID();
  await admin.realms.create({ ...snapshot, realm: copy });
  assert.match(await markup(await begin(issuer.replace('/' + realm, '/' + copy))), button);
  await admin.clients.update({ id: clients.one }, { authenticationFlowBindingOverrides: { browser: null } });
  assert.equal((await submit(pending, {})).status, 400);
  await admin.realms.update({ realm }, { browserFlow: flow.alias });
  const device = await pendingDevice(await deviceClient(admin, issuer));
  const page = await fetch(device.verification_uri_complete);
  assert.match(await markup(page), button);
  assert.doesNotMatch(await markup(page), credentials);
  assert.deepEqual(await sessions(), []);
});

test('An open password choice expires on changes to its alternative execution', async (t) => {
  const { admin, flow, start, password, sessions } = await realmWithKeys(t, { identify: true, choice: true });
  const page = await submit(await start(), { username: 'alice' });
  const api = admin.authenticationManagement;
  const step = (await api.getExecutions({ flow: flow.group })).find((row) => row.id === flow.key);
  await assert.rejects(
    api.updateExecution({ flow: flow.group }, { ...step, requirement: 'REQUIRED' }),
    invalid,
  );
  await api.raisePriorityExecution({ id: flow.pwd });
  assert.equal((await submit(page, { password })).status, 400);
  assert.deepEqual(await sessions(), []);
});

test('Flow bindings reject duplicate passkey requirements and the wrong grant family', async (t) => {
  const { admin } = await setup(t);
  const flow = await keyFlow(admin, 'Primary');
  await assert.rejects(admin.realms.update({ realm }, { directGrantFlow: flow.alias }), invalid);
  await execution(admin, flow.alias, passwordless);
  await assert.rejects(admin.realms.update({ realm }, { browserFlow: flow.alias }), invalid);
});

test('Device token collection checks a newly required passkey before creating a session', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { admin, issuer, sessions, password } = await setup(t);
  const flow = await keyFlow(admin, 'Device key');
  const device = await pendingDevice(await deviceClient(admin, issuer));
  const form = await fetch(device.verification_uri_complete);
  const approval = await submit(form, { username: 'alice', password });
  assert.equal((await submit(approval, { decision: 'approve' })).status, 200);
  await admin.realms.update({ realm }, { browserFlow: flow.alias });
  t.mock.timers.tick((device.interval + 1) * 1000);
  const result = await post(issuer + '/protocol/openid-connect/token', {
    client_id: 'terminal-device',
    device_code: device.device_code,
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
  });
  assert.equal(result.status, 400);
  assert.equal((await result.json()).error, 'access_denied');
  assert.deepEqual(await sessions(), []);
});

test('A password alone cannot complete a flow with a following required passkey', async (t) => {
  const { admin, issuer, password, sessions } = await setup(t);
  const alias = 'Two required methods';
  await admin.authenticationManagement.createFlow({
    alias,
    providerId: 'basic-flow',
    topLevel: true,
    builtIn: false,
  });
  await execution(admin, alias, 'auth-username-password-form');
  await execution(admin, alias, passwordless);
  await admin.realms.update({ realm }, { browserFlow: alias });
  const response = await submit(await begin(issuer), { username: 'alice', password });
  assert.equal(response.status, 400);
  assert.deepEqual(await sessions(), []);
});
