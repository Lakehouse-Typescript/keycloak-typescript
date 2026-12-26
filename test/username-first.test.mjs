import assert from 'node:assert/strict';
import test from 'node:test';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { TOTP } from 'otpauth';
import { setup, realm, redirect_uri, success } from './session-fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { post } from './fixture.mjs';
import { usernameFirst, usernameForm, passwordForm } from './username-first-flow.mjs';
import { deviceClient, pendingDevice } from './device.mjs';
import { methodMapper } from './role-method-contract.mjs';

const html = (page) => page.clone().text();
const invalid = (e) => e.response?.status === 400;
const start = (issuer, client_id = 'one', extra = {}, prior = '') =>
  fetch(
    issuer +
      '/protocol/openid-connect/auth?' +
      new URLSearchParams({
        client_id,
        redirect_uri,
        scope: 'openid',
        response_type: 'code',
        state: 'check',
        ...extra,
      }),
    { redirect: 'manual', headers: { cookie: prior } },
  );
async function visitLink(page, pattern) {
  const url = (await html(page)).match(pattern)?.[1];
  assert.ok(url);
  return fetch(url.replaceAll('&amp;', '&'), { redirect: 'manual', headers: { cookie: cookie(page) } });
}
async function environment(t, settings = {}, bind = true) {
  const app = await setup(t);
  const { admin, issuer, token } = app;
  const split = await usernameFirst(admin);
  const api = admin.authenticationManagement;
  if (bind) await admin.realms.update({ realm }, { browserFlow: split.alias, ...settings });
  const begin = (extra = {}, prior = '') => start(issuer, 'one', extra, prior);
  const select = async (username = 'alice', extra = {}) => submit(await begin(), { username, ...extra });
  const finish = async (page) => {
    assert.equal(page.status, 302);
    const params = new URL(page.headers.get('location')).searchParams;
    assert.equal(params.get('state'), 'check');
    const result = await success(
      await token('one', { grant_type: 'authorization_code', code: params.get('code'), redirect_uri }),
    );
    return decodeJwt(result.id_token);
  };
  return { ...app, api, split, begin, select, finish };
}

test('Username selection alone never signs in and the password form stays bound to the selected account', async (t) => {
  const { admin, begin, select, finish, sessions, issuer, id, password } = await environment(t, {
    rememberMe: true,
    registrationAllowed: true,
    resetPasswordAllowed: true,
  });
  await admin.users.create({
    username: 'bob',
    enabled: true,
    firstName: 'B',
    lastName: 'C',
    email: 'bob@example.org',
    credentials: [{ type: 'password', value: password, temporary: false }],
  });
  const first = await begin({ login_hint: 'alice@example.org' });
  assert.match(await html(first), /id="username".*value="alice@example.org"/);
  assert.doesNotMatch(await html(first), /id="password"|id="kc-reset-password"/);
  const second = await submit(first, { username: ' Alice@Example.org ', password, rememberMe: 'on' });
  assert.match(await html(second), /id="password"/);
  assert.match(await html(second), /id="kc-reset-password"/);
  assert.doesNotMatch(await html(second), /id="username"|id="rememberMe"|id="kc-registration"/);
  assert.deepEqual(await sessions(), []);
  assert.equal((await submit(first, { username: 'alice' })).status, 400);
  const response = await submit(second, { username: 'bob', password });
  assert.equal((await finish(response)).sub, id);
  assert.equal((await sessions())[0].rememberMe, true);
  assert.equal((await submit(second, { password })).status, 400);
  const page = await select();
  const url = (await html(page)).match(/action="([^"]+)"/)[1];
  assert.equal((await post(url, { password }, { cookie: cookie(await select()) })).status, 400);
  const silent = await start(issuer, 'one', { prompt: 'none' }, cookie(response));
  assert.equal((await finish(silent)).sub, id);
});

test('A rejected username stays on the first page, a password retry stays on the second, and restart clears the selection', async (t) => {
  const { admin, select, sessions, password, finish, id } = await environment(t, {
    loginWithEmailAllowed: false,
    eventsEnabled: true,
  });
  const unknown = await select('alice@example.org');
  assert.match(await html(unknown), /Invalid username\./);
  assert.doesNotMatch(await html(unknown), /id="password"/);
  const selected = await submit(unknown, { username: 'alice' });
  const retry = await submit(selected, { password: '' });
  assert.match(await html(retry), /Invalid password\./);
  assert.doesNotMatch(await html(retry), /id="username"/);
  const restart = await visitLink(retry, /id="reset-login" href="([^"]+)"/);
  assert.match(await html(restart), /id="username"/);
  assert.doesNotMatch(await html(restart), /id="password"/);
  assert.deepEqual(await sessions(), []);
  assert.equal(
    (await finish(await submit(await submit(restart, { username: 'Alice' }), { password }))).sub,
    id,
  );
  const errors = await admin.realms.findEvents({ realm, type: ['LOGIN_ERROR'] });
  assert.deepEqual(errors.map((e) => e.error).sort(), ['invalid_user_credentials', 'user_not_found']);
});

test('User state, flow changes and removal invalidate an outstanding password page', async (t) => {
  const { admin, id, split, select, password, sessions } = await environment(t);
  let page = await select();
  await admin.users.update({ id }, { enabled: false });
  assert.equal((await submit(page, { password })).status, 400);
  assert.doesNotMatch(await html(await select()), /id="password"/);
  await admin.users.update({ id }, { enabled: true });
  page = await select();
  await admin.realms.update({ realm }, { browserFlow: 'browser' });
  assert.equal((await submit(page, { password })).status, 400);
  await admin.realms.update({ realm }, { browserFlow: split.alias });
  page = await select();
  await admin.realms.update({ realm }, { editUsernameAllowed: true });
  await admin.users.update({ id }, { username: 'renamed' });
  assert.equal((await submit(page, { password })).status, 400);
  assert.deepEqual(await sessions(), []);
  page = await select('renamed');
  await admin.users.del({ id });
  assert.equal((await submit(page, { password })).status, 400);
});

test('Switching language on the password page preserves the account and waits for proof before changing its locale', async (t) => {
  const { admin, id, select, password } = await environment(t, {
    internationalizationEnabled: true,
    supportedLocales: ['en', 'de'],
    defaultLocale: 'en',
  });
  await admin.realms.addLocalization({ realm, selectedLocale: 'de', key: 'password' }, 'Passwort');
  const page = await select();
  const localized = await visitLink(page, /<option value="([^"]+kc_locale=de)"/);
  assert.match(await html(localized), /Passwort/);
  assert.doesNotMatch(await html(localized), /id="username"/);
  const read = () => admin.users.findOne({ id });
  assert.equal((await read()).attributes?.locale, undefined);
  assert.equal((await submit(localized, { password })).status, 302);
  assert.deepEqual((await read()).attributes.locale, ['de']);
});

test('Individual execution references and OTP verification survive the split across pages', async (t) => {
  const { api, admin, clients, split, select, id, password, sessions, finish } = await environment(t);
  await admin.clients.addProtocolMapper({ id: clients.one }, methodMapper);
  for (const [i, step] of split.pair.entries()) {
    const label = ['account', 'pwd'][i];
    await api.createConfig({
      id: step,
      alias: label,
      config: { 'default.reference.value': label, 'default.reference.maxAge': '3600' },
    });
  }
  await admin.users.update({ id }, { requiredActions: ['CONFIGURE_TOTP'] });
  const setup = await submit(await select(), { password });
  const secret = (await html(setup)).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  const phone = new TOTP({ secret });
  const initial = await submit(setup, { otp: phone.generate(), userLabel: 'Phone' });
  assert.deepEqual((await finish(initial)).amr, ['account', 'pwd']);
  const otp = await submit(await select(), { password });
  assert.match(await html(otp), /id="otp"/);
  assert.equal((await sessions()).length, 1);
  const done = await submit(otp, { otp: phone.generate({ timestamp: Date.now() + 30000 }) });
  assert.equal((await finish(done)).sub, id);
});

test('Only the bound client uses the pair, and realm transfer restores the binding and execution order', async (t) => {
  const { admin, clients, issuer, split, api } = await environment(t, {}, false);
  await admin.clients.update(
    { id: clients.one },
    { authenticationFlowBindingOverrides: { browser: split.id } },
  );
  assert.doesNotMatch(await html(await start(issuer)), /id="password"/);
  assert.match(await html(await start(issuer, 'two')), /id="password"/);
  await assert.rejects(api.delExecution({ id: split.pair[1] }), invalid);
  const snapshot = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true });
  const copy = 'copy-' + randomUUID();
  await admin.realms.create({ ...snapshot, realm: copy });
  admin.setConfig({ realmName: copy });
  const saved = await api.getExecutions({ flow: split.flow });
  assert.deepEqual(
    saved.slice(0, 2).map((s) => s.providerId),
    [usernameForm, passwordForm],
  );
  const restored = issuer.replace('/teams', '/' + copy);
  assert.doesNotMatch(await html(await start(restored)), /id="password"/);
  assert.match(await html(await start(restored, 'two')), /id="password"/);
});

test('Flow binding rejects incomplete, reversed and duplicate primary forms', async (t) => {
  const { api, admin, split } = await environment(t, {}, false);
  const activate = () => admin.realms.update({ realm }, { browserFlow: split.alias });
  const [first, second] = split.pair;
  await api.raisePriorityExecution({ id: second });
  await assert.rejects(activate(), invalid);
  await api.raisePriorityExecution({ id: first });
  const duplicate = await api.addExecutionToFlow({ flow: split.flow, provider: usernameForm });
  await assert.rejects(activate(), invalid);
  await api.delExecution(duplicate);
  await api.delExecution({ id: second });
  await assert.rejects(activate(), invalid);
});

test('A device authorization asks for the username and password before approval', async (t) => {
  const { admin, issuer, password } = await environment(t);
  const device = await deviceClient(admin, issuer);
  const pending = await pendingDevice(device);
  const first = await fetch(pending.verification_uri_complete);
  assert.doesNotMatch(await html(first), /id="password"/);
  const second = await submit(first, { username: 'alice' });
  assert.match(await html(second), /id="password"/);
  const approval = await submit(second, { password });
  assert.equal((await submit(approval, { decision: 'approve' })).status, 200);
});

test('Fresh authentication keeps a session-only sign-in and allows an explicit restart', async (t) => {
  const { begin, select, finish, sessions, password, id } = await environment(t, { rememberMe: true });
  const login = await submit(await select(), { password });
  await finish(login);
  const prior = cookie(login);
  const renew = await begin({ prompt: 'login' }, prior);
  assert.match(await html(renew), /id="password"/);
  assert.doesNotMatch(await html(renew), /id="username"/);
  const result = await submit(renew, { password, rememberMe: 'on' }, prior);
  assert.equal((await finish(result)).sub, id);
  assert.equal((await sessions()).length, 1);
  assert.equal((await sessions())[0].rememberMe, false);
  const again = await begin({ max_age: '0' }, cookie(result) || prior);
  const restart = await visitLink(again, /id="reset-login" href="([^"]+)"/);
  assert.match(await html(restart), /id="username"/);
});
