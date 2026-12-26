import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TOTP } from 'otpauth';
import { randomUUID } from 'node:crypto';
import { setup, realm, redirect_uri, success } from './session-fixture.mjs';
import { submit } from './forms.mjs';
import { post } from './fixture.mjs';
import { deviceClient, pendingDevice } from './device.mjs';
import { limits, provider } from './session-count.mjs';
import { serviceProvider } from './saml-contract.mjs';
import { copyBinding } from './client-flow-contract.mjs';

const invalid = (error) => error.response?.status === 400;
async function environment(t) {
  const app = await setup(t);
  const { admin, clients, issuer } = app;
  const api = admin.authenticationManagement;
  const browser = await copyBinding(admin, 'browser', 'Special browser');
  const direct = await copyBinding(admin, 'direct grant', 'Special grant');
  const set = (overrides, id = clients.one) =>
    admin.clients.update({ id }, { authenticationFlowBindingOverrides: overrides });
  const visit = (client_id = 'one', identity = '', params = {}) =>
    fetch(
      issuer +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({ scope: 'openid', response_type: 'code', client_id, redirect_uri, ...params }),
      { redirect: 'manual', headers: { cookie: identity } },
    );
  const add = async (flow, provider, config) => {
    const { id } = await api.addExecutionToFlow({ flow, provider });
    const step = (await api.getExecutions({ flow })).find((s) => s.id === id);
    if (config) await api.createConfig({ id, alias: 'settings ' + id, config });
    await api.updateExecution({ flow }, { ...step, requirement: 'REQUIRED' });
  };
  return { ...app, api, browser, direct, set, visit, add };
}

test('Client bindings require usable local top-level flows and protect their executions until unbound', async (t) => {
  const { admin, api, clients, browser, direct, set } = await environment(t);
  const read = async () =>
    (await admin.clients.findOne({ id: clients.one })).authenticationFlowBindingOverrides;
  const sub = (await api.getExecutions({ flow: browser.alias })).find((s) => s.flowId);
  const expected = { browser: browser.id, direct_grant: direct.id };
  await set(expected);
  for (const bad of [
    { browser: direct.id },
    { browser: browser.alias },
    { browser: sub.flowId },
    { browser: randomUUID() },
    { direct_grant: browser.id },
    { browser: 42 },
    { unknown: browser.id },
    { browser: null, direct_grant: 'invalid' },
    [],
  ]) {
    await assert.rejects(set(bad), invalid);
    assert.deepEqual(await read(), expected);
  }
  await assert.rejects(api.deleteFlow({ flowId: browser.id }), invalid);
  await assert.rejects(api.deleteFlow({ flowId: direct.id }), invalid);
  const required = (await api.getExecutions({ flow: direct.alias })).find(
    (s) => s.providerId === 'direct-grant-validate-password',
  );
  await assert.rejects(api.delExecution({ id: required.id }), invalid);
  assert.ok((await api.getExecutions({ flow: direct.alias })).some((x) => x.id === required.id));
  const apply = (clients) =>
    admin.realms.partialImport({ realm, rep: { clients, ifResourceExists: 'OVERWRITE' } });
  const replacement = (browser) => ({ clientId: 'one', authenticationFlowBindingOverrides: { browser } });
  await assert.rejects(apply([{ clientId: 'scratch' }, replacement(randomUUID())]), invalid);
  assert.deepEqual(await read(), expected);
  assert.deepEqual(await admin.clients.find({ clientId: 'scratch' }), []);
  await apply([{ clientId: 'imported', authenticationFlowBindingOverrides: { browser: browser.id } }]);
  const [imported] = await admin.clients.find({ clientId: 'imported' });
  assert.deepEqual(imported.authenticationFlowBindingOverrides, { browser: browser.id });
  await admin.clients.del({ id: imported.id });
  await set({ browser: '   ', direct_grant: null });
  await api.deleteFlow({ flowId: browser.id });
  await api.deleteFlow({ flowId: direct.id });
  assert.deepEqual(await read(), {});
});

test('A changed client binding restarts a pending browser login and an isolated cookie policy applies only to its client', async (t) => {
  const { admin, api, browser, set, visit, login, password, sessions } = await environment(t);
  const form = await visit();
  const cookie = (await api.getExecutions({ flow: browser.alias })).find(
    (s) => s.providerId === 'auth-cookie',
  );
  await api.updateExecution({ flow: browser.alias }, { ...cookie, requirement: 'DISABLED' });
  await set({ browser: browser.id });
  assert.equal((await submit(form, { username: 'alice', password })).status, 400);
  assert.deepEqual(await sessions(), []);
  const { identity } = await login('two');
  const silent = async (client) =>
    new URL((await visit(client, identity, { prompt: 'none' })).headers.get('location')).searchParams;
  assert.equal((await silent('one')).get('error'), 'login_required');
  assert.ok((await silent('two')).get('code'));
  await admin.realms.update({ realm }, { browserFlow: browser.alias });
  const builtIn = (await api.getFlows()).find((f) => f.alias === 'browser');
  await set({ browser: builtIn.id });
  assert.ok((await silent('one')).get('code'));
  assert.equal((await silent('two')).get('error'), 'login_required');
});

test('Client OTP enrollment and direct grant enforcement use separate bindings', async (t) => {
  const { admin, browser, direct, add, set, visit, password, grant, token } = await environment(t);
  await admin.realms.update({ realm }, { otpPolicyCodeReusable: true });
  await add(browser.alias, 'auth-otp-form');
  await add(direct.alias, 'direct-grant-validate-otp');
  await set({ browser: browser.id, direct_grant: direct.id });
  const signIn = async (client) => submit(await visit(client), { username: 'alice', password });
  assert.equal((await signIn('two')).status, 302);
  await success(await grant('two'));
  assert.equal((await grant()).status, 400);
  const enroll = await signIn('one');
  const secret = (await enroll.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  const otp = new TOTP({ secret });
  assert.equal((await submit(enroll, { otp: otp.generate(), userLabel: 'Phone' })).status, 302);
  const next = await signIn('one');
  assert.equal(next.status, 200);
  assert.equal((await submit(next, { otp: otp.generate() })).status, 302);
  assert.equal((await grant()).status, 400);
  await success(
    await token('one', { grant_type: 'password', username: 'alice', password, totp: otp.generate() }),
  );
});

test('Session limits are scoped to the selected browser, device and direct grant flows', async (t) => {
  const { admin, issuer, add, browser, direct, set, grant, password, visit } = await environment(t);
  const device = await deviceClient(admin, issuer);
  const [terminal] = await admin.clients.find({ clientId: 'terminal-device' });
  const pending = await pendingDevice(device);
  await add(browser.alias, provider, limits(1, 0));
  await add(direct.alias, provider, limits(1, 0));
  await set({ browser: browser.id, direct_grant: direct.id });
  await set({ browser: browser.id }, terminal.id);
  const open = async (url) => submit(await fetch(url), { username: 'alice', password });
  const approve = await submit(await open(pending.verification_uri_complete), { decision: 'approve' });
  assert.equal(approve.status, 200);
  await success(await grant('two'));
  assert.equal((await grant()).status, 403);
  assert.equal((await submit(await visit(), { username: 'alice', password })).status, 403);
  assert.equal((await open((await pendingDevice(device)).verification_uri_complete)).status, 403);
  await new Promise((resolve) => setTimeout(resolve, 1100));
  const failed = await post(issuer + '/protocol/openid-connect/token', {
    client_id: 'terminal-device',
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    device_code: pending.device_code,
  });
  assert.equal((await failed.json()).error, 'access_denied');
  await success(await grant('two'));
});

test('SAML and OpenID clients remap built-in and custom bindings on full realm import', async (t) => {
  const { admin, issuer, browser, set, add, grant, password } = await environment(t);
  await add(browser.alias, provider, limits(1, 0));
  const saml = await admin.clients.create({
    ...serviceProvider('https://sp.example.org', 'https://sp.example.org/acs'),
    authenticationFlowBindingOverrides: { browser: browser.id },
  });
  await success(await grant());
  const login = () =>
    fetch(issuer + '/protocol/saml/clients/portal').then((r) => submit(r, { username: 'alice', password }));
  assert.equal((await login()).status, 403);
  const direct = (await admin.authenticationManagement.getFlows()).find((f) => f.alias === 'direct grant');
  await set({ browser: browser.id, direct_grant: direct.id });
  const snapshot = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true });
  const duplicate = structuredClone(snapshot);
  duplicate.realm = 'ambiguous-' + randomUUID();
  duplicate.authenticationFlows.find((f) => f.alias === browser.alias).id = direct.id;
  await assert.rejects(admin.realms.create(duplicate), invalid);
  assert.equal(await admin.realms.findOne({ realm: duplicate.realm }), null);
  const copy = 'copy-' + randomUUID();
  await admin.realms.create({ ...snapshot, realm: copy });
  admin.setConfig({ realmName: copy });
  const flows = await admin.authenticationManagement.getFlows();
  const resolve = (alias) => flows.find((f) => f.alias === alias).id;
  assert.notEqual(resolve(browser.alias), browser.id);
  assert.notEqual(resolve(direct.alias), direct.id);
  const [portal] = await admin.clients.find({ clientId: 'one' });
  assert.deepEqual(portal.authenticationFlowBindingOverrides, {
    browser: resolve(browser.alias),
    direct_grant: resolve(direct.alias),
  });
  const [sp] = await admin.clients.find({ clientId: 'https://sp.example.org' });
  assert.notEqual(sp.id, saml.id);
  assert.deepEqual(sp.authenticationFlowBindingOverrides, { browser: resolve(browser.alias) });
  await assert.rejects(set({ browser: browser.id }, sp.id), invalid);
});
