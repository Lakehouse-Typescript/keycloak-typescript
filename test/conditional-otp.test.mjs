import { decodeJwt } from 'jose';
import assert from 'node:assert/strict';
import test from 'node:test';
import { TOTP } from 'otpauth';
import { setup, realm, redirect_uri } from './session-fixture.mjs';
import { post } from './fixture.mjs';
import { submit, cookie } from './forms.mjs';
import { deviceClient, pendingDevice } from './device.mjs';
import { createKeycloakServer } from '../dist/index.js';

const provider = 'auth-conditional-otp-form';
const proxy = { proxyHeaders: 'xforwarded', proxyTrustedAddresses: ['127.0.0.1/32'] };
const workplace = { 'X-Workplace': 'Main' };
const rule = { noOtpRequiredForHeaderPattern: 'x-workplace: main' };
async function credentials(page, password, headers = {}) {
  const url = (await page.text()).match(/action="([^"]+)"/)[1];
  return post(url, { username: 'alice', password }, { cookie: cookie(page), ...headers });
}
async function environment(t, options = {}) {
  const app = await setup(t, options);
  const { admin, password, issuer, id } = app;
  const api = admin.authenticationManagement;
  const alias = 'Portal';
  await api.copyFlow({ flow: 'browser', newName: alias });
  const flow = (await api.getExecutions({ flow: alias })).find(
    (row) => row.level === 0 && row.displayName.endsWith('forms'),
  ).displayName;
  const rows = () => api.getExecutions({ flow });
  const previous = (await rows()).find((row) => row.displayName.endsWith('Conditional 2FA'));
  await api.updateExecution({ flow }, { ...previous, requirement: 'DISABLED' });
  const created = await api.addExecutionToFlow({ flow, provider });
  const item = (await rows()).find((row) => row.id === created.id);
  await api.updateExecution({ flow }, { ...item, requirement: 'REQUIRED' });
  const cfg = await api.createConfig({ id: item.id, alias: 'Office OTP', config: {} });
  const configure = (config) => api.updateConfig({ id: cfg.id, alias: 'Office OTP', config });
  await admin.realms.update({ realm }, { browserFlow: alias });
  const start = () =>
    fetch(
      issuer +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({ client_id: 'one', redirect_uri, response_type: 'code', scope: 'openid' }),
    );
  const login = async (headers) => credentials(await start(), password, headers);
  const attribute = (values) =>
    admin.users.update(
      { id },
      { firstName: 'Alice', lastName: 'Smith', email: 'alice@example.org', attributes: { otpRule: values } },
    );
  const enroll = async () => {
    const page = await login();
    const secret = (await page.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
    assert.ok(secret);
    const device = new TOTP({ secret });
    assert.equal((await submit(page, { otp: device.generate(), userLabel: 'Phone' })).status, 302);
    return device;
  };
  return { ...app, api, cfg, item, flow, configure, login, attribute, enroll };
}

test('Conditional OTP exposes the Java configuration and preserves it when a flow is copied', async (t) => {
  const { api, configure, item } = await environment(t);
  assert.equal(item.configurable, true);
  assert.equal(item.providerId, provider);
  const desc = await api.getConfigDescription({ providerId: provider });
  assert.deepEqual(
    desc.properties.map((p) => p.name),
    [
      'otpControlAttribute',
      'skipOtpRole',
      'forceOtpRole',
      'noOtpRequiredForHeaderPattern',
      'forceOtpForHeaderPattern',
      'defaultOtpOutcome',
    ],
  );
  assert.deepEqual(desc.properties.at(-1).options, ['skip', 'force']);
  await configure(rule);
  await api.copyFlow({ flow: 'Portal', newName: 'Copy' });
  const step = (await api.getExecutions({ flow: 'Copy' })).find((r) => r.providerId === provider);
  await configure({ defaultOtpOutcome: 'force' });
  assert.deepEqual((await api.getConfig({ id: step.authenticationConfig })).config, rule);
});

test('First-time setup checks all OTP policies and an existing device uses the first matching vote', async (t) => {
  const { admin, api, flow, configure, login, attribute, enroll } = await environment(t);
  const profile = await admin.users.getProfile();
  await admin.users.updateProfile({
    ...profile,
    attributes: [
      ...profile.attributes,
      { name: 'otpRule', multivalued: true, permissions: { view: ['admin'], edit: ['admin'] } },
    ],
  });
  await configure({ defaultOtpOutcome: 'skip' });
  assert.equal((await login()).status, 302);
  const extra = await api.addExecutionToFlow({ flow, provider });
  await api.createConfig({ id: extra.id, alias: 'Separate policy', config: { defaultOtpOutcome: 'force' } });
  await enroll();
  assert.equal((await login()).status, 302);
  await configure({
    otpControlAttribute: 'otpRule',
    forceOtpRole: 'account.manage-account',
    defaultOtpOutcome: 'skip',
  });
  await attribute([' skip ', 'force']);
  assert.equal((await login()).status, 302);
  await attribute(['other', 'skip']);
  assert.match(await (await login()).text(), /id="otp"/);
  await configure({ skipOtpRole: 'account.manage-account', forceOtpRole: 'account.manage-account' });
  assert.equal((await login()).status, 302);
  await configure({ defaultOtpOutcome: 'unknown' });
  assert.match(await (await login()).text(), /id="otp"/);
});

test('Only an explicitly trusted socket with a configured proxy mode qualifies for an OTP header exemption', async (t) => {
  for (const options of [
    {},
    { proxyHeaders: 'forwarded' },
    { proxyTrustedAddresses: ['127.0.0.1'] },
    { ...proxy, proxyTrustedAddresses: ['192.0.2.0/24'] },
    proxy,
  ]) {
    const { configure, login } = await environment(t, options);
    await configure({ ...rule, forceOtpForHeaderPattern: 'X-Workplace: MAIN' });
    const page = await login(workplace);
    if (options === proxy) assert.equal(page.status, 302);
    else assert.match(await page.text(), /id="kc-totp-secret-key"/);
  }
  await assert.rejects(createKeycloakServer({ proxyHeaders: 'other' }), /proxy headers/);
  await assert.rejects(
    createKeycloakServer({ ...proxy, proxyTrustedAddresses: ['some-host'] }),
    /IP addresses/,
  );
});

test('Header matching uses a complete name and value, stays request-local and rejects invalid expressions', async (t) => {
  const { configure, login, cfg, api } = await environment(t);
  const policy = { forceOtpForHeaderPattern: 'x-workplace: (main|west)', defaultOtpOutcome: 'skip' };
  await configure(policy);
  const [a, b, c] = await Promise.all([login(workplace), login({ 'X-Workplace': 'Mainland' }), login()]);
  assert.match(await a.text(), /id="kc-totp-secret-key"/);
  assert.equal(b.status, 302);
  assert.equal(c.status, 302);
  await assert.rejects(configure({ forceOtpForHeaderPattern: '(' }), (e) => e.response?.status === 400);
  assert.deepEqual((await api.getConfig({ id: cfg.id })).config, policy);
});

test('A device poll uses the original browser header verdict and honors a later policy change', async (t) => {
  const { admin, issuer, configure, password } = await environment(t, proxy);
  const client = await deviceClient(admin, issuer);
  const decide = async () => {
    const pending = await pendingDevice(client);
    const approval = await credentials(await fetch(pending.verification_uri_complete), password, workplace);
    assert.equal((await submit(approval, { decision: 'approve' })).status, 200);
    return async () => {
      await new Promise((resolve) => setTimeout(resolve, pending.interval * 1000));
      return post(client.serverMetadata().token_endpoint, {
        client_id: 'terminal-device',
        device_code: pending.device_code,
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      });
    };
  };
  await configure(rule);
  const poll = await decide();
  assert.equal((await poll()).status, 200);
  const changed = await decide();
  await configure({ defaultOtpOutcome: 'force' });
  assert.equal((await (await changed()).json()).error, 'access_denied');
});

test('Only a verified code contributes the configured authentication method to a token', async (t) => {
  const { admin, clients, configure, enroll, login, token } = await environment(t);
  await admin.clients.addProtocolMapper(
    { id: clients.one },
    {
      name: 'checked methods',
      protocol: 'openid-connect',
      protocolMapper: 'oidc-amr-mapper',
      config: { 'id.token.claim': 'true', 'access.token.claim': 'true' },
    },
  );
  const track = (defaultOtpOutcome) =>
    configure({ defaultOtpOutcome, 'default.reference.value': 'otp', 'default.reference.maxAge': '3600' });
  const methods = async (page) => {
    assert.equal(page.status, 302);
    const code = new URL(page.headers.get('location')).searchParams.get('code');
    const res = await token('one', { grant_type: 'authorization_code', redirect_uri, code });
    assert.equal(res.status, 200);
    return decodeJwt((await res.json()).id_token).amr;
  };
  const device = await enroll();
  await track('skip');
  assert.deepEqual(await methods(await login()), []);
  await track('force');
  const prompt = await login();
  const done = await submit(prompt, { otp: device.generate({ timestamp: Date.now() + 30000 }) });
  assert.deepEqual(await methods(done), ['otp']);
});

test('Choosing conditional OTP from recovery evaluates the selected policy before displaying a prompt', async (t) => {
  const { admin, api, flow, item, configure, enroll, login, id } = await environment(t);
  const phone = await enroll();
  await admin.users.update({ id }, { requiredActions: ['CONFIGURE_RECOVERY_AUTHN_CODES'] });
  const challenge = await login();
  const setup = await submit(challenge, { otp: phone.generate({ timestamp: Date.now() + 30000 }) });
  assert.equal((await submit(setup, { kcRecoveryCodesConfirmationCheck: 'on' })).status, 302);
  const recovery = (await admin.users.getCredentials({ id })).find((c) => c.type === 'recovery-authn-codes');
  await admin.users.moveCredentialPositionUp({ id, credentialId: recovery.id });
  await api.updateExecution({ flow }, { ...item, requirement: 'ALTERNATIVE' });
  const alternate = await api.addExecutionToFlow({ flow, provider: 'auth-recovery-authn-code-form' });
  const step = (await api.getExecutions({ flow })).find((s) => s.id === alternate.id);
  await api.updateExecution({ flow }, { ...step, requirement: 'ALTERNATIVE' });
  async function choose() {
    const first = await login();
    assert.match(await first.clone().text(), /Recovery code #1/);
    const menu = await submit(first, { tryAnotherWay: 'on' });
    return submit(menu, { authenticationExecution: item.id });
  }
  await configure({ defaultOtpOutcome: 'force' });
  assert.match(await (await choose()).text(), /id="otp"/);
  await configure({ defaultOtpOutcome: 'skip' });
  assert.equal((await choose()).status, 302);
});
