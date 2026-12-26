import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TOTP } from 'otpauth';
import { setup, realm, redirect_uri, success } from './session-fixture.mjs';
import { submit } from './forms.mjs';
import { copyBinding } from './client-flow-contract.mjs';
import { branch, formsFlow } from './conditional-flow-contract.mjs';
import { deviceClient, pendingDevice } from './device.mjs';
import { post } from './fixture.mjs';

async function environment(t) {
  const app = await setup(t);
  const { admin, id, clients, issuer, password } = app;
  const browser = await copyBinding(admin, 'browser', 'Portal');
  const direct = await copyBinding(admin, 'direct grant', 'Grant');
  const forms = await formsFlow(admin, browser.alias);
  const set = (id = clients.one) =>
    admin.clients.update(
      { id },
      { authenticationFlowBindingOverrides: { browser: browser.id, direct_grant: direct.id } },
    );
  const visit = (cookie = '') =>
    fetch(
      issuer +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({ client_id: 'one', response_type: 'code', redirect_uri, scope: 'openid' }),
      { headers: { cookie }, redirect: 'manual' },
    );
  const signIn = async () => submit(await visit(), { username: 'alice', password });
  async function role(name) {
    await admin.roles.create({ name });
    const roles = [await admin.roles.findOneByName({ name })];
    return {
      add: () => admin.users.addRealmRoleMappings({ id, roles }),
      remove: () => admin.users.delRealmRoleMappings({ id, roles }),
    };
  }
  return { ...app, browser, direct, forms, set, signIn, visit, role, api: admin.authenticationManagement };
}

test('A pending enrollment survives role removal and a new denial takes effect before sign-in completes', async (t) => {
  const { admin, forms, role, signIn, set, sessions, id, api } = await environment(t);
  const staff = await role('staff.oncall');
  const hold = await role('hold');
  await branch(
    admin,
    forms,
    'Extra factor',
    [['conditional-user-role', { condUserRole: 'staff.oncall' }]],
    'auth-otp-form',
  );
  await branch(
    admin,
    forms,
    'On hold',
    [['conditional-user-role', { condUserRole: 'hold' }]],
    'deny-access-authenticator',
    { denyErrorMessage: 'Ask <support>' },
  );
  await admin.realms.updateConfigEvents(
    { realm },
    { eventsEnabled: true, enabledEventTypes: ['LOGIN_ERROR'] },
  );
  await set();
  await staff.add();
  const enroll = await signIn();
  const secret = (await enroll.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  await staff.remove();
  const retry = await submit(enroll, { otp: 'wrong' });
  assert.equal(retry.status, 200);
  assert.deepEqual(await sessions(), []);
  await hold.add();
  const denied = await submit(retry, { otp: new TOTP({ secret }).generate(), userLabel: 'Phone' });
  assert.equal(denied.status, 401);
  assert.match(await denied.text(), /Ask &lt;support&gt;/);
  assert.deepEqual(await sessions(), []);
  const [event] = await admin.realms.findEvents({ realm });
  assert.equal(event.error, 'access_denied');
  assert.equal(event.userId, id);
  assert.equal(event.clientId, 'one');
  await hold.remove();
  const otp = (await api.getExecutions({ flow: forms })).find((s) =>
    s.displayName.endsWith('Conditional 2FA'),
  );
  await api.updateExecution({ flow: forms }, { ...otp, requirement: 'DISABLED' });
  assert.equal((await signIn()).status, 302);
  await staff.add();
  assert.match(await (await signIn()).text(), /id="otp"/);
});

test('Direct grant conditions support dotted client roles, negation and full attribute matches', async (t) => {
  const { admin, direct, grant, id, set, api, sessions } = await environment(t);
  const target = await admin.clients.create({ clientId: 'ledger.api' });
  await admin.clients.createRole({ id: target.id, name: 'read.all' });
  const role = await admin.clients.findRole({ id: target.id, roleName: 'read.all' });
  await admin.users.addClientRoleMappings({ id, clientUniqueId: target.id, roles: [role] });
  const flow = 'Grant rule';
  await branch(
    admin,
    direct.alias,
    flow,
    [
      ['conditional-user-role', { condUserRole: 'ledger.api.read.all' }],
      [
        'conditional-user-attribute',
        { attribute_name: 'email', attribute_expected_value: 'alice', regex: 'true', not: 'true' },
      ],
      ['conditional-client-scope', { client_scope: 'address', negate: 'true' }],
    ],
    'deny-access-authenticator',
    { denyErrorMessage: 'Review required' },
  );
  await set();
  assert.equal((await grant()).status, 401);
  assert.deepEqual(await sessions(), []);
  await success(await grant('one', 'openid address'));
  const change = async (provider, config) => {
    const item = (await api.getExecutions({ flow })).find((s) => s.providerId === provider);
    const current = await api.getConfig({ id: item.authenticationConfig });
    await api.updateConfig({ ...current, config: { ...current.config, ...config } });
  };
  await change('conditional-user-attribute', { attribute_expected_value: 'alice@.*' });
  await success(await grant());
  await change('conditional-user-attribute', { attribute_expected_value: '[' });
  assert.equal((await grant()).status, 400);
  await change('conditional-user-role', { condUserRole: 'missing', negate: 'true' });
  await success(await grant());
});

test('A rule at the browser root also applies to a returning SSO user', async (t) => {
  const { admin, browser, role, login, set, visit, sessions } = await environment(t);
  const hold = await role('hold');
  await branch(
    admin,
    browser.alias,
    'SSO rule',
    [['conditional-user-role', { condUserRole: 'hold' }]],
    'deny-access-authenticator',
  );
  await set();
  const { identity } = await login('two');
  await hold.add();
  assert.equal((await visit(identity)).status, 401);
  assert.equal((await sessions()).length, 1);
  await hold.remove();
  assert.equal((await visit(identity)).status, 302);
});

test('Device redemption checks newly applicable factors before issuing tokens', async (t) => {
  const { admin, issuer, forms, role, set, password, sessions } = await environment(t);
  const device = await deviceClient(admin, issuer);
  const [terminal] = await admin.clients.find({ clientId: 'terminal-device' });
  const staff = await role('staff');
  await branch(
    admin,
    forms,
    'Device step',
    [['conditional-user-role', { condUserRole: 'staff' }]],
    'auth-otp-form',
  );
  await set(terminal.id);
  const pending = await pendingDevice(device);
  const approval = await submit(await fetch(pending.verification_uri_complete), {
    username: 'alice',
    password,
  });
  assert.equal((await submit(approval, { decision: 'approve' })).status, 200);
  await staff.add();
  await new Promise((resolve) => setTimeout(resolve, pending.interval * 1000));
  const result = await post(device.serverMetadata().token_endpoint, {
    client_id: 'terminal-device',
    device_code: pending.device_code,
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
  });
  assert.equal((await result.json()).error, 'access_denied');
  assert.deepEqual(await sessions(), []);
});

test('Optional scopes can require OTP only for selected password grants', async (t) => {
  const { admin, forms, api, direct, signIn, set, grant, token, password } = await environment(t);
  await admin.realms.update({ realm }, { otpPolicyCodeReusable: true });
  const existing = (await api.getExecutions({ flow: direct.alias })).find((s) =>
    s.displayName.endsWith('Conditional OTP'),
  );
  await api.updateExecution({ flow: direct.alias }, { ...existing, requirement: 'DISABLED' });
  await branch(
    admin,
    direct.alias,
    'Grant OTP',
    [['conditional-client-scope', { client_scope: 'address' }]],
    'direct-grant-validate-otp',
  );
  await branch(
    admin,
    forms,
    'Enroll',
    [['conditional-client-scope', { client_scope: 'basic' }]],
    'auth-otp-form',
  );
  await set();
  const protectedGrant = () => grant('one', 'openid address');
  await success(await grant());
  assert.equal((await protectedGrant()).status, 400);
  const page = await signIn();
  const secret = (await page.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  const otp = new TOTP({ secret });
  assert.equal((await submit(page, { otp: otp.generate(), userLabel: 'Mobile' })).status, 302);
  await success(await grant());
  assert.equal((await protectedGrant()).status, 400);
  await success(
    await token('one', {
      grant_type: 'password',
      username: 'alice',
      password,
      totp: otp.generate(),
      scope: 'openid address',
    }),
  );
});

test('A later rule sees a successful subflow only after its authenticator completes', async (t) => {
  const { admin, forms, set, sessions, signIn, role } = await environment(t);
  const staff = await role('reviewer');
  await staff.add();
  await branch(
    admin,
    forms,
    'Verify reviewer',
    [['conditional-user-role', { condUserRole: 'reviewer' }]],
    'auth-otp-form',
  );
  await branch(
    admin,
    forms,
    'Check result',
    [['conditional-sub-flow-executed', { flow_to_check: 'Verify reviewer', check_result: 'executed' }]],
    'deny-access-authenticator',
    { denyErrorMessage: 'Review complete' },
  );
  await set();
  const enrollment = await signIn();
  const secret = (await enrollment.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  await staff.remove();
  const retry = await submit(enrollment, { otp: 'wrong' });
  assert.equal(retry.status, 200);
  const denied = await submit(retry, { otp: new TOTP({ secret }).generate(), userLabel: 'Phone' });
  assert.equal(denied.status, 401);
  assert.match(await denied.text(), /Review complete/);
  assert.deepEqual(await sessions(), []);
});
