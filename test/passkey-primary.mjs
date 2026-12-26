import { HOTP } from 'otpauth';
import assert from 'node:assert/strict';
import { execution } from './post-broker-contract.mjs';
import { methodMapper } from './role-method-contract.mjs';

export const passwordless = 'webauthn-authenticator-passwordless';
export async function keyFlow(admin, alias, { identify = false, choice = false, otp = false } = {}) {
  const api = admin.authenticationManagement;
  const { id } = await api.createFlow({ alias, providerId: 'basic-flow', topLevel: true, builtIn: false });
  const reference = (value) => ({ 'default.reference.value': value, 'default.reference.maxAge': '3600' });
  if (identify) await execution(admin, alias, 'auth-username-form', 'REQUIRED', reference('user'));
  let group = alias;
  if (choice) {
    group = alias + ' methods';
    await api.addFlowToFlow({ flow: alias, alias: group, type: 'basic-flow', provider: 'basic-flow' });
    const item = (await api.getExecutions({ flow: alias })).find((s) => s.displayName === group);
    await api.updateExecution({ flow: alias }, { ...item, requirement: 'REQUIRED' });
  }
  const key = await execution(
    admin,
    group,
    passwordless,
    choice ? 'ALTERNATIVE' : 'REQUIRED',
    reference('passkey'),
  );
  const info = (await api.getExecutions({ flow: group })).find((s) => s.id === key);
  assert.equal(info.displayName, 'WebAuthn Passwordless Authenticator');
  assert.equal(info.configurable, false);
  assert.deepEqual(info.requirementChoices, ['REQUIRED', 'ALTERNATIVE', 'DISABLED']);
  const pwd = choice
    ? await execution(admin, group, 'auth-password-form', 'ALTERNATIVE', reference('pwd'))
    : undefined;
  if (otp) await execution(admin, alias, 'auth-otp-form', 'REQUIRED', reference('otp'));
  return { alias, id, key, pwd, group };
}

export async function primaryChecks({ admin, realm, id, clientId, page, authorize, password, stored }) {
  const [client] = await admin.clients.find({ clientId });
  await admin.clients.addProtocolMapper({ id: client.id }, methodMapper);
  const activate = async (flow) =>
    admin.realms.update(
      { realm },
      {
        ...(await admin.realms.findOne({ realm })),
        browserFlow: flow.alias,
        webAuthnPolicyPasswordlessPasskeysEnabled: false,
      },
    );
  const key = page.locator('#authenticateWebAuthnButton'),
    username = page.locator('#username'),
    secret = page.locator('#password'),
    next = page.locator('#kc-login');
  const fresh = async (identify = false) => {
    await page.context().clearCookies();
    const finish = await authorize();
    if (identify) {
      assert.equal((await admin.realms.findOne({ realm })).webAuthnPolicyPasswordlessPasskeysEnabled, false);
      assert.equal(await key.count(), 0);
      assert.equal(await secret.count(), 0);
      await username.fill('alice');
      await next.click();
    }
    return finish;
  };
  const withKey = async (finish, expected = ['user', 'passkey']) => {
    await key.waitFor();
    assert.equal(await username.count(), 0);
    assert.equal(await secret.count(), 0);
    await key.click();
    const result = await finish();
    assert.deepEqual(result.claims().amr, expected);
  };
  for (const identify of [false, true]) {
    const flow = await keyFlow(admin, identify ? 'Account and passkey' : 'Passkey only', { identify });
    await activate(flow);
    await withKey(await fresh(identify), identify ? ['user', 'passkey'] : ['passkey']);
  }
  const choices = await keyFlow(admin, 'Choose a credential', { identify: true, choice: true });
  await activate(choices);
  const select = async (id) => {
    await page.locator('#try-another-way').click();
    const opts = page.locator('#kc-select-credential-form [name=authenticationExecution]');
    await opts.first().waitFor({ state: 'attached' });
    const order = await opts.evaluateAll((nodes) => nodes.map((n) => n.value));
    assert.equal(order[1], id);
    assert.deepEqual(new Set(order), new Set([choices.key, choices.pwd]));
    const index = order.indexOf(id);
    if (await opts.nth(index).isVisible()) await opts.nth(index).click();
    else await page.locator('li:has([name=authenticationExecution]) [role=button]').nth(index).click();
  };
  const first = await fresh(true);
  await key.waitFor();
  await select(choices.pwd);
  await secret.fill(password);
  await next.click();
  assert.deepEqual((await first()).claims().amr, ['user', 'pwd']);
  const pwd = (await admin.users.getCredentials({ id })).find((c) => c.type === 'password');
  await admin.users.moveCredentialPositionUp({ id, credentialId: pwd.id });
  const second = await fresh(true);
  await secret.waitFor();
  await select(choices.key);
  await withKey(second);
  await admin.users.moveCredentialPositionUp({ id, credentialId: stored.id });
  const stacked = 'Password then passkey';
  await admin.authenticationManagement.createFlow({
    alias: stacked,
    providerId: 'basic-flow',
    topLevel: true,
    builtIn: false,
  });
  for (const [provider, method] of [
    ['auth-username-password-form', 'pwd'],
    [passwordless, 'passkey'],
  ])
    await execution(admin, stacked, provider, 'REQUIRED', {
      'default.reference.value': method,
      'default.reference.maxAge': '3600',
    });
  await activate({ alias: stacked });
  const both = await fresh();
  await username.fill('alice');
  await secret.fill(password);
  await next.click();
  await withKey(both, ['pwd', 'passkey']);
  console.log('The required password and passkey both completed.');
  const strong = await keyFlow(admin, 'Passkey and OTP', { otp: true });
  await activate(strong);
  await admin.realms.update(
    { realm },
    {
      ...(await admin.realms.findOne({ realm })),
      otpPolicyType: 'hotp',
      otpPolicyInitialCounter: 0,
      otpPolicyDigits: 6,
      otpPolicyAlgorithm: 'HmacSHA1',
      otpPolicyLookAheadWindow: 1,
    },
  );
  await admin.users.deleteCredential({ id, credentialId: pwd.id });
  const enroll = await fresh();
  await key.click();
  await page.locator('#mode-manual,#kc-totp-secret-key').first().waitFor({ state: 'attached' });
  if (await page.locator('#mode-manual').count()) await page.locator('#mode-manual').click();
  const seed = (await page.locator('#kc-totp-secret-key').textContent()).replace(/\s+/g, '');
  const phone = new HOTP({ secret: seed, counter: 0 });
  const submitOtp = async (finish) => {
    await page.locator('#totp,#otp').first().fill(phone.generate());
    await page.locator('form:has(#totp,#otp) [type=submit]').first().click();
    return (await finish()).claims().amr;
  };
  await page.locator('#userLabel').fill('Phone');
  assert.deepEqual(await submitOtp(enroll), ['passkey']);
  const verify = await fresh();
  await key.click();
  assert.deepEqual(await submitOtp(verify), ['passkey', 'otp']);
  const otp = (await admin.users.getCredentials({ id })).find((c) => c.type === 'otp');
  await admin.users.deleteCredential({ id, credentialId: otp.id });
  await admin.users.resetPassword({
    id,
    credential: { type: 'password', value: password, temporary: false },
  });
  console.log('An account with no password enrolled and verified a required OTP after passkey sign-in.');
  await admin.realms.update(
    { realm },
    {
      ...(await admin.realms.findOne({ realm })),
      browserFlow: 'browser',
      webAuthnPolicyPasswordlessPasskeysEnabled: true,
    },
  );
  console.log('Dedicated passkeys, username selection, credential order and switching passed.');
}

export async function nonResidentCheck({ admin, realm, page, authorize, password }) {
  const update = async (settings) =>
    admin.realms.update({ realm }, { ...(await admin.realms.findOne({ realm })), ...settings });
  await update({
    browserFlow: 'browser',
    webAuthnPolicyPasswordlessPasskeysEnabled: false,
    webAuthnPolicyPasswordlessRequireResidentKey: 'No',
    webAuthnPolicyPasswordlessResidentKey: 'discouraged',
  });
  await page.context().clearCookies();
  const enroll = await authorize('webauthn-register-passwordless');
  await page.locator('#username').fill('alice');
  await page.locator('#password').fill(password);
  await page.locator('#kc-login').click();
  await page.locator('#registerWebAuthn').waitFor();
  if (await page.locator('#userLabel').isVisible()) await page.locator('#userLabel').fill('Laptop');
  await page.locator('#registerWebAuthn').click();
  await enroll();
  await update({ browserFlow: 'Account and passkey' });
  await page.context().clearCookies();
  const finish = await authorize();
  await page.locator('#username').fill('alice');
  await page.locator('#kc-login').click();
  await page.locator('#authenticateWebAuthnButton').click();
  assert.deepEqual((await finish()).claims().amr, ['user', 'passkey']);
  console.log('Username-first WebAuthn accepted a non-discoverable credential.');
}
