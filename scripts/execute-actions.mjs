import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { chromium } from 'playwright-core';
import { TOTP } from 'otpauth';
import { fixture, masterAdmin } from '../test/fixture.mjs';
import { concurrentEnrollment } from '../test/execute-actions-contract.mjs';
import { submit } from '../test/forms.mjs';
import { inbox } from '../test/inbox.mjs';

const {
  REFERENCE_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
} = process.env;
if (REFERENCE_URL && new URL(REFERENCE_URL).hostname !== 'localhost')
  throw Error('Use a dedicated localhost reference server');
if (
  !REFERENCE_URL &&
  (type || url) &&
  (!['postgres', 'mysql'].includes(type) || !url || !new URL(url).pathname.endsWith('_test'))
)
  throw Error('Use a dedicated test database');
const realm = 'actions-' + randomUUID(),
  clientId = 'portal',
  redirectUri = 'https://portal.example.org/done';
const mail = await inbox();
let app,
  admin,
  browser,
  page,
  created = false;
try {
  if (REFERENCE_URL) admin = await masterAdmin(REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD);
  else {
    const listener = createServer().listen(0, '127.0.0.1');
    await once(listener, 'listening');
    const port = listener.address().port;
    await new Promise((resolve) => listener.close(resolve));
    app = await fixture(null, {
      port,
      hostname: 'http://localhost:' + port,
      ...(type ? { storage: { type, url } } : {}),
    });
    admin = app.admin;
    admin.setConfig({ baseUrl: 'http://localhost:' + port });
  }
  const issuer = admin.baseUrl + '/realms/' + realm;
  await admin.realms.create({ realm, enabled: true, smtpServer: mail.smtpServer });
  created = true;
  admin.setConfig({ realmName: realm });
  await admin.clients.create({ clientId, publicClient: true, redirectUris: [redirectUri] });
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  page = await browser.newPage();
  page.setDefaultTimeout(18000);
  const start = async (username, actions) => {
    const email = username + '@example.org';
    const ref = await admin.users.create({
      username,
      firstName: 'Test',
      lastName: 'User',
      enabled: true,
      email,
    });
    await admin.users.executeActionsEmail({ ...ref, actions, clientId, redirectUri });
    await page.context().clearCookies();
    await page.goto(await mail.link(email, issuer));
    assert.equal((await admin.users.findOne(ref)).emailVerified, false);
    await page
      .locator('#kc-info-message a[href*="action-token"], #kc-verify-email-form button')
      .first()
      .click();
    return ref;
  };
  const complete = async (ref) => {
    await page.locator('a[href="' + redirectUri + '"]').waitFor();
    assert.equal((await admin.users.listSessions(ref)).length, 0);
    return admin.users.findOne(ref);
  };
  const password = async () => {
    const replacement = randomUUID();
    await page.locator('#password-new').fill(replacement);
    await page.locator('#password-confirm').fill(replacement);
    await page
      .locator('#kc-passwd-update-form [type=submit], #kc-passwd-update-form #kc-submit')
      .first()
      .click();
  };
  const basic = await start('basic', ['UPDATE_PASSWORD']);
  await password();
  assert.equal((await complete(basic)).emailVerified, false);
  console.log('A password-only email preserved the unverified address and created no session.');
  const mixed = await start('mixed', [
    'CONFIGURE_RECOVERY_AUTHN_CODES',
    'UPDATE_PASSWORD',
    'VERIFY_EMAIL',
    'CONFIGURE_TOTP',
    'UPDATE_PROFILE',
  ]);
  await page.locator('#firstName').fill('Updated');
  await page.locator('form:has(#firstName) [type=submit]').first().click();
  await page.locator('#mode-manual,#kc-totp-secret-key').first().waitFor({ state: 'attached' });
  if (await page.locator('#mode-manual').count()) await page.locator('#mode-manual').click();
  const secret = (await page.locator('#kc-totp-secret-key').textContent()).replace(/\s+/g, '');
  await page.locator('#userLabel').fill('Phone');
  await page.locator('#totp,#otp').first().fill(new TOTP({ secret }).generate());
  await page.locator('#saveTOTPBtn, form:has(#totp,#otp) [type=submit]').first().click();
  await password();
  await page.locator('#kcRecoveryCodesConfirmationCheck').check();
  await page.locator('#saveRecoveryAuthnCodesBtn').click();
  const result = await complete(mixed);
  assert.equal(result.emailVerified, true);
  assert.equal(result.firstName, 'Updated');
  const kinds = async (ref) => (await admin.users.getCredentials(ref)).map((c) => c.type).sort();
  assert.deepEqual(await kinds(mixed), ['otp', 'password', 'recovery-authn-codes']);
  console.log(
    'An email completed profile, verification, OTP, password and recovery code actions in realm order.',
  );
  const valid = await start('valid', ['VERIFY_PROFILE']);
  await complete(valid);
  const api = admin.authenticationManagement;
  const alias = 'UPDATE_EMAIL';
  const update = await api.getRequiredActionForAlias({ alias });
  await api.updateRequiredAction({ alias }, { ...update, enabled: true });
  await api.updateRequiredActionConfig({ alias }, { config: { verifyEmail: 'true' } });
  const change = await start('change', ['UPDATE_EMAIL']);
  const address = 'updated@example.org';
  await page.locator('#kc-update-email-form #email').fill(address);
  await page.locator('#kc-update-email-form #kc-submit').click();
  assert.equal((await admin.users.findOne(change)).email, 'change@example.org');
  await page.goto(await mail.link(address, issuer));
  const approve = page.locator('#kc-info-message a[href*="action-token"], #kc-verify-email-form button');
  if (await approve.count()) await approve.first().click();
  const changed = await admin.users.findOne(change);
  assert.equal(changed.email, address);
  assert.equal(changed.emailVerified, true);
  assert.equal((await admin.users.listSessions(change)).length, 0);
  console.log('Profile verification skipped a valid profile and a new mailbox confirmed an address update.');
  const session = await page.context().newCDPSession(page);
  await session.send('WebAuthn.enable', { enableUI: false });
  await session.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ctap2Version: 'ctap2_1',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  page.on('dialog', (d) => d.accept('Laptop'));
  for (const [action, kind] of [
    ['webauthn-register', 'webauthn'],
    ['webauthn-register-passwordless', 'webauthn-passwordless'],
  ]) {
    const ref = await start(kind, [action]);
    await page.locator('#registerWebAuthn').waitFor();
    if (await page.locator('#userLabel:visible').count()) await page.locator('#userLabel').fill('Laptop');
    await page.locator('#registerWebAuthn').click();
    await complete(ref);
    assert.deepEqual(await kinds(ref), [kind]);
  }
  console.log('Security key and passkey enrollment from email passed.');
  if (app && type) {
    const email = 'replicas@example.org';
    const { id } = await admin.users.create({ username: 'replicas', email, enabled: true });
    await admin.users.executeActionsEmail({
      id,
      clientId,
      redirectUri,
      actions: ['CONFIGURE_TOTP', 'UPDATE_PASSWORD'],
    });
    const edit = await submit(await fetch(await mail.link(email, issuer)), {});
    await concurrentEnrollment(admin, id, admin.baseUrl, { type, url }, edit);
    console.log('Two servers shared one enrollment and a restart preserved the password step.');
  }
} catch (error) {
  if (page)
    console.error(
      'Visible forms',
      await page
        .locator('form,button,input:not([type=hidden])')
        .evaluateAll((nodes) => nodes.map((n) => n.id || n.name).filter(Boolean)),
    );
  console.error(
    error.name,
    error.message.split('\n')[0].replace(/https?:\S+/g, '[link]'),
    error.stack?.split('\n').find((line) => line.includes('execute-actions.mjs:')),
  );
  process.exitCode = 1;
} finally {
  await browser?.close();
  await mail.close();
  try {
    if (created) await admin.realms.del({ realm });
  } finally {
    await app?.server.close();
  }
}
