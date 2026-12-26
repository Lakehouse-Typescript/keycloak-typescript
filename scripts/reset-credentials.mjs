import { TOTP } from 'otpauth';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { chromium } from 'playwright-core';
import * as oidc from 'openid-client';
import Admin from '@keycloak/keycloak-admin-client';
import { authenticateMaster, fixture, tenant } from '../test/fixture.mjs';
import { inbox } from '../test/inbox.mjs';

const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
const { TEST_DB_TYPE: type, TEST_DB_URL: url, TEST_ADMIN_PASSWORD } = process.env;
const sql = !REFERENCE_URL && !!type;
if (
  sql &&
  (!['postgres', 'mysql'].includes(type) ||
    !url ||
    !new URL(url).pathname.endsWith('_test') ||
    !TEST_ADMIN_PASSWORD)
)
  throw Error('Use a dedicated SQL test database and test administrator');
const useConsole = !REFERENCE_URL && process.argv.includes('--consoles');
const local = REFERENCE_URL
  ? null
  : await fixture(null, {
      ...(useConsole ? { consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles' } : {}),
      ...(sql
        ? {
            storage: { type, url },
            bootstrapAdmin: { username: 'local-check', password: TEST_ADMIN_PASSWORD },
          }
        : {}),
    });
const baseUrl = local?.baseUrl ?? new URL(REFERENCE_URL).origin;
if (!['127.0.0.1', 'localhost', '[::1]'].includes(new URL(baseUrl).hostname))
  throw Error('Use a loopback server');
const admin = local?.admin ?? new Admin({ baseUrl, realmName: 'master' });
const realm = 'reset-' + randomUUID(),
  clientId = 'portal',
  issuer = baseUrl + '/realms/' + realm;
const callback = createServer((req, res) => res.end('Callback'));
const mail = await inbox();
let created = false,
  browser,
  page;
try {
  if (!local)
    await authenticateMaster(admin, {
      username: REFERENCE_USER,
      password: REFERENCE_PASSWORD,
      grantType: 'password',
      clientId: 'admin-cli',
    });
  const { id } = await tenant(admin, realm);
  created = true;
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  const redirect_uri = 'http://127.0.0.1:' + callback.address().port + '/callback';
  await admin.realms.update(
    { realm },
    { smtpServer: mail.smtpServer, verifyEmail: true, registrationAllowed: true, resetPasswordAllowed: true },
  );
  await admin.clients.create({ clientId, publicClient: true, redirectUris: [redirect_uri] });
  const config = await oidc.discovery(
    new URL(issuer),
    clientId,
    { token_endpoint_auth_method: 'none' },
    oidc.None(),
    { execute: [oidc.allowInsecureRequests] },
  );
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  page = await browser.newPage();
  page.setDefaultTimeout(15000);
  const begin = async (action, useSSO = false) => {
    if (!useSSO) await page.context().clearCookies();
    const state = oidc.randomState(),
      verifier = oidc.randomPKCECodeVerifier();
    const url = oidc.buildAuthorizationUrl(config, {
      redirect_uri,
      scope: 'openid email',
      ...(action ? { kc_action: action } : {}),
      ...(useSSO ? { prompt: 'none' } : {}),
      state,
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
    });
    await page.goto(url.href);
    return async (email) => {
      await page.waitForURL(redirect_uri + '*');
      const result = await oidc.authorizationCodeGrant(config, new URL(page.url()), {
        pkceCodeVerifier: verifier,
        expectedState: state,
      });
      assert.equal(result.claims().email_verified, true);
      assert.equal(result.claims().email, email);
      return result.claims().sub;
    };
  };
  const open = async (email) => {
    const url = await mail.link(email, issuer);
    await page.goto(url);
    const confirm = page.locator('#kc-info-message a[href*="action-token"], #kc-verify-email-form button');
    if (await confirm.count()) await confirm.first().click();
  };
  const enter = async (value) => {
    await page.locator('#password-new').fill(value);
    await page.locator('#password-confirm').fill(value);
    await page
      .locator('#kc-passwd-update-form [type=submit], #kc-passwd-update-form #kc-submit')
      .first()
      .click();
  };
  const login = async (user, value) => {
    await page.locator('#username').fill(user);
    await page.locator('#password').fill(value);
    await page.locator('#kc-login').click();
  };

  const api = admin.authenticationManagement;
  const email = 'alice@example.org';
  const normal = 'reset credentials';
  const realmData = await admin.realms.findOne({ realm });
  assert.equal(realmData.resetCredentialsFlow, normal);
  const items = await api.getExecutions({ flow: normal });
  const mandatory = ['REQUIRED'],
    common = ['REQUIRED', 'ALTERNATIVE', 'DISABLED'];
  assert.deepEqual(
    items.map((e) => [
      e.providerId || e.displayName,
      e.requirement,
      e.requirementChoices,
      e.priority,
      e.level,
      e.configurable,
    ]),
    [
      ['reset-credentials-choose-user', 'REQUIRED', mandatory, 10, 0, false],
      ['reset-credential-email', 'REQUIRED', mandatory, 20, 0, true],
      ['reset-password', 'REQUIRED', common, 30, 0, false],
      ['Reset - Conditional OTP', 'CONDITIONAL', [...common, 'CONDITIONAL'], 40, 0, false],
      ['conditional-user-configured', 'REQUIRED', ['REQUIRED', 'DISABLED'], 10, 1, false],
      ['reset-otp', 'REQUIRED', common, 20, 1, true],
    ],
  );
  for (const [providerId, expected] of [
    [
      'reset-credential-email',
      [
        ['force-login', 'List', 'only-federated', ['true', 'false', 'only-federated']],
        ['emailResendCooldownSeconds', 'Integer', 30, undefined],
      ],
    ],
    [
      'reset-otp',
      [['action_on_otp_reset_flag', 'List', 'Remove none', ['Remove none', 'Remove one', 'Remove all']]],
    ],
  ]) {
    const description = await api.getConfigDescription({ providerId });
    assert.deepEqual(
      description.properties.map((p) => [p.name, p.type, p.defaultValue, p.options]),
      expected,
    );
  }
  const devices = async () => (await admin.users.getCredentials({ id })).filter((c) => c.type === 'otp');
  const enroll = async (label) => {
    await page.locator('#mode-manual,#kc-totp-secret-key').first().waitFor({ state: 'attached' });
    if (await page.locator('#mode-manual').count()) await page.locator('#mode-manual').click();
    const seed = (await page.locator('#kc-totp-secret-key').textContent()).replace(/\s+/g, '');
    await page.locator('#userLabel').fill(label);
    const device = new TOTP({ secret: seed });
    await page.locator('#totp,#otp').first().fill(device.generate());
    await page.locator('#saveTOTPBtn, form:has(#totp,#otp) [type=submit]').first().click();
    return device;
  };
  const flow = 'Restore account';
  await api.copyFlow({ flow: normal, newName: flow });
  const rows = await api.getExecutions({ flow });
  const find = (provider) => rows.find((r) => r.providerId === provider);
  let mailConfig, otpConfig;
  const set = async (id, alias, config, ref) => {
    if (!ref) return api.createConfig({ id, alias, config });
    await api.updateConfig({ id: ref.id, alias, config });
    return ref;
  };
  const configure = async (mode, force) => {
    mailConfig = await set(
      find('reset-credential-email').id,
      'Reset delivery',
      { 'force-login': force, emailResendCooldownSeconds: '0' },
      mailConfig,
    );
    otpConfig = await set(
      find('reset-otp').id,
      'Reset devices',
      { action_on_otp_reset_flag: mode },
      otpConfig,
    );
    await admin.realms.update({ realm }, { resetCredentialsFlow: flow });
  };
  const recover = async () => {
    const done = await begin();
    await page.locator('a[href*="reset-credentials"]').first().click();
    await page.locator('#username').fill(email);
    await page
      .locator('#kc-reset-password-form [type=submit], #kc-reset-password-form button')
      .last()
      .click();
    await open(email);
    return done;
  };
  const labels = async () => (await devices()).map((c) => c.userLabel).sort();
  const initial = randomUUID();
  const reset = await recover();
  await enter(initial);
  assert.equal(await reset(email), id);
  assert.deepEqual(await labels(), []);
  await admin.users.update({ id }, { requiredActions: ['CONFIGURE_TOTP'] });
  const first = await begin();
  await login('alice', initial);
  await enroll('Phone');
  assert.equal(await first(email), id);
  for (const [mode, force, label, expected] of [
    ['Remove none', 'false', 'Tablet', ['Phone', 'Tablet']],
    ['Remove one', 'false', 'Work', ['Tablet', 'Work']],
    ['Remove all', 'true', 'New', ['New']],
  ]) {
    await configure(mode, force);
    const done = await recover();
    if (mode === 'Remove one') {
      const choices = page.locator('input[name=selectedCredentialId]');
      assert.equal(await choices.count(), 2);
      const phone = (await devices()).find((c) => c.userLabel === 'Phone');
      await page.locator('input[value="' + phone.id + '"]').check({ force: true });
      await page.locator('#kc-otp-reset-form-submit').click();
    }
    await enroll(label);
    await enter(randomUUID());
    if (force === 'false') assert.equal(await done(email), id);
    else {
      assert.equal(await page.locator('#kc-info-message').count(), 1);
      assert.ok(!page.url().startsWith(redirect_uri));
    }
    assert.deepEqual(await labels(), expected);
  }
  console.log(
    'Recovery passed for password-only accounts, all three OTP modes, browser continuation and forced sign-in.',
  );
} catch (error) {
  if (page)
    console.error(
      'Visible controls',
      await page
        .locator('form,button,input:not([type=hidden])')
        .evaluateAll((ns) => ns.map((n) => n.id || n.name).slice(0, 20)),
    );
  console.error(
    error.name,
    error.message.split('\n')[0].replace(/https?:\S+/g, '[link]'),
    error.stack?.split('\n').find((l) => l.includes('reset-credentials.mjs')),
  );
  process.exitCode = 1;
} finally {
  await browser?.close();
  await mail.close();
  callback.close();
  try {
    if (created) await admin.realms.del({ realm });
  } finally {
    await local?.server.close();
  }
}
