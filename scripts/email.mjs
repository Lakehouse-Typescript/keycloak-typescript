import { verifyInvitations } from './invitations.mjs';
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
const realm = 'email-' + randomUUID(),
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
  const { id, password } = await tenant(admin, realm);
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
  const email = 'pat@example.org';
  const signup = await begin();
  await page.locator('#kc-registration a').click();
  await page.locator('#username').fill('pat');
  await page.locator('#email').fill(email);
  await page.locator('#firstName').fill('Pat');
  await page.locator('#lastName').fill('Example');
  assert.equal(await page.locator('#password').count(), 0);
  await page.locator('#kc-register-form [type=submit]').click();
  const [pat] = await admin.users.find({ username: 'pat', exact: true });
  assert.equal(pat.emailVerified, false);
  assert.ok(!(await admin.users.getCredentials({ id: pat.id })).some((c) => c.type === 'password'));
  await open(email);
  await enter(randomUUID());
  assert.equal(await signup(email), pat.id);
  console.log('Verified email before password enrollment and completed PKCE registration');
  await admin.users.update({ id }, { emailVerified: false });
  const verify = await begin();
  await login('alice', password);
  await open('alice@example.org');
  assert.equal(await verify('alice@example.org'), id);
  console.log('Verified the address of an existing user and resumed login');
  const reset = await begin();
  await page.locator('a[href*="reset-credentials"]').first().click();
  await page.locator('#username').fill('alice@example.org');
  await page.locator('#kc-reset-password-form [type=submit], #kc-reset-password-form button').last().click();
  await open('alice@example.org');
  const replacement = randomUUID();
  await enter(replacement);
  assert.equal(await reset('alice@example.org'), id);
  const after = await begin();
  await login('alice', replacement);
  assert.equal(await after('alice@example.org'), id);
  console.log('Password recovery and a fresh login with the replacement password passed');
  await page.context().clearCookies();
  await admin.users.update({ id }, { emailVerified: false });
  await admin.users.sendVerifyEmail({ id, clientId, redirectUri: redirect_uri });
  await open('alice@example.org');
  assert.equal((await admin.users.findOne({ id })).emailVerified, true);
  await page.context().clearCookies();
  await admin.users.executeActionsEmail({
    id,
    clientId,
    redirectUri: redirect_uri,
    actions: ['UPDATE_PASSWORD'],
  });
  await open('alice@example.org');
  const changed = randomUUID();
  await enter(changed);
  await page.locator('a[href="' + redirect_uri + '"]').waitFor();
  const check = await begin();
  await login('alice', changed);
  assert.equal(await check('alice@example.org'), id);
  console.log('Administrator verification link, password action and return URL passed');
  const api = admin.authenticationManagement;
  const alias = 'UPDATE_EMAIL',
    action = await api.getRequiredActionForAlias({ alias });
  assert.equal(action.enabled, false);
  await api.updateRequiredAction({ alias }, { ...action, enabled: true });
  if (useConsole) {
    await page.goto(issuer + '/account/');
    await page.locator('#update-email-btn').click();
    console.log('Account console opened the email update action');
  } else {
    await begin(alias);
    await login('alice', changed);
  }
  const address = 'new-address@example.org';
  await page.locator('#kc-update-email-form #email').fill(address);
  await page.locator('#kc-update-email-form #kc-submit').click();
  assert.equal((await admin.users.findOne({ id })).email, 'alice@example.org');
  await open(address);
  const updated = await admin.users.findOne({ id });
  assert.equal(updated.email, address);
  assert.equal(updated.emailVerified, true);
  const newAddress = await begin();
  await login(address, changed);
  assert.equal(await newAddress(address), id);
  console.log(
    'Email change kept the old address until confirmation and enabled sign-in with the new address',
  );
  await verifyInvitations({
    page,
    admin,
    realm,
    issuer,
    mail,
    id,
    address,
    redirect_uri,
    publicClient: local && { clientId, resume: () => begin(undefined, true) },
  });
} catch (error) {
  if (page)
    console.error(
      'Screen:',
      (await page.locator('body').innerText()).replace(/https?:\S+/g, '[link]').slice(0, 280),
    );
  console.error(
    error.name,
    error.message.split('\n')[0].replace(/https?:\S+/g, '[link]'),
    error.stack?.split('\n').find((line) => /invitations.mjs:|email.mjs:/.test(line)),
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
