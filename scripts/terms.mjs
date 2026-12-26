import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { createServer as httpServer } from 'node:http';
import { chromium } from 'playwright-core';
import * as oidc from 'openid-client';
import { fixture, masterAdmin } from '../test/fixture.mjs';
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
const callback = httpServer((_req, res) => res.end('Done')).listen(0, '127.0.0.1');
await once(callback, 'listening');
const realm = 'terms-' + randomUUID(),
  clientId = 'portal',
  redirectUri = 'http://127.0.0.1:' + callback.address().port + '/done';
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

  const redirect_uri = redirectUri;
  const config = await oidc.discovery(
    new URL(issuer),
    clientId,
    { token_endpoint_auth_method: 'none' },
    oidc.None(),
    { execute: [oidc.allowInsecureRequests] },
  );
  const begin = async (mode = 'fresh') => {
    if (mode === 'fresh') await page.context().clearCookies();
    const state = oidc.randomState(),
      verifier = oidc.randomPKCECodeVerifier();
    const url = oidc.buildAuthorizationUrl(config, {
      redirect_uri,
      scope: 'openid email',
      ...(mode === 'silent' ? { prompt: 'none' } : {}),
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
  const login = async (user, value) => {
    await page.locator('#username').fill(user);
    await page.locator('#password').fill(value);
    await page.locator('#kc-login').click();
  };

  const api = admin.authenticationManagement,
    alias = 'TERMS_AND_CONDITIONS';
  const action = await api.getRequiredActionForAlias({ alias });
  assert.deepEqual(
    [action.name, action.enabled, action.defaultAction, action.priority],
    ['Terms and Conditions', false, false, 20],
  );
  await admin.users.updateProfile({
    ...(await admin.users.getProfile()),
    unmanagedAttributePolicy: 'ADMIN_EDIT',
  });
  await admin.realms.addLocalization(
    { realm, selectedLocale: 'en', key: 'termsText' },
    '<p>Read our <strong>site terms</strong>.</p>',
  );
  const flow = 'Join';
  await api.copyFlow({ flow: 'registration', newName: flow });
  const checkbox = (await api.getExecutions({ flow })).find(
    (s) => s.providerId === 'registration-terms-and-conditions',
  );
  assert.equal(checkbox.requirement, 'DISABLED');
  await api.updateExecution({ flow }, { ...checkbox, requirement: 'REQUIRED' });
  await admin.realms.update({ realm }, { registrationAllowed: true, registrationFlow: flow });
  const password = randomUUID();
  const register = async (username) => {
    const finish = await begin();
    await page.locator('#kc-registration a').click();
    const email = username + '@example.org';
    for (const [key, value] of Object.entries({
      username,
      email,
      firstName: 'Pat',
      lastName: 'Example',
      password,
      'password-confirm': password,
    }))
      await page.locator('#' + key).fill(value);
    await page.locator('[name=termsAccepted]').check();
    await page.locator('#kc-register-form [type=submit]').click();
    return { id: await finish(email) };
  };
  const stamp = async (ref) => (await admin.users.findOne(ref)).attributes?.terms_and_conditions?.[0];
  const plain = await register('plain');
  assert.equal(await stamp(plain), undefined);
  await api.updateRequiredAction({ alias }, { ...action, enabled: true, defaultAction: true });
  const ref = await register('agreed');
  assert.match(await stamp(ref), /^\d{10}$/);
  console.log(
    'The registration checkbox recorded consent only when the action was enabled and avoided a second prompt.',
  );
  await admin.users.update(ref, { requiredActions: [alias] });
  await begin('silent');
  await page.waitForURL(redirectUri + '*');
  assert.equal(new URL(page.url()).searchParams.get('error'), 'interaction_required');
  await begin('interactive');
  await page.locator('#kc-accept').waitFor();
  assert.equal(await page.locator('#username').count(), 0);
  assert.equal(await page.locator('strong:text-is("site terms")').innerText(), 'site terms');
  const response = page.waitForResponse((r) => r.request().isNavigationRequest());
  await page.locator('#kc-decline').click();
  const status = (await response).status();
  if (status < 400 && status >= 300) await page.waitForURL(redirectUri + '*');
  const declined = new URL(page.url()).searchParams;
  assert.equal(declined.get('error'), 'access_denied');
  assert.equal(declined.get('error_description'), 'termsAndConditionsDeclined');
  assert.equal(declined.has('code'), false);
  assert.equal(await stamp(ref), undefined);
  assert.ok((await admin.users.findOne(ref)).requiredActions.includes(alias));
  const finish = await begin();
  await login('agreed', password);
  await page.locator('#kc-accept').click();
  assert.equal(await finish('agreed@example.org'), ref.id);
  assert.match(await stamp(ref), /^\d{10}$/);
  assert.ok(!(await admin.users.findOne(ref)).requiredActions.includes(alias));
  console.log('Declining removed the timestamp. Accepting on retry finished the code exchange.');
  await admin.users.executeActionsEmail({ ...plain, actions: [alias], clientId, redirectUri });
  await page.context().clearCookies();
  await open('plain@example.org');
  await page.locator('#kc-accept').click();
  await page.locator('a[href="' + redirectUri + '"]').waitFor();
  assert.match(await stamp(plain), /^\d{10}$/);
  console.log('An emailed terms request recorded acceptance.');
  await admin.users.update(ref, { requiredActions: [alias] });
  const signIn = await begin();
  await login('agreed', password);
  await page.locator('#kc-accept').click();
  assert.equal(await signIn('agreed@example.org'), ref.id);
  await admin.users.update(ref, { requiredActions: [alias] });
  const resume = await begin('interactive');
  await page.locator('#kc-accept').click();
  assert.equal(await resume('agreed@example.org'), ref.id);
  console.log(
    'An active session returned interaction_required for silent sign-in and resumed after acceptance.',
  );
  await api.updateRequiredAction({ alias }, { ...action, enabled: true, priority: 65 });
  await admin.users.update(ref, { requiredActions: [alias, 'UPDATE_PASSWORD'] });
  const afterPassword = await begin();
  await login('agreed', password);
  const replacement = randomUUID();
  await page.locator('#password-new').fill(replacement);
  await page.locator('#password-confirm').fill(replacement);
  await page
    .locator('#kc-passwd-update-form [type=submit], #kc-passwd-update-form #kc-submit')
    .first()
    .click();
  await page.locator('#kc-accept').click();
  assert.equal(await afterPassword('agreed@example.org'), ref.id);
  assert.deepEqual((await admin.users.findOne(ref)).requiredActions, []);
  console.log('Changing the priority scheduled acceptance after a mandatory password change.');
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
    error.stack?.split('\n').find((line) => line.includes('terms.mjs:')),
  );
  process.exitCode = 1;
} finally {
  callback.close();
  await browser?.close();
  await mail.close();
  try {
    if (created) await admin.realms.del({ realm });
  } finally {
    await app?.server.close();
  }
}
