import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { createServer as httpServer } from 'node:http';
import { chromium } from 'playwright-core';
import * as oidc from 'openid-client';
import { fixture, masterAdmin } from '../test/fixture.mjs';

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
const realm = 'locale-' + randomUUID(),
  clientId = 'portal',
  redirectUri = 'http://127.0.0.1:' + callback.address().port + '/done';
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
      ...(process.env.KC_CONSOLE_DIR ? { consoleDirectory: process.env.KC_CONSOLE_DIR } : {}),
      hostname: 'http://localhost:' + port,
      ...(type ? { storage: { type, url } } : {}),
    });
    admin = app.admin;
    admin.setConfig({ baseUrl: 'http://localhost:' + port });
  }
  const issuer = admin.baseUrl + '/realms/' + realm;
  await admin.realms.create({
    realm,
    enabled: true,
    registrationAllowed: true,
    internationalizationEnabled: true,
    supportedLocales: ['en', 'de', 'fr', 'de-AT'],
    defaultLocale: 'en',
    eventsEnabled: true,
  });
  created = true;
  admin.setConfig({ realmName: realm });
  await admin.clients.create({ clientId, publicClient: true, redirectUris: [redirectUri] });
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  page = await browser.newPage({ locale: 'en-US' });
  page.setDefaultTimeout(18000);

  const redirect_uri = redirectUri;
  const config = await oidc.discovery(
    new URL(issuer),
    clientId,
    { token_endpoint_auth_method: 'none' },
    oidc.None(),
    { execute: [oidc.allowInsecureRequests] },
  );
  const begin = async (hints = {}) => {
    const state = oidc.randomState(),
      verifier = oidc.randomPKCECodeVerifier();
    const url = oidc.buildAuthorizationUrl(config, {
      redirect_uri,
      scope: 'openid email profile',
      ...hints,
      state,
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
    });
    await page.goto(url.href);
    return async (userId = ref.id) => {
      await page.waitForURL(redirect_uri + '*');
      const result = await oidc.authorizationCodeGrant(config, new URL(page.url()), {
        pkceCodeVerifier: verifier,
        expectedState: state,
      });
      assert.equal(result.claims().sub, userId);
      return result.claims().locale;
    };
  };

  const username = 'pat',
    password = randomUUID();
  const api = admin.authenticationManagement,
    alias = 'update_user_locale';
  const action = await api.getRequiredActionForAlias({ alias });
  assert.deepEqual(
    [action.name, action.enabled, action.defaultAction, action.priority],
    ['Update User Locale', true, false, 1000],
  );
  const ref = await admin.users.create({
    username,
    email: 'pat@example.org',
    firstName: 'Pat',
    lastName: 'Example',
    enabled: true,
    credentials: [{ type: 'password', value: password, temporary: false }],
  });
  const read = () => admin.users.findOne(ref);
  const saved = async () => (await read()).attributes?.locale?.[0];
  const cookies = async () =>
    (await page.context().cookies(issuer + '/')).find((c) => c.name === 'KEYCLOAK_LOCALE');
  const lang = () => page.locator('html').getAttribute('lang');
  const login = async (finish) => {
    await page.locator('#username').fill(username);
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    return finish();
  };
  const choose = async (value) => {
    const select = page.locator('#login-select-toggle');
    const target = await select
      .locator('option')
      .evaluateAll(
        (options, tag) =>
          options.find((o) => new URL(o.value, document.baseURI).searchParams.get('kc_locale') === tag)
            ?.value,
        value,
      );
    assert.ok(target, 'Missing language option ' + value);
    await Promise.all([page.waitForURL(new URL(target, page.url()).href), select.selectOption(target)]);
    await page.locator('html[lang="' + value + '"]').waitFor();
  };
  for (const [selectedLocale, key, value] of [
    ['de', 'doLogIn', 'Anmelden'],
    ['fr', 'termsTitle', 'Consignes'],
    ['de', 'termsTitle', 'Vereinbarung'],
  ])
    await admin.realms.addLocalization({ realm, selectedLocale, key }, value);
  const hinted = await begin({ ui_locales: 'xx fr de' });
  assert.equal(await lang(), 'fr');
  assert.equal(await login(hinted), undefined);
  assert.equal(await saved(), undefined);
  assert.equal(await cookies(), undefined);
  console.log('An application hint chose the login language for one request.');
  await page.context().clearCookies();
  const selected = await begin({ ui_locales: 'fr' });
  await choose('de');
  assert.equal(await saved(), undefined);
  if (REFERENCE_URL || process.env.KC_CONSOLE_DIR)
    assert.equal((await page.locator('label[for=password]').innerText()).trim(), 'Passwort');
  const choice = await cookies();
  assert.equal(choice?.value, 'de');
  assert.equal(choice.httpOnly, true);
  assert.equal(choice.path, '/realms/' + realm + '/');
  assert.equal(choice.expires, -1);
  assert.equal(choice.sameSite, 'None');
  assert.equal(choice.secure, true);
  assert.equal(await login(selected), 'de');
  assert.equal(await saved(), 'de');
  console.log('An explicit selection reached the profile and ID token after authentication.');
  const silent = await begin({ prompt: 'none', kc_locale: 'fr' });
  assert.deepEqual([await silent(), await saved(), (await cookies())?.value], ['de', 'de', 'de']);
  const profileEvents = (await admin.realms.findEvents({ realm })).filter(
    (e) => e.type === 'UPDATE_PROFILE' && e.userId === ref.id,
  );
  assert.deepEqual(
    profileEvents.map((e) => [e.details?.previous_locale, e.details?.updated_locale]),
    [[undefined, 'de']],
  );
  await page.context().clearCookies();
  const terms = 'TERMS_AND_CONDITIONS';
  const required = await api.getRequiredActionForAlias({ alias: terms });
  await api.updateRequiredAction({ alias: terms }, { ...required, enabled: true });
  await admin.users.update(ref, { requiredActions: [terms] });
  const challenge = await begin({ ui_locales: 'fr' });
  assert.equal(await lang(), 'fr');
  await login(async () => page.locator('#kc-accept').waitFor());
  assert.deepEqual([await lang(), (await cookies())?.value], ['de', 'de']);
  assert.equal((await page.locator('h1').innerText()).trim(), 'Vereinbarung');
  await choose('fr');
  assert.deepEqual([await saved(), (await cookies())?.value], ['fr', 'fr']);
  assert.equal((await page.locator('h1').innerText()).trim(), 'Consignes');
  await page.locator('#kc-accept').click();
  assert.deepEqual([await challenge(), await saved()], ['fr', 'fr']);
  console.log(
    'The saved language took priority after authentication. A change on the terms form updated the profile.',
  );
  await page.context().clearCookies();
  const explicit = await begin({ kc_locale: 'fr', ui_locales: 'de' });
  assert.deepEqual([await lang(), await login(explicit), await saved()], ['de', 'fr', 'fr']);
  await page.context().clearCookies();
  await api.updateRequiredAction({ alias }, { ...action, enabled: false });
  const disabled = await begin({ kc_locale: 'de' });
  await choose('de-AT');
  assert.deepEqual(
    [await lang(), await login(disabled), await saved(), (await cookies())?.value],
    ['de-AT', 'fr', 'fr', 'de-AT'],
  );
  await page.context().clearCookies();
  await api.updateRequiredAction({ alias }, action);
  const revised = await begin({ ui_locales: 'fr' });
  await choose('de-AT');
  assert.deepEqual(
    [await lang(), (await page.locator('#kc-login').innerText()).trim(), await login(revised), await saved()],
    ['de-AT', 'Anmelden', 'de-AT', 'de-AT'],
  );
  const changes = (await admin.realms.findEvents({ realm }))
    .filter((e) => e.type === 'UPDATE_PROFILE' && e.userId === ref.id)
    .map((e) => [e.details?.previous_locale, e.details?.updated_locale]);
  assert.deepEqual(changes, [
    ['fr', 'de-AT'],
    ['de', 'fr'],
    [undefined, 'de'],
  ]);
  console.log(
    'Disabled synchronization kept the choice in the browser. Regional fallback and profile events matched.',
  );
  const info = await admin.users.findOne({ ...ref, userProfileMetadata: true });
  const field = info.userProfileMetadata?.attributes?.find((a) => a.name === 'locale');
  assert.deepEqual(field, {
    name: 'locale',
    displayName: 'locale',
    required: false,
    readOnly: false,
    validators: {},
    multivalued: false,
  });
  assert.equal((await admin.users.getUnmanagedAttributes(ref)).locale, undefined);
  await admin.users.update(ref, { ...(await read()), attributes: { locale: ['de'] } });
  assert.equal(await saved(), 'de');
  await page.context().clearCookies();
  await admin.users.update(ref, { requiredActions: [alias] });
  const direct = await begin({ ui_locales: 'fr' });
  assert.equal(await login(direct), 'de');
  assert.deepEqual((await read()).requiredActions, []);
  console.log('Profile metadata, administrator edits and explicit action assignment passed.');
  await page.context().clearCookies();
  const registration = await begin({ prompt: 'create', kc_locale: 'fr' });
  assert.deepEqual([await lang(), (await cookies())?.value], ['fr', 'fr']);
  await choose('de');
  const data = {
    username: 'sam',
    firstName: 'Sam',
    lastName: 'Example',
    email: 'sam@example.org',
    password,
    'password-confirm': password,
  };
  for (const [id, value] of Object.entries(data)) await page.locator('#' + id).fill(value);
  await page.locator('#kc-register-form [type=submit]').click();
  await page.waitForURL(redirectUri + '*');
  const [sam] = await admin.users.find({ username: 'sam', exact: true });
  assert.deepEqual([sam.attributes?.locale?.[0], await registration(sam.id)], ['de', 'de']);
  const logout = issuer + '/protocol/openid-connect/logout?client_id=' + clientId;
  await page.goto(logout);
  assert.equal(await lang(), 'de');
  await choose('fr');
  assert.deepEqual(
    [
      await lang(),
      (await cookies())?.value,
      (await admin.users.findOne({ id: sam.id })).attributes?.locale?.[0],
    ],
    ['fr', 'fr', 'de'],
  );
  console.log(
    'Registration saved the chosen locale. Switching during logout only changed the browser preference.',
  );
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
    error.stack?.split('\n').find((line) => line.includes('locale.mjs:')),
  );
  process.exitCode = 1;
} finally {
  callback.close();
  await browser?.close();
  try {
    if (created) await admin.realms.del({ realm });
  } finally {
    await app?.server.close();
  }
}
