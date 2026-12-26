import { observeSession } from './session-frame.mjs';
import { checkConsent } from './consent.mjs';
import { deviceClient, pendingDevice } from '../test/device.mjs';
import * as oidc from 'openid-client';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { once } from 'node:events';
import { chromium } from 'playwright-core';
import { strict as assert } from 'node:assert';
import { authenticateMaster, fixture, tenant } from '../test/fixture.mjs';
import Admin from '@keycloak/keycloak-admin-client';
import { randomUUID } from 'node:crypto';

const realm = 'web-' + randomUUID(),
  clientId = 'portal';
const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
const { TEST_DB_TYPE: type, TEST_DB_URL: url, TEST_ADMIN_PASSWORD } = process.env;
if (
  !REFERENCE_URL &&
  type &&
  (!['mysql', 'postgres'].includes(type) ||
    !url ||
    !new URL(url).pathname.endsWith('_test') ||
    !TEST_ADMIN_PASSWORD)
)
  throw Error('Use a dedicated test database');
const local = REFERENCE_URL
  ? null
  : await fixture(
      null,
      type
        ? {
            storage: { type, url },
            bootstrapAdmin: { username: 'local-check', password: TEST_ADMIN_PASSWORD },
          }
        : {},
    );
const baseUrl = local?.baseUrl ?? new URL(REFERENCE_URL).origin;
if (!['localhost', '127.0.0.1', '[::1]'].includes(new URL(baseUrl).hostname))
  throw Error('Use a loopback server');
const admin = local?.admin ?? new Admin({ baseUrl, realmName: 'master' });
if (!local)
  await authenticateMaster(admin, {
    username: REFERENCE_USER,
    password: REFERENCE_PASSWORD,
    grantType: 'password',
    clientId: 'admin-cli',
  });
const adapter = new URL(import.meta.resolve('keycloak-js'));
const files = new Map(
  await Promise.all(
    ['keycloak.js', 'deprecations.js'].map(async (file) => [
      '/' + file,
      await readFile(new URL(file, adapter)),
    ]),
  ),
);
const client = createServer((req, res) => {
  if (files.has(req.url)) {
    res.setHeader('Content-Type', 'application/javascript');
    res.end(files.get(req.url));
    return;
  }
  res.setHeader('Content-Type', 'text/html');
  if (req.url === '/silent-callback')
    return res.end('<!doctype html><script>parent.postMessage(location.href,location.origin)</script>');
  if (req.url === '/frame-test') return res.end('<!doctype html><title>Frame checks</title><body></body>');
  if (req.url.startsWith('/consent-callback?')) return res.end('<title>Consent callback</title>');
  res.end(`<!doctype html><html><title>Test client</title><body><main>Starting</main><script type="module">
  const app=document.querySelector("main");
  import Keycloak from '/keycloak.js';
  const kc=new Keycloak(${JSON.stringify({ url: baseUrl, realm, clientId })});
  try{
    const silentCheckSsoRedirectUri=location.pathname==='/silent'?location.origin+'/silent-callback':undefined;
    const ready=await kc.init({silentCheckSsoRedirectUri,onLoad:'check-sso',pkceMethod:'S256',checkLoginIframeInterval:1,messageReceiveTimeout:5000});
    if(!ready){
      app.innerHTML='<button>Log in</button><button id="signup">Register</button>';
      document.querySelector('#signup').onclick=()=>kc.register();
      document.querySelector('button').onclick=()=>kc.login();
    }else{
      document.body.dataset.session=kc.sessionId;
      kc.onAuthLogout=()=>{app.textContent='Signed out in another tab'};
      const info=await kc.loadUserInfo(), profile=await kc.loadUserProfile();
      const refreshed=await kc.updateToken(-1);
      app.textContent=[info.email,profile.username,refreshed].join(' ');
      const button=document.createElement('button');button.textContent='Log out';button.onclick=()=>kc.logout();
      app.append(button);
    }
  }catch(error){app.textContent='Failed '+error.message;console.error(error.message)}
  </script></body></html>`);
});
client.listen(0, '127.0.0.1');
await once(client, 'listening');
const origin = 'http://' + new URL(baseUrl).hostname + ':' + client.address().port;
let browser,
  created = false;
try {
  const { password, id } = await tenant(admin, realm);
  created = true;
  await admin.clients.create({
    clientId,
    publicClient: true,
    standardFlowEnabled: true,
    redirectUris: [origin + '/*'],
    webOrigins: [origin],
    attributes: { 'post.logout.redirect.uris': '+' },
  });
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  const sessionContext = await browser.newContext();
  const page = await sessionContext.newPage();
  page.setDefaultTimeout(10000);
  page.on('console', (m) => {
    if (m.type() === 'error') console.error(m.text().split('?')[0]);
  });
  await page.goto(origin);
  await page.getByRole('button', { name: 'Log in' }).click();
  await page.locator('#username').waitFor();
  for (const [width, height] of [
    [1280, 800],
    [375, 690],
  ]) {
    await page.setViewportSize({ width, height });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
  await page.locator('#username').fill('alice');
  await page.locator('#password').fill(password);
  await page.locator('#kc-login').click();
  await page.getByText('alice@example.org alice true', { exact: false }).waitFor();
  await page.reload();
  await page.getByText('alice@example.org alice true', { exact: false }).waitFor();
  const checkLogout = await observeSession(page, origin, baseUrl, realm, clientId);
  await page.getByRole('button', { name: 'Log out' }).click();
  await checkLogout();
  await page.getByRole('button', { name: 'Log in' }).waitFor();
  console.log('Browser sign-in, profile, userinfo, refresh, SSO and logout passed');
  await checkConsent(admin, baseUrl, realm, { id, password }, browser, origin + '/consent-callback');
  for (const byEmail of [false, true]) {
    await admin.realms.update({ realm }, { registrationAllowed: true, registrationEmailAsUsername: byEmail });
    const signup = await browser.newPage();
    signup.setDefaultTimeout(10000);
    await signup.goto(origin);
    const username = byEmail ? 'max@example.org' : 'bob',
      email = byEmail ? username : 'bob@example.org';
    if (byEmail) {
      await signup.locator('#signup').click();
    } else {
      await signup.getByRole('button', { name: 'Log in' }).click();
      await signup.locator('#kc-registration a').click();
    }
    await signup.locator('#kc-register-form').waitFor();
    if (!byEmail) await signup.locator('#username').fill(username);
    else assert.equal(await signup.locator('#username').count(), 0);
    await signup.locator('#email').fill(email);
    await signup.locator('#firstName').fill('Example');
    await signup.locator('#lastName').fill('User');
    const newPassword = randomUUID();
    await signup.locator('#password').fill(newPassword);
    await signup.locator('#password-confirm').fill(newPassword);
    await signup.locator('#kc-register-form [type=submit]').click();
    await signup.getByText(email + ' ' + username + ' true', { exact: false }).waitFor();
    const [account] = await admin.users.find({ username, exact: true });
    assert.equal(account.emailVerified, false);
    assert.equal(account.firstName, 'Example');
    await signup.close();
  }
  await admin.realms.update({ realm }, { registrationAllowed: false, registrationEmailAsUsername: false });
  console.log('Registration link, keycloak-js register, email usernames and new account refresh passed');
  const device = await deviceClient(admin, baseUrl + '/realms/' + realm);
  const request = await pendingDevice(device);
  const verifier = await browser.newPage();
  verifier.setDefaultTimeout(15000);
  await verifier.goto(request.verification_uri_complete);
  await verifier.locator('#username').fill('alice');
  await verifier.locator('#password').fill(password);
  await verifier.locator('#kc-login').click();
  await verifier.locator('[name=accept], button[name=decision][value=approve]').first().click();
  const authorized = await oidc.pollDeviceAuthorizationGrant(
    device,
    request,
    {},
    { signal: AbortSignal.timeout(20000) },
  );
  assert.equal(authorized.claims().sub, id);
  console.log('Device approval and token retrieval passed');
  await admin.realms.update({ realm }, { organizationsEnabled: true });
  for (const alias of ['north', 'south']) {
    const { id: orgId } = await admin.organizations.create({ name: alias, alias });
    await admin.organizations.addMember({ orgId, userId: id });
  }
  const issuer = new URL(baseUrl + '/realms/' + realm);
  const config = await oidc.discovery(issuer, clientId, { token_endpoint_auth_method: 'none' }, oidc.None(), {
    execute: [oidc.allowInsecureRequests],
  });
  const codeVerifier = oidc.randomPKCECodeVerifier(),
    state = oidc.randomState();
  const url = oidc.buildAuthorizationUrl(config, {
    redirect_uri: origin + '/callback',
    scope: 'openid organization',
    state,
    code_challenge: await oidc.calculatePKCECodeChallenge(codeVerifier),
    code_challenge_method: 'S256',
  });
  const chooser = await browser.newPage();
  chooser.setDefaultTimeout(6000);
  await chooser.route(origin + '/callback*', (route) => route.fulfill({ status: 200, body: 'Callback' }));
  await chooser.goto(url.href);
  await chooser.locator('#username').fill('alice@example.org');
  if (!(await chooser.locator('#password').isVisible())) await chooser.locator('#kc-login').click();
  const select = chooser.locator('#organization-south'),
    pass = chooser.locator('#password');
  await select.or(pass).first().waitFor();
  const first = await select.isVisible();
  if (first) await select.click();
  await pass.fill(password);
  await chooser.locator('#kc-login').click();
  if (!first) await select.click();
  await chooser.waitForURL(origin + '/callback*');
  const auth = await oidc.authorizationCodeGrant(config, new URL(chooser.url()), {
    pkceCodeVerifier: codeVerifier,
    expectedState: state,
  });
  assert.ok(auth.scope.split(' ').includes('organization'));
  assert.deepEqual(auth.claims().organization, ['south']);
  const renewed = await oidc.refreshTokenGrant(config, auth.refresh_token);
  assert.deepEqual(renewed.claims().organization, ['south']);
  console.log('Organization selection and refresh passed');
} finally {
  await browser?.close();
  client.close();
  try {
    if (created) {
      admin.setConfig({ realmName: 'master' });
      await admin.realms.del({ realm });
    }
  } finally {
    await local?.server.close();
  }
}
