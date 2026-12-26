import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { chromium } from 'playwright-core';
import { TOTP } from 'otpauth';
import { createKeycloakServer } from '../dist/index.js';
import { masterAdmin } from '../test/fixture.mjs';
import { reviewSetup } from '../test/broker-review-contract.mjs';
import { execution, postFlow } from '../test/post-broker-contract.mjs';

const {
  REFERENCE_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
  TEST_ADMIN_PASSWORD,
} = process.env;
if (
  type &&
  (!['postgres', 'mysql'].includes(type) ||
    !url ||
    !new URL(url).pathname.endsWith('_test') ||
    !TEST_ADMIN_PASSWORD)
)
  throw Error('Use a dedicated test database');
let callbacks = 0;
const callback = createServer((req, res) => {
  if (req.url?.startsWith('/finish?')) callbacks++;
  res.end('Signed in');
});
let server, browser, page, admin;
const cleanup = [];
try {
  let base;
  const credentials = {
    username: REFERENCE_USER ?? 'local-check',
    password: REFERENCE_PASSWORD ?? TEST_ADMIN_PASSWORD ?? randomUUID(),
  };
  if (REFERENCE_URL) {
    const address = new URL(REFERENCE_URL);
    if (!['localhost', '127.0.0.1'].includes(address.hostname))
      throw Error('Use an isolated loopback server');
    address.hostname = 'localhost';
    base = address.origin;
  } else {
    const listener = createServer();
    listener.listen(0, '127.0.0.1');
    await once(listener, 'listening');
    const port = listener.address().port;
    await new Promise((resolve) => listener.close(resolve));
    base = 'http://localhost:' + port;
    server = await createKeycloakServer({
      port,
      hostname: base,
      bootstrapAdmin: credentials,
      ...(type ? { storage: { type, url } } : {}),
    });
    await server.listen();
  }
  admin = await masterAdmin(base, credentials.username, credentials.password);
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  const redirect = 'http://127.0.0.1:' + callback.address().port + '/finish';
  const { realm, provider, start, source, find, people, mode } = await reviewSetup(admin, redirect, cleanup);
  await mode('off');
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  page = await browser.newPage();
  page.setDefaultTimeout(20000);
  page.on('dialog', (d) => d.accept('Laptop'));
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
  async function login(name) {
    await page.context().clearCookies();
    await page.goto(start);
    await page.waitForURL(source + '/**');
    await page.locator('#username').fill(name);
    await page.locator('#password').fill(people[name].password);
    await page.locator('#kc-login').click();
  }
  async function denied(name) {
    const before = callbacks;
    await login(name);
    assert.equal(callbacks, before);
    assert.equal(page.url().startsWith(redirect), false);
  }
  async function done(name, kind) {
    await page.waitForURL(redirect + '*');
    const params = new URL(page.url()).searchParams;
    assert.equal(params.get('state'), 'school-state');
    assert.ok(params.get('code'));
    const { id } = await find(name);
    assert.deepEqual(
      (await admin.users.getCredentials({ id })).map((c) => c.type),
      kind ? [kind].flat() : [],
    );
    return id;
  }
  const otp = await postFlow(admin, provider, 'School OTP', 'auth-otp-form');
  await login('alice');
  async function enrollOtp(label) {
    await page.locator('#mode-manual,#kc-totp-secret-key').first().waitFor({ state: 'attached' });
    if (await page.locator('#mode-manual').count()) await page.locator('#mode-manual').click();
    const secret = (await page.locator('#kc-totp-secret-key').textContent()).replace(/\s+/g, '');
    assert.ok(secret.length >= 16 && /^[A-Z2-7]+$/.test(secret), 'Authenticator setup format');
    const totp = new TOTP({ secret });
    await page.locator('#totp,#otp').first().fill(totp.generate());
    await page.locator('#userLabel').fill(label);
    await page.locator('form:has(#totp,#otp) [type=submit]').first().click();
    return totp;
  }
  const totp = await enrollOtp('Phone');
  async function freshOtp(device = totp) {
    await new Promise((resolve) => setTimeout(resolve, 30100 - (Date.now() % 30000)));
    return device.generate();
  }
  const alice = await done('alice', 'otp');
  if (process.argv.includes('--passkey')) {
    await otp.bind(undefined);
    await admin.users.update({ id: alice }, { requiredActions: ['webauthn-register-passwordless'] });
    await login('alice');
    await page.locator('#registerWebAuthn').waitFor();
    if (await page.locator('#userLabel').isVisible()) await page.locator('#userLabel').fill('Laptop');
    await page.locator('#registerWebAuthn').click();
    const credentials = ['otp', 'webauthn-passwordless'];
    await done('alice', credentials);
    const method = 'webauthn-authenticator-passwordless';
    await postFlow(admin, provider, 'School passkey', method);
    await login('alice');
    await page.locator('#authenticateWebAuthnButton').click();
    assert.equal(await done('alice', credentials), alice);
    const flow = 'School methods';
    const api = admin.authenticationManagement;
    await api.createFlow({ alias: flow, providerId: 'basic-flow', topLevel: true, builtIn: false });
    await execution(admin, flow, 'auth-otp-form', 'ALTERNATIVE');
    const keyId = await execution(admin, flow, method, 'ALTERNATIVE');
    await otp.bind(flow);
    await login('alice');
    await page.locator('#otp').waitFor();
    await page.locator('#try-another-way').click();
    const option = page.locator('[name=authenticationExecution][value="' + keyId + '"]');
    await option.waitFor({ state: 'attached' });
    if (await option.isVisible()) await option.click();
    else await page.locator('li:has([value="' + keyId + '"]) [role=button]').click();
    await page.locator('#authenticateWebAuthnButton').click();
    assert.equal(await done('alice', credentials), alice);
    console.log('A linked account verified a required passkey and chose a passkey from the method menu.');
  } else if (process.argv.includes('--methods')) {
    await postFlow(admin, provider, 'Enroll security key', 'webauthn-authenticator');
    await login('alice');
    await page.locator('#registerWebAuthn').waitFor();
    if (await page.locator('#userLabel').isVisible()) await page.locator('#userLabel').fill('Laptop');
    await page.locator('#registerWebAuthn').click();
    await done('alice', ['otp', 'webauthn']);
    const api = admin.authenticationManagement;
    const flow = 'Choose verification';
    await api.createFlow({ alias: flow, providerId: 'basic-flow', topLevel: true, builtIn: false });
    const keyId = await execution(admin, flow, 'webauthn-authenticator', 'ALTERNATIVE');
    const otpId = await execution(admin, flow, 'auth-otp-form', 'ALTERNATIVE');
    await otp.bind(flow);
    async function switchTo(id, expected) {
      await page.locator('#try-another-way').click();
      const methods = page.locator('#kc-select-credential-form [name=authenticationExecution]');
      await methods.first().waitFor({ state: 'attached' });
      assert.deepEqual(await methods.evaluateAll((nodes) => nodes.map((n) => n.value)), expected);
      const selected = methods.nth(expected.indexOf(id));
      if (await selected.isVisible()) await selected.click();
      else
        await page
          .locator('li:has([name=authenticationExecution]) [role=button]')
          .nth(expected.indexOf(id))
          .click();
    }
    await login('alice');
    await page.locator('#otp').waitFor();
    await switchTo(keyId, [otpId, keyId]);
    await page.locator('#authenticateWebAuthnButton').click();
    await done('alice', ['otp', 'webauthn']);
    const key = (await admin.users.getCredentials({ id: alice })).find((c) => c.type === 'webauthn');
    await admin.users.moveCredentialPositionUp({ id: alice, credentialId: key.id });
    await login('alice');
    await page.locator('#authenticateWebAuthnButton').waitFor();
    await switchTo(otpId, [keyId, otpId]);
    await page.locator('#otp').fill(await freshOtp());
    await page.locator('#kc-login').click();
    await done('alice', ['webauthn', 'otp']);
    console.log(
      'Provider sign-in followed credential order and switched verification methods in both directions',
    );
    const password = randomUUID();
    await admin.users.resetPassword({
      id: alice,
      credential: { type: 'password', value: password, temporary: false },
    });
    const copy = 'Browser with two alternatives';
    await api.copyFlow({ flow: 'browser', newName: copy });
    const steps = await api.getExecutions({ flow: copy });
    const web = steps.find((e) => e.providerId === 'webauthn-authenticator');
    const code = steps.find((e) => e.providerId === 'auth-otp-form');
    await api.updateExecution({ flow: copy }, { ...web, requirement: 'ALTERNATIVE' });
    await admin.realms.update({ realm }, { browserFlow: copy });
    const local = new URL(start);
    local.searchParams.delete('kc_idp_hint');
    await page.context().clearCookies();
    await page.goto(local.href);
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    await page.locator('#authenticateWebAuthnButton').waitFor();
    await switchTo(code.id, [web.id, code.id]);
    await page.locator('#otp').waitFor();
    await switchTo(web.id, [web.id, code.id]);
    await page.locator('#authenticateWebAuthnButton').click();
    await done('alice', ['webauthn', 'otp', 'password']);
    console.log('Local sign-in switched twice before verifying the security key');
    await otp.bind(undefined);
    await admin.users.update({ id: alice }, { requiredActions: ['CONFIGURE_TOTP'] });
    await login('alice');
    const second = await enrollOtp('Tablet');
    const multiple = ['webauthn', 'otp', 'password', 'otp'];
    await done('alice', multiple);
    await otp.bind('School OTP');
    await login('alice');
    await page.locator('#kc-otp-credential-1').click();
    await page.locator('#otp').fill(await freshOtp(second));
    await page.locator('#kc-login').click();
    await done('alice', multiple);
    console.log('The second authenticator app verified a code for the selected device');
    if (server) {
      await otp.bind(flow);
      await login('alice');
      await page.locator('#try-another-way').click();
      await admin.users.deleteCredential({ id: alice, credentialId: key.id });
      const response = page.waitForResponse(
        (r) => r.request().isNavigationRequest() && r.request().method() === 'POST',
      );
      await page.locator('[name=authenticationExecution][value="' + otpId + '"]').click();
      assert.equal((await response).status(), 400);
      assert.deepEqual(await admin.users.listSessions({ id: alice }), []);
      console.log('Removing a method while the picker was open required a fresh sign-in');
    }
  } else {
    await login('alice');
    await page.locator('#otp').fill(await freshOtp());
    await page.locator('form:has(#otp) [type=submit]').first().click();
    assert.equal(await done('alice', 'otp'), alice);
    await otp.bind(undefined);
    await login('alice');
    assert.equal(await done('alice', 'otp'), alice);
    console.log('Authenticator enrollment, repeat verification and provider flow removal passed');
    await postFlow(admin, provider, 'School key', 'webauthn-authenticator');
    await login('river');
    await page.locator('#registerWebAuthn').waitFor();
    if (await page.locator('#userLabel').isVisible()) await page.locator('#userLabel').fill('Laptop');
    await page.locator('#registerWebAuthn').click();
    const river = await done('river', 'webauthn');
    await login('river');
    await page.locator('#authenticateWebAuthnButton').click();
    assert.equal(await done('river', 'webauthn'), river);
    console.log('A broker-only account enrolled and verified a WebAuthn security key');
    await postFlow(admin, provider, 'Conditional OTP', 'auth-otp-form', [['conditional-user-configured']]);
    await denied('sky');
    assert.deepEqual(await admin.users.listSessions({ id: (await find('sky')).id }), []);
    await execution(admin, 'Conditional OTP', 'allow-access-authenticator');
    await login('sky');
    await done('sky');
    await login('alice');
    await page.locator('#otp').fill(await freshOtp());
    await page.locator('form:has(#otp) [type=submit]').first().click();
    await done('alice', 'otp');
    console.log('Conditional flow challenged the user with an enrolled authenticator');
    await admin.roles.create({ name: 'restricted' });
    const role = await admin.roles.findOneByName({ name: 'restricted' });
    const sky = await find('sky');
    await admin.users.addRealmRoleMappings({ id: sky.id, roles: [role] });
    await postFlow(admin, provider, 'Staff policy', 'deny-access-authenticator', [
      ['conditional-user-role', { condUserRole: 'restricted' }],
    ]);
    await execution(admin, 'Staff policy', 'allow-access-authenticator');
    await login('lee');
    await done('lee');
    const before = await admin.users.listSessions({ id: sky.id });
    await denied('sky');
    assert.equal((await admin.users.listSessions({ id: sky.id })).length, before.length);
    console.log('Role-based denial blocked a returning user and allowed another user');
  }
} catch (error) {
  console.error(
    error.name,
    error.message.split('\n')[0].replace(/https?:\S+/g, '[link]'),
    error.stack?.split('\n').find((l) => l.includes('broker-post.mjs')),
  );
  if (page && !page.isClosed())
    console.error(
      'Page',
      new URL(page.url()).pathname,
      await page.locator('form,input,button').evaluateAll((nodes) => nodes.map((n) => n.id)),
    );
  process.exitCode = 1;
} finally {
  await browser?.close();
  callback.close();
  try {
    for (const realm of cleanup.reverse()) await admin.realms.del({ realm });
  } finally {
    await server?.close();
  }
}
