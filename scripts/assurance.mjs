import { selector } from '../test/flow-policy-contract.mjs';
import { profile, policy } from '../test/client-policy-contract.mjs';
import { execution } from '../test/post-broker-contract.mjs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { SAML, ValidateInResponseTo } from '@node-saml/node-saml';
import { serviceProvider, certificate } from '../test/saml-contract.mjs';
import { chromium } from 'playwright-core';
import { decodeJwt } from 'jose';
import { TOTP } from 'otpauth';
import { fixture, masterAdmin } from '../test/fixture.mjs';
import { contextFixture, stepFlow, essential } from '../test/assurance-contract.mjs';

const {
  REFERENCE_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
  TEST_ADMIN_PASSWORD,
} = process.env;
if (REFERENCE_URL && !['localhost', '127.0.0.1'].includes(new URL(REFERENCE_URL).hostname))
  throw Error('Use a loopback server');
if (
  type &&
  (!['postgres', 'mysql'].includes(type) ||
    !url ||
    !new URL(url).pathname.endsWith('_test') ||
    !TEST_ADMIN_PASSWORD)
)
  throw Error('Use a dedicated test database');
const realm = 'step-' + randomUUID();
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
const listener = createServer((_, reply) => reply.end('Signed in'));
let browser, admin;
try {
  admin = local?.admin ?? (await masterAdmin(REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD));
  const { app, issuer, alice, grant, renew } = await contextFixture(admin, realm);
  await stepFlow(admin);
  await admin.realms.update(
    { realm },
    {
      browserFlow: 'Step up',
      ...Object.fromEntries(
        Object.entries(await admin.realms.findOne({ realm })).filter(([key]) => key.startsWith('otpPolicy')),
      ),
      otpPolicyPeriod: 10,
      otpPolicyCodeReusable: false,
      attributes: { 'acr.loa.map': '{"password":1,"mfa":2}' },
    },
  );
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const redirect_uri = 'http://127.0.0.1:' + listener.address().port + '/finish';
  await admin.clients.update({ id: app.id }, { redirectUris: [redirect_uri] });
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  const page = await browser.newPage();
  page.setDefaultTimeout(20000);
  const open = (params) =>
    page.goto(
      issuer +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({
          client_id: 'dashboard',
          response_type: 'code',
          scope: 'openid',
          redirect_uri,
          ...params,
        }),
    );
  async function password() {
    if (await page.locator('#username').isVisible()) await page.locator('#username').fill('alice');
    await page.locator('#password').fill(alice.password);
    await page.locator('#kc-login').click();
  }
  const callback = async () => {
    await page.waitForURL(redirect_uri + '*');
    return new URL(page.url()).searchParams;
  };
  async function check(expected) {
    const params = await callback();
    assert.ok(params.has('code'), params.get('error') ?? 'Missing code');
    const tokens = await grant({ grant_type: 'authorization_code', code: params.get('code'), redirect_uri });
    const refreshed = await renew(tokens);
    for (const value of [tokens, refreshed])
      for (const jwt of [value.id_token, value.access_token]) assert.equal(decodeJwt(jwt).acr, expected);
    return tokens;
  }
  const answer = async (code) => {
    await page.locator('#totp,#otp').first().fill(code);
    await page.locator('form:has(#totp,#otp) [type=submit]').first().click();
  };
  await open({});
  await password();
  await check('password');
  const configure = { kc_action: 'CONFIGURE_TOTP' };
  async function cancelSetup() {
    await page.locator('#cancelTOTPBtn').click();
    assert.equal((await callback()).get('kc_action_status'), 'cancelled');
  }
  await open(configure);
  await cancelSetup();
  console.log('First-time enrollment opened at the password level');
  await open({ acr_values: 'mfa' });
  await page.locator('#mode-manual,#kc-totp-secret-key').first().waitFor({ state: 'attached' });
  assert.equal(await page.locator('#password').count(), 0);
  if (await page.locator('#mode-manual').count()) await page.locator('#mode-manual').click();
  const secret = (await page.locator('#kc-totp-secret-key').textContent()).replace(/\s+/g, '');
  const phone = new TOTP({ secret, period: 10 });
  let last;
  async function verify() {
    while (last === phone.generate()) await new Promise((resolve) => setTimeout(resolve, 300));
    last = phone.generate();
    await answer(last);
  }
  await page.locator('#userLabel').fill('Phone');
  await verify();
  await check('mfa');
  console.log('Password sign-in and step-up enrollment returned the achieved ACR through refresh');
  await open({ prompt: 'none', claims: essential('mfa') });
  await check('mfa');
  await open({ prompt: 'none', acr_values: 'password', claims: '{}' });
  await check('password');
  await open({ prompt: 'none', claims: essential('mfa') });
  await check('mfa');
  console.log('The same session satisfied a lower request and retained its higher proof');
  await open({ prompt: 'login', acr_values: 'mfa' });
  await password();
  await verify();
  await check('mfa');
  console.log('Forced authentication required a fresh password and OTP');
  async function browserContextPassword() {
    await page.context().clearCookies();
    await open({});
    await password();
    await check('password');
  }
  await browserContextPassword();
  await open({ prompt: 'none', acr_values: 'mfa' });
  assert.equal((await callback()).get('error'), 'login_required');
  await open({ claims: essential('mfa') });
  await page.locator('#otp').waitFor();
  assert.equal(await page.locator('#password').count(), 0);
  await verify();
  await check('mfa');
  console.log('An existing password session stepped up with OTP alone');
  await browserContextPassword();
  await open(configure);
  await page.locator('#otp').waitFor();
  assert.equal(await page.locator('#password').count(), 0);
  await verify();
  await cancelSetup();
  await open(configure);
  await cancelSetup();
  console.log('Adding another authenticator required OTP once during its configured lifetime');
  const entryPoint = issuer + '/protocol/saml';
  const entity = 'https://review.example.org/sp';
  const acs = new URL('/saml', redirect_uri).href;
  const context = 'urn:example:otp';
  const service = serviceProvider(entity, acs);
  service.attributes['acr.loa.map'] = JSON.stringify({ [context]: 2, 'urn:example:password': 1 });
  await admin.clients.create(service);
  const idpCert = certificate(await (await fetch(entryPoint + '/descriptor')).text(), issuer).toString();
  await browserContextPassword();
  async function samlLogin(requested, expected, challenge = false) {
    const sp = new SAML({
      issuer: entity,
      callbackUrl: acs,
      entryPoint,
      idpCert,
      idpIssuer: issuer,
      audience: entity,
      wantAssertionsSigned: true,
      wantAuthnResponseSigned: true,
      validateInResponseTo: ValidateInResponseTo.always,
      ...(requested ? { authnContext: [requested] } : { disableRequestedAuthnContext: true }),
    });
    const target = await sp.getAuthorizeUrlAsync('step', {});
    const [post] = await Promise.all([
      page.waitForRequest((r) => r.url() === acs && r.method() === 'POST'),
      (async () => {
        await page.goto(target);
        if (challenge) {
          await page.locator('#otp').waitFor();
          assert.equal(await page.locator('#password').count(), 0);
          await verify();
        }
      })(),
    ]);
    await page.waitForURL(acs);
    const SAMLResponse = new URLSearchParams(post.postData()).get('SAMLResponse');
    const { profile } = await sp.validatePostResponseAsync({ SAMLResponse });
    const value = profile.getAssertionXml().match(/AuthnContextClassRef>([^<]+)</)?.[1];
    assert.equal(value, expected);
  }
  await samlLogin(context, context, true);
  await samlLogin('urn:example:password', 'urn:example:password');
  await samlLogin(undefined, context);
  console.log('Signed SAML assertions reflected step-up, a lower request and the verified default');
  const alias = 'Portal password';
  const basic = await admin.authenticationManagement.createFlow({
    alias,
    providerId: 'basic-flow',
    topLevel: true,
    builtIn: false,
  });
  await execution(admin, alias, 'auth-username-password-form');
  await admin.clients.update({ id: app.id }, { authenticationFlowBindingOverrides: { browser: basic.id } });
  await admin.clientPolicies.createProfiles({ profiles: [profile('Require OTP', selector('Step up', 2))] });
  const select = (...policies) => admin.clientPolicies.updatePolicy({ policies });
  await select(policy('Choose by context', ['Require OTP'], 'acr-condition', { 'acr-property': 'mfa' }));
  await browserContextPassword();
  await page.context().clearCookies();
  await open({ claims: essential('mfa') });
  await password();
  await page.locator('#otp').waitFor();
  await verify();
  await check('mfa');
  await select(policy('Require approval', ['Require OTP']));
  await page.context().clearCookies();
  await open({});
  await password();
  await page.locator('#otp').waitFor();
  await verify();
  await check('mfa');
  console.log('A client policy selected the OTP flow by ACR and enforced its level on ordinary requests');
} catch (e) {
  console.error(
    e.name,
    e.message.split('\n')[0].slice(0, 125),
    e.stack?.split('\n').find((l) => l.includes('assurance.mjs')),
  );
  process.exitCode = 1;
} finally {
  listener.close();
  await browser?.close();
  try {
    if (admin) await admin.realms.del({ realm });
  } finally {
    await local?.server.close();
  }
}
