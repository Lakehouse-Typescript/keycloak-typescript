import { credentialApi } from '../test/account-credentials-contract.mjs';
import { stepFlow } from '../test/assurance-contract.mjs';
import { execution } from '../test/post-broker-contract.mjs';
import { decodeJwt } from 'jose';
import { configureReference, methodMapper } from '../test/role-method-contract.mjs';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { HOTP, TOTP } from 'otpauth';
import { chromium } from 'playwright-core';
import { createKeycloakServer } from '../dist/index.js';
import { masterAdmin, tenant, post } from '../test/fixture.mjs';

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
  (!['mysql', 'postgres'].includes(type) ||
    !url ||
    !new URL(url).pathname.endsWith('_test') ||
    !TEST_ADMIN_PASSWORD)
)
  throw Error('Use a dedicated test database');
const realm = 'otp-' + randomUUID();
const callback = createServer((_, res) => res.end('Signed in'));
let browser,
  server,
  admin,
  page,
  created = false;
try {
  const bootstrapAdmin = {
    username: REFERENCE_USER ?? 'local-check',
    password: REFERENCE_PASSWORD ?? TEST_ADMIN_PASSWORD ?? randomUUID(),
  };
  let base = REFERENCE_URL;
  if (base) {
    if (!['127.0.0.1', 'localhost'].includes(new URL(base).hostname)) throw Error('Use a loopback reference');
  } else {
    server = await createKeycloakServer({
      port: 0,
      bootstrapAdmin,
      ...(type ? { storage: { type, url } } : {}),
    });
    base = await server.listen();
  }
  admin = await masterAdmin(base, bootstrapAdmin.username, bootstrapAdmin.password);
  const { id, password } = await tenant(admin, realm);
  created = true;
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  const redirect_uri = 'http://127.0.0.1:' + callback.address().port + '/finish';
  const client_id = 'portal',
    client_secret = randomUUID();
  const portal = await admin.clients.create({
    clientId: client_id,
    secret: client_secret,
    directAccessGrantsEnabled: true,
    protocolMappers: [methodMapper],
    redirectUris: [redirect_uri],
  });
  await configureReference(admin, realm, 'browser', 'auth-otp-form', 'otp');
  await configureReference(admin, realm, 'direct grant', 'direct-grant-validate-otp', 'otp');
  const issuer = base + '/realms/' + realm,
    root = issuer + '/protocol/openid-connect/';
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  page = await browser.newPage();
  page.setDefaultTimeout(25000);
  async function login(scope = 'openid') {
    await page.context().clearCookies();
    await page.goto(
      root +
        'auth?' +
        new URLSearchParams({
          client_id,
          scope,
          response_type: 'code',
          redirect_uri,
        }),
    );
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
  }

  async function policy(fields) {
    const before = await admin.realms.findOne({ realm });
    const settings = Object.fromEntries(
      Object.entries(before).filter(([key]) => key.startsWith('otpPolicy')),
    );
    await admin.realms.update({ realm }, { ...settings, ...fields });
    const actual = await admin.realms.findOne({ realm });
    for (const [key, value] of Object.entries(fields)) assert.equal(actual[key], value, key);
  }
  const defaults = await admin.realms.findOne({ realm });
  assert.equal(defaults.otpPolicyCodeReusable, false);
  assert.equal(defaults.otpPolicyInitialCounter, 0);
  async function grant(totp, status, scope = '', amr = ['otp']) {
    const res = await post(root + 'token', {
      grant_type: 'password',
      client_id,
      client_secret,
      username: 'alice',
      password,
      totp,
      ...(scope ? { scope } : {}),
    });
    assert.equal(res.status, status);
    if (status === 400) assert.equal((await res.json()).error, 'invalid_grant');
    else assert.deepEqual(decodeJwt((await res.json()).access_token).amr, amr);
  }
  async function enter(code, recovery = false) {
    await page.locator('#totp,#otp').first().fill(code);
    await page.locator('form:has(#totp,#otp) [type=submit]').first().click();
    if (recovery) {
      await page.locator('#kcRecoveryCodesConfirmationCheck').check();
      await page.locator('#saveRecoveryAuthnCodesBtn').click();
    }
    await page.waitForURL(redirect_uri + '*');
    assert.ok(new URL(page.url()).searchParams.has('code'));
  }
  async function enroll(makeDevice, recovery = false) {
    await admin.users.update({ id }, { requiredActions: ['CONFIGURE_TOTP'] });
    await login();
    await page.locator('#mode-manual,#kc-totp-secret-key').first().waitFor({ state: 'attached' });
    if (await page.locator('#mode-manual').count()) await page.locator('#mode-manual').click();
    const secret = (await page.locator('#kc-totp-secret-key').textContent()).replace(/\s+/g, '');
    assert.ok(secret.length >= 16 && /^[A-Z2-7]+$/.test(secret), 'Authenticator setup format');
    const device = makeDevice(secret);
    assert.equal(await page.locator('input[type=checkbox][name=logout-sessions]').isChecked(), false);
    await page.locator('#userLabel').fill('Phone');
    const first = device.generate();
    await enter(first, recovery);
    const token = await post(root + 'token', {
      grant_type: 'authorization_code',
      client_id,
      client_secret,
      redirect_uri,
      code: new URL(page.url()).searchParams.get('code'),
    });
    assert.equal(token.status, 200);
    const { access_token } = await token.json();
    assert.deepEqual(decodeJwt(access_token).amr, []);
    const response = await fetch(issuer + '/account/credentials', {
      headers: { authorization: 'Bearer ' + access_token, accept: 'application/json' },
    });
    assert.equal(response.status, 200);
    const item = (await response.json()).find((c) => c.type === 'otp');
    assert.equal(item.createAction, 'CONFIGURE_TOTP');
    assert.equal(item.updateAction, undefined);
    assert.equal(item.userCredentialMetadatas.length, 1);
    if (recovery)
      assert.ok((await admin.users.getCredentials({ id })).some((c) => c.type === 'recovery-authn-codes'));

    const record = (await admin.users.getCredentials({ id })).find((c) => c.type === 'otp');
    assert.ok(record && !record.secretData && !JSON.stringify(record).includes(secret));
    return { device, first, record };
  }
  await policy({
    otpPolicyType: 'hotp',
    otpPolicyInitialCounter: 7,
    otpPolicyDigits: 8,
    otpPolicyAlgorithm: 'HmacSHA256',
    otpPolicyLookAheadWindow: 2,
  });
  const hotp = await enroll((secret) => new HOTP({ secret, counter: 7, digits: 8, algorithm: 'SHA256' }));
  const data = (r) => JSON.parse(r.credentialData);
  const hotpData = data(hotp.record);
  assert.deepEqual(hotpData, { subType: 'hotp', digits: 8, counter: 8, period: 30, algorithm: 'HmacSHA256' });
  await grant(hotp.first, 400);
  await grant(hotp.device.generate({ counter: 11 }), 400);
  await grant(hotp.device.generate({ counter: 10 }), 200);
  await login();
  await enter(hotp.device.generate({ counter: 11 }));
  const confirmed = await post(root + 'token', {
    grant_type: 'authorization_code',
    client_id,
    client_secret,
    redirect_uri,
    code: new URL(page.url()).searchParams.get('code'),
  });
  assert.equal(confirmed.status, 200);
  const verified = await confirmed.json();
  assert.deepEqual(decodeJwt(verified.id_token).amr, ['otp']);
  assert.deepEqual(decodeJwt(verified.access_token).amr, ['otp']);
  await grant(hotp.device.generate({ counter: 11 }), 400);
  const updated = (await admin.users.getCredentials({ id })).find((c) => c.id === hotp.record.id);
  assert.equal(data(updated).counter, 12);
  console.log('Counter-based enrollment, look-ahead and browser and direct grant advancement passed');
  const account = credentialApi(issuer, verified.access_token);
  const path = '/' + hotp.record.id;
  await account(path + '/label', 'PUT', 'Office phone');
  const events = ['REMOVE_CREDENTIAL', 'REMOVE_TOTP'];
  await admin.realms.updateConfigEvents({ realm }, { eventsEnabled: true, enabledEventTypes: events });
  const flowName = 'Require stronger OTP removal';
  const browserFlowId = await stepFlow(admin, flowName);
  const override = (browser) =>
    admin.clients.update({ id: portal.id }, { authenticationFlowBindingOverrides: { browser } });
  await override(browserFlowId);
  await account(path, 'DELETE', undefined, 403);
  const [factor] = await account('?type=otp');
  assert.equal(factor.userCredentialMetadatas[0].credential.userLabel, 'Office phone');
  assert.equal((await admin.realms.findEvents({ realm })).length, 0);
  // Java includes configured credential levels even when the corresponding branch is disabled.
  const manager = admin.authenticationManagement;
  const branch = (await manager.getExecutions({ flow: flowName })).find(
    (s) => s.displayName === flowName + ' level 2',
  );
  await manager.updateExecution({ flow: flowName }, { ...branch, requirement: 'DISABLED' });
  await account(path, 'DELETE', undefined, 403);
  await override('');
  await account(path, 'DELETE');
  await account(path, 'DELETE', undefined, 404);
  assert.deepEqual((await account('?type=otp'))[0].userCredentialMetadatas, []);
  const removed = await admin.realms.findEvents({ realm });
  assert.deepEqual(removed.map((e) => e.type).sort(), events);
  for (const event of removed) {
    assert.equal(event.userId, id);
    assert.equal(event.details.credential_type, 'otp');
    assert.equal(event.details.selected_credential_id, hotp.record.id);
    assert.equal(event.details.credential_user_label, 'Office phone');
  }
  console.log('Account labels, client authentication requirements and OTP removal events passed');
  await policy({
    otpPolicyType: 'totp',
    otpPolicyInitialCounter: 0,
    otpPolicyDigits: 8,
    otpPolicyPeriod: 60,
    otpPolicyAlgorithm: 'HmacSHA512',
    otpPolicyLookAheadWindow: 1,
  });
  const api = admin.authenticationManagement;
  const alias = 'CONFIGURE_TOTP';
  const cfg = await api.getRequiredActionConfigDescription({ alias });
  assert.equal(cfg.properties.find((p) => p.name === 'max_auth_age').defaultValue, 300);
  const addCodes = cfg.properties.find((p) => p.name === 'add-recovery-codes');
  assert.equal(addCodes.type, 'boolean');
  assert.equal(addCodes.defaultValue, false);
  const flow = 'Authenticator and recovery';
  await api.copyFlow({ flow: 'browser', newName: flow });
  const recovery = (await api.getExecutions({ flow })).find(
    (step) => step.providerId === 'auth-recovery-authn-code-form',
  );
  await api.updateExecution({ flow }, { ...recovery, requirement: 'ALTERNATIVE' });
  await admin.realms.update({ realm }, { browserFlow: flow });
  await api.updateRequiredActionConfig({ alias }, { config: { 'add-recovery-codes': 'true' } });
  const totp = await enroll(
    (secret) => new TOTP({ secret, period: 60, digits: 8, algorithm: 'SHA512' }),
    true,
  );
  const totpData = data(totp.record);
  assert.deepEqual(totpData, { subType: 'totp', digits: 8, counter: 0, period: 60, algorithm: 'HmacSHA512' });
  await grant(totp.first, 400);
  await login();
  const code = totp.device.generate({ timestamp: Date.now() + 60000 });
  await enter(code);
  await grant(code, 400);
  await policy({ otpPolicyCodeReusable: true });
  await grant(code, 200);
  await grant(code, 200);
  console.log('Time-based enrollment, single-use verification and explicit reuse passed');

  const review = await admin.clientScopes.create({ name: 'review', protocol: 'openid-connect' });
  await admin.clients.addOptionalClientScope({ id: portal.id, clientScopeId: review.id });
  for (const [alias, provider] of [
    [flow, 'auth-otp-form'],
    ['Tracked direct grant', 'direct-grant-validate-otp'],
  ]) {
    const rows = await api.getExecutions({ flow: alias });
    const index = rows.findIndex((s) => s.providerId === provider);
    const group = rows
      .slice(0, index)
      .findLast((s) => s.level === rows[index].level - 1 && s.requirement === 'CONDITIONAL');
    await execution(admin, group.displayName, 'conditional-client-scope', 'REQUIRED', {
      client_scope: 'review',
    });
  }
  await login();
  await page.waitForURL(redirect_uri + '*');
  assert.ok(new URL(page.url()).searchParams.has('code'));
  await login('openid review');
  await enter(totp.device.generate());
  await grant('', 200, 'openid', []);
  await grant('', 400, 'openid review');
  await grant(totp.device.generate(), 200, 'openid review');
  console.log('Optional client scope selected OTP for browser and password sign-in');
} catch (error) {
  console.error(
    error.name,
    error.code,
    error.message.split('\n')[0],
    error.stack?.split('\n').find((l) => l.includes('otp.mjs')),
  );
  process.exitCode = 1;
} finally {
  await browser?.close();
  callback.close();
  try {
    if (created) await admin.realms.del({ realm });
  } finally {
    await server?.close();
  }
}
