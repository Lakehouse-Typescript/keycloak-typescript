import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { decodeJwt } from 'jose';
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
const realm = 'action-age-' + randomUUID();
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
  await admin.clients.create({
    clientId: client_id,
    secret: client_secret,
    directAccessGrantsEnabled: true,
    redirectUris: [redirect_uri],
  });
  const issuer = base + '/realms/' + realm,
    root = issuer + '/protocol/openid-connect/';
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  page = await browser.newPage();
  page.setDefaultTimeout(25000);

  const api = admin.authenticationManagement;
  const alias = 'UPDATE_PASSWORD';
  const config = await api.getRequiredActionConfigDescription({ alias });
  assert.equal(config.properties.find((p) => p.name === 'max_auth_age').defaultValue, 300);
  const policy = async (seconds) =>
    admin.realms.update({ realm }, { passwordPolicy: 'maxAuthAge(' + seconds + ')' });
  const age = async (seconds) =>
    api.updateRequiredActionConfig({ alias }, { config: { max_auth_age: String(seconds) } });
  async function begin(options = {}) {
    await page.goto(
      root +
        'auth?' +
        new URLSearchParams({
          client_id,
          redirect_uri,
          response_type: 'code',
          scope: 'openid profile',
          state: 'action-check',
          ...options,
        }),
    );
  }
  async function finish(status) {
    await page.waitForURL(redirect_uri + '*');
    const params = new URL(page.url()).searchParams;
    assert.equal(params.get('state'), 'action-check');
    if (status) assert.equal(params.get('kc_action_status'), status);
    assert.ok(params.get('code'));
    const res = await post(root + 'token', {
      client_id,
      client_secret,
      redirect_uri,
      grant_type: 'authorization_code',
      code: params.get('code'),
    });
    assert.equal(res.status, 200);
    const claims = decodeJwt((await res.json()).id_token);
    assert.equal(claims.sub, id);
    assert.ok(Number.isInteger(claims.auth_time));
    return claims.auth_time;
  }
  async function prompt() {
    await page.locator('#password').waitFor();
    assert.equal(await page.locator('#password-new').count(), 0);
  }
  const action = { kc_action: alias };
  await begin();
  await page.locator('#username').fill('alice');
  await page.locator('#password').fill(password);
  await page.locator('#kc-login').click();
  const original = await finish();
  await new Promise((resolve) => setTimeout(resolve, 1150));
  await begin({ prompt: 'none' });
  assert.equal(await finish(), original);
  await begin(action);
  await page.locator('#password-new').waitFor();
  await page.locator('#kc-cancel').click();
  assert.equal(await finish('cancelled'), original);
  console.log('A recent sign-in opened the password form and cancellation preserved authentication time');
  await begin({ ...action, prompt: 'none' });
  assert.equal(new URL(page.url()).searchParams.get('error'), 'interaction_required');
  await begin({ ...action, prompt: 'login' });
  await prompt();
  await begin({ ...action, max_age: '0' });
  await prompt();
  await age(0);
  await begin(action);
  await prompt();
  await policy(600);
  await begin(action);
  await page.locator('#password-new').waitFor();
  await age(600);
  await policy(0);
  await begin(action);
  await prompt();
  await begin({ kc_action: 'CONFIGURE_TOTP' });
  await page.locator('#cancelTOTPBtn').click();
  assert.equal(await finish('cancelled'), original);
  await begin({ kc_action: 'UPDATE_PROFILE' });
  await page.locator('#kc-update-profile-form #kc-cancel').click();
  assert.equal(await finish('cancelled'), original);
  await begin({ kc_action: 'webauthn-register-passwordless' });
  await page.locator('#cancelWebAuthnAIA').click();
  assert.equal(await finish('cancelled'), original);
  assert.deepEqual(
    (await admin.users.getCredentials({ id })).map((c) => c.type),
    ['password'],
  );
  console.log(
    'Forced sign-in, action ages, policy precedence and OTP, profile and passkey cancellation passed',
  );
  await policy(600);
  await begin(action);
  const next = randomUUID();
  await page.locator('#password-new').fill(next);
  await page.locator('#password-confirm').fill(next);
  await page.locator('#kc-submit').click();
  assert.equal(await finish('success'), original);
  await begin({ prompt: 'login' });
  if (await page.locator('#username:visible').count()) await page.locator('#username').fill('alice');
  await page.locator('#password').fill(next);
  await page.locator('#kc-login').click();
  assert.ok((await finish()) > original);
  console.log('Password update and fresh interactive authentication passed');
} catch (error) {
  console.error(
    error.name,
    error.code,
    error.message.split('\n')[0],
    error.stack?.split('\n').find((l) => l.includes('action-age.mjs')),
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
