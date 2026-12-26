import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { decodeJwt } from 'jose';
import { chromium } from 'playwright-core';
import { fixture, masterAdmin, tenant, post } from '../test/fixture.mjs';

const {
  REFERENCE_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
} = process.env;
if (
  (type || url) &&
  (!['mysql', 'postgres'].includes(type) || !url || !new URL(url).pathname.endsWith('_test'))
)
  throw Error('Use a dedicated test database');
const realm = 'deletion-' + randomUUID();
const callback = createServer((_, res) => res.end('Signed in'));
let browser,
  server,
  admin,
  page,
  created = false;
try {
  if (REFERENCE_URL) {
    if (!['127.0.0.1', 'localhost'].includes(new URL(REFERENCE_URL).hostname))
      throw Error('Use a loopback reference');
    admin = await masterAdmin(REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD);
  } else {
    const app = await fixture(null, {
      ...(process.env.KC_CONSOLE_DIR ? { consoleDirectory: process.env.KC_CONSOLE_DIR } : {}),
      ...(type ? { storage: { type, url } } : {}),
    });
    server = app.server;
    admin = app.admin;
  }
  const base = admin.baseUrl;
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

  const alias = 'delete_account',
    action = { kc_action: alias };
  const original = await api.getRequiredActionForAlias({ alias });
  assert.deepEqual(
    [original.name, original.enabled, original.defaultAction, original.priority],
    ['Delete Account', false, false, 60],
  );
  await assert.rejects(api.getRequiredActionConfigDescription({ alias }), (e) => e.response?.status === 404);
  await api.updateRequiredAction({ alias }, { ...original, enabled: true });
  await admin.realms.update({ realm }, { eventsEnabled: true });
  async function login() {
    if (await page.locator('#username:visible').count()) await page.locator('#username').fill('alice');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
  }
  const [account] = await admin.clients.find({ clientId: 'account' });
  const role = await admin.clients.findRole({ id: account.id, roleName: 'delete-account' });
  const mapping = { id, clientUniqueId: account.id, roles: [role] };
  await begin(action);
  await login();
  await page
    .getByText(/not have enough permissions to delete/i)
    .first()
    .waitFor();
  assert.equal(await page.locator('#kc-deleteaccount-form').count(), 0);
  assert.equal((await admin.users.findOne({ id })).id, id);
  console.log('The default account roles left the user on the permission page.');
  await page.context().clearCookies();
  await admin.users.addClientRoleMappings(mapping);
  await begin();
  await login();
  await finish();
  const nextSecond = () => new Promise((resolve) => setTimeout(resolve, 1200));
  await nextSecond();
  await begin({ ...action, prompt: 'none' });
  assert.equal(new URL(page.url()).searchParams.get('error'), 'login_required');
  await begin(action);
  await login();
  await page.locator('#kc-deleteaccount-form #kc-cancel').click();
  await finish('cancelled');
  assert.equal((await admin.users.findOne({ id })).id, id);
  console.log('Fresh authentication and cancellation preserved the user.');
  if (REFERENCE_URL || process.env.KC_CONSOLE_DIR) {
    await page.goto(issuer + '/account/');
    await page.locator('button[id^=expandable-section-toggle-]').first().click();
    await nextSecond();
    await page.locator('#delete-account-btn').click();
    await login();
    await page.locator('#kc-deleteaccount-form #kc-cancel').click();
    await page.getByTestId('delete-account').waitFor();
    console.log('The account console opened the confirmation and returned after cancellation.');
  }
  const offline = await post(root + 'token', {
    client_id,
    client_secret,
    username: 'alice',
    password,
    scope: 'openid offline_access',
    grant_type: 'password',
  });
  assert.equal(offline.status, 200);
  const token = await offline.json();
  await nextSecond();
  await begin(action);
  await login();
  await page.locator('#kc-deleteaccount-form #kc-submit').click();
  await page
    .getByText(/user deleted successfully/i)
    .first()
    .waitFor();
  assert.equal(await admin.users.findOne({ id }), null);
  assert.equal(new URL(page.url()).searchParams.has('code'), false);
  const refresh = await post(root + 'token', {
    client_id,
    client_secret,
    refresh_token: token.refresh_token,
    grant_type: 'refresh_token',
  });
  assert.equal(refresh.status, 400);
  const events = await admin.realms.findEvents({ realm, type: ['DELETE_ACCOUNT'] });
  assert.deepEqual(
    events.map((e) => [e.type, e.clientId, e.userId, e.details?.username]),
    [['DELETE_ACCOUNT', client_id, id, 'alice']],
  );
  await begin({ prompt: 'none' });
  assert.equal(new URL(page.url()).searchParams.get('error'), 'login_required');
  console.log('Deletion ended browser sign-in and left a success page.');
} catch (error) {
  if (page)
    console.error(
      'Visible controls',
      await page.locator('form,button,input:not([type=hidden])').evaluateAll((ns) =>
        ns
          .map((n) => n.id || n.name)
          .filter(Boolean)
          .slice(0, 16),
      ),
    );
  console.error(
    error.name,
    error.code,
    error.message.split('\n')[0].replace(/https?:\S+/g, '[link]'),
    error.stack?.split('\n').find((l) => l.includes('delete-account.mjs')),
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
