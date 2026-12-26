import { usernameFirst } from '../test/username-first-flow.mjs';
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
const realm = 'separate-' + randomUUID();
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
  async function finish() {
    await page.waitForURL(redirect_uri + '*');
    const params = new URL(page.url()).searchParams;
    assert.equal(params.get('state'), 'action-check');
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
  }

  const { alias } = await usernameFirst(admin);
  await admin.realms.update(
    { realm },
    { browserFlow: alias, rememberMe: true, resetPasswordAllowed: true, registrationAllowed: true },
  );
  const username = page.locator('#username'),
    secret = page.locator('#password'),
    next = page.locator('#kc-login');
  async function identify(name = 'alice', remember = false) {
    await username.fill(name);
    if (remember) await page.locator('#rememberMe').check();
    await next.click();
    await secret.waitFor();
    assert.equal(await username.count(), 0);
    assert.equal(await page.locator('#rememberMe').count(), 0);
  }
  await begin({ login_hint: 'alice@example.org' });
  assert.equal(await username.inputValue(), 'alice@example.org');
  assert.equal(await secret.count(), 0);
  assert.equal(await page.locator('#kc-registration').count(), 1);
  assert.equal(await page.locator('a[href*="reset-credentials"]').count(), 0);
  await identify('alice@example.org');
  assert.equal(await page.locator('#reset-login').count(), 1);
  assert.equal(await page.locator('a[href*="reset-credentials"]').count(), 1);
  assert.equal(await page.locator('#kc-registration').count(), 0);
  assert.equal((await admin.users.listSessions({ id })).length, 0);
  await page.locator('#reset-login').click();
  await username.waitFor();
  assert.equal(await secret.count(), 0);
  console.log('Restart returned to username selection.');
  await identify('alice', true);
  await secret.fill(password);
  await next.click();
  await finish();
  const sessions = await admin.users.listSessions({ id });
  assert.equal(sessions.length, 1);
  assert.equal(sessions[0].rememberMe, true);
  assert.ok((await page.context().cookies()).some((c) => c.name === 'KEYCLOAK_REMEMBER_ME'));
  await begin({ prompt: 'none' });
  await finish();
  await begin({ prompt: 'login' });
  assert.equal(await username.count(), 0);
  assert.equal(await secret.count(), 1);
  assert.equal(await page.locator('#reset-login').count(), 1);
  await secret.fill(password);
  await next.click();
  await finish();
  console.log('The remembered sign-in supported silent SSO and fresh authentication.');
  await page.context().clearCookies();
  await admin.users.update({ id }, { requiredActions: ['UPDATE_PASSWORD'] });
  await begin();
  await identify();
  await secret.fill(password);
  await next.click();
  await page.locator('#password-new').waitFor();
  const replacement = randomUUID();
  await page.locator('#password-new').fill(replacement);
  await page.locator('#password-confirm').fill(replacement);
  await page.locator('form:has(#password-new) [type=submit]').first().click();
  await finish();
  console.log('Password replacement completed the original authorization request.');
  await begin({ prompt: 'login' });
  assert.equal(await username.count(), 0);
  assert.equal(await secret.count(), 1);
  await secret.fill(replacement);
  await next.click();
  await finish();
  assert.ok(!(await page.context().cookies()).some((c) => c.name === 'KEYCLOAK_REMEMBER_ME'));
  console.log('Fresh authentication kept the active account and its session-only setting.');
  const provider = 'university';
  const remote = base + '/realms/master';
  const endpoint = remote + '/protocol/openid-connect/';
  await admin.identityProviders.create({
    providerId: 'oidc',
    alias: provider,
    enabled: true,
    config: {
      clientId: 'campus',
      clientSecret: randomUUID(),
      issuer: remote,
      authorizationUrl: endpoint + 'auth',
      tokenUrl: endpoint + 'token',
      jwksUrl: endpoint + 'certs',
    },
  });
  await admin.users.addToFederatedIdentity({
    id,
    federatedIdentityId: provider,
    federatedIdentity: { identityProvider: provider, userId: randomUUID(), userName: 'alice' },
  });
  await begin({ prompt: 'login' });
  assert.equal(await username.count(), 0);
  assert.equal(await secret.count(), 0);
  assert.equal(await page.locator('#social-university').count(), 1);
  assert.equal(await page.locator('#reset-login').count(), 1);
  await next.click();
  await secret.waitFor();
  assert.equal(await page.locator('#social-university').count(), 0);
  await secret.fill(replacement);
  await next.click();
  await finish();
  console.log('A linked account could choose a provider or continue to its password.');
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
    error.stack?.split('\n').find((l) => l.includes('username-first.mjs')),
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
