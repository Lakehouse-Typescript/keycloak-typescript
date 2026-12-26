import { strict as assert } from 'node:assert';
import { randomUUID, createHash } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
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
const realm = 'remember-' + randomUUID();
const callback = createServer((_, res) => res.end('Signed in'));
let browser,
  server,
  admin,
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
  const root = base + '/realms/' + realm + '/protocol/openid-connect/';
  const client_secret = randomUUID();

  const defaults = await admin.realms.findOne({ realm });
  assert.equal(defaults.rememberMe, false);
  assert.equal(defaults.ssoSessionIdleTimeoutRememberMe, 0);
  assert.equal(defaults.ssoSessionMaxLifespanRememberMe, 0);
  for (const clientId of ['one', 'two'])
    await admin.clients.create({
      clientId,
      secret: client_secret,
      redirectUris: [redirect_uri],
      attributes: { 'post.logout.redirect.uris': '+' },
    });
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  const visit = async (page, params = {}, client_id = 'one') => {
    page.setDefaultTimeout(8000);
    await page.goto(
      root +
        'auth?' +
        new URLSearchParams({ response_type: 'code', scope: 'openid', client_id, redirect_uri, ...params }),
    );
  };
  async function exchange(page, client_id = 'one') {
    await page.waitForURL(redirect_uri + '*');
    const code = new URL(page.url()).searchParams.get('code');
    assert.ok(code);
    const res = await post(root + 'token', {
      client_id,
      client_secret,
      grant_type: 'authorization_code',
      redirect_uri,
      code,
    });
    assert.equal(res.status, 200);
    return res.json();
  }
  const submit = async (page, checked) => {
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(password);
    if (checked !== undefined) await page.locator('#rememberMe').setChecked(checked);
    await page.locator('#kc-login').click();
    return exchange(page);
  };
  const cookies = async (page) =>
    (await page.context().cookies()).filter((c) =>
      ['KEYCLOAK_IDENTITY', 'KEYCLOAK_SESSION', 'KEYCLOAK_REMEMBER_ME'].includes(c.name),
    );
  const checkCookies = async (page, result, remember) => {
    const list = await cookies(page);
    const identity = list.find((c) => c.name === 'KEYCLOAK_IDENTITY');
    const status = list.find((c) => c.name === 'KEYCLOAK_SESSION');
    const hint = list.find((c) => c.name === 'KEYCLOAK_REMEMBER_ME');
    assert.ok(identity?.httpOnly);
    assert.equal(status?.httpOnly, false);
    assert.ok(status.value === createHash('sha384').update(result.session_state).digest('base64url'));
    assert.equal(identity.path, '/realms/' + realm + '/');
    if (remember) {
      assert.ok(Math.abs(identity.expires - Date.now() / 1000 - 600) < 10);
      assert.ok(hint?.httpOnly);
      assert.ok(Math.abs(hint.expires - Date.now() / 1000 - 31536000) < 10);
    } else {
      assert.equal(identity.expires, -1);
      assert.ok(!hint);
    }
  };
  const deadlines = (r, max, idle) => {
    assert.ok(r.expires_in <= max && r.expires_in >= max - 10);
    assert.ok(r.refresh_expires_in <= idle && r.refresh_expires_in >= idle - 5);
  };
  const info = async (r) =>
    (await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + r.access_token } })).status;
  const refresh = async (r) =>
    post(root + 'token', {
      grant_type: 'refresh_token',
      client_id: 'one',
      client_secret,
      refresh_token: r.refresh_token,
    });
  const sessions = async () => (await admin.users.listSessions({ id })).map((s) => s.rememberMe);
  const ordinary = await browser.newPage();
  await visit(ordinary);
  assert.equal(await ordinary.locator('#rememberMe').count(), 0);
  await admin.realms.update(
    { realm },
    {
      rememberMe: true,
      eventsEnabled: true,
      accessTokenLifespan: 900,
      ssoSessionIdleTimeout: 60,
      ssoSessionMaxLifespan: 120,
      ssoSessionIdleTimeoutRememberMe: 240,
      ssoSessionMaxLifespanRememberMe: 600,
    },
  );
  await visit(ordinary);
  const plain = await submit(ordinary, false);
  await checkCookies(ordinary, plain, false);
  deadlines(plain, 120, 60);
  assert.deepEqual(await sessions(), [false]);
  const page = await browser.newPage();
  await visit(page);
  const a = await submit(page, true);
  await checkCookies(page, a, true);
  deadlines(a, 600, 240);
  assert.deepEqual((await sessions()).sort(), [false, true]);
  const events = await admin.realms.findEvents({ realm, type: ['LOGIN'] });
  assert.equal(events.filter((e) => e.details?.remember_me === 'true').length, 1);
  const renewal = await refresh(a);
  assert.equal(renewal.status, 200);
  deadlines(await renewal.json(), 600, 240);
  console.log('Ordinary and remembered cookies, token renewal, login events and session lists passed');

  async function restore(from) {
    const target = await browser.newPage();
    await target.context().addCookies((await cookies(from)).filter((c) => c.expires > 0));
    return target;
  }
  const expired = await restore(ordinary);
  await visit(expired, { prompt: 'none' });
  assert.equal(new URL(expired.url()).searchParams.get('error'), 'login_required');
  const next = await restore(page);
  await visit(next, { prompt: 'none' }, 'two');
  const b = await exchange(next, 'two');
  assert.equal(b.session_state, a.session_state);
  deadlines(b, 600, 240);
  await checkCookies(next, b, true);
  await visit(next, { prompt: 'login' });
  assert.equal(await next.locator('#rememberMe').count(), 0);
  await next.locator('#password').fill(password);
  await next.locator('#kc-login').click();
  const again = await exchange(next);
  assert.equal(again.session_state, a.session_state);
  await checkCookies(next, again, true);
  await next.goto(
    root +
      'logout?' +
      new URLSearchParams({ id_token_hint: again.id_token, post_logout_redirect_uri: redirect_uri }),
  );
  await next.waitForURL(redirect_uri + '*');
  assert.equal((await cookies(next)).length, 0);
  assert.deepEqual(await sessions(), [false]);
  assert.equal(await info(a), 401);
  console.log('Restoring persistent cookies, silent sign-in, reauthentication and browser logout passed');

  await page.context().clearCookies({ name: 'KEYCLOAK_IDENTITY' });
  await visit(page);
  assert.equal(await page.locator('#username').inputValue(), 'alice');
  assert.ok(await page.locator('#rememberMe').isChecked());
  await visit(page, { login_hint: 'other' });
  assert.equal(await page.locator('#username').inputValue(), 'other');
  assert.ok(!(await page.locator('#rememberMe').isChecked()));
  const other = await browser.newPage();
  await visit(other);
  const c = await submit(other, true);
  await admin.realms.update({ realm }, { rememberMe: false });
  assert.equal(await info(c), 401);
  assert.equal(await info(plain), 200);
  await admin.realms.update({ realm }, { rememberMe: true });
  assert.equal(await info(c), 200);
  await admin.realms.update({ realm }, { rememberMe: false });
  assert.equal((await refresh(c)).status, 400);
  assert.deepEqual(await sessions(), [false]);
  await visit(other, { prompt: 'none' });
  assert.equal(new URL(other.url()).searchParams.get('error'), 'login_required');
  assert.ok(!(await cookies(other)).some((c) => c.name === 'KEYCLOAK_IDENTITY'));
  await admin.realms.update({ realm }, { rememberMe: true });
  assert.equal((await refresh(c)).status, 400);
  console.log('Login hint precedence and remembered session suspension and removal passed');

  const background = await browser.newPage();
  await visit(background, { scope: 'openid offline_access' });
  const off = await submit(background, true);
  const registered = (await admin.clients.find({ clientId: 'one' }))[0];
  const offline = await admin.clients.listOfflineSessions({ id: registered.id });
  assert.equal(offline.length, 1);
  assert.equal(offline[0].id, off.session_state);
  assert.equal(offline[0].rememberMe, true);
  await visit(background, { prompt: 'none' }, 'two');
  assert.equal(new URL(background.url()).searchParams.get('error'), 'login_required');
  await admin.realms.update({ realm }, { rememberMe: false });
  assert.equal((await refresh(off)).status, 400);
  await admin.realms.update(
    { realm },
    { rememberMe: true, clientSessionIdleTimeout: 160, clientSessionMaxLifespan: 240 },
  );
  await assert.rejects(
    admin.realms.update(
      { realm },
      { ssoSessionIdleTimeoutRememberMe: 30, ssoSessionMaxLifespanRememberMe: 90 },
    ),
    (e) => e.response?.status === 400,
  );
  console.log('Remembered offline grants and extended realm validation passed');
} catch (error) {
  console.error(
    error.name,
    error.response?.status,
    error.code,
    error.stack?.split('\n').find((l) => l.includes('remember-me.mjs')),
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
