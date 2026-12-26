import { bindLimit, limits, deny, evict, provider } from '../test/session-count.mjs';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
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
const realm = 'session-count-' + randomUUID();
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
  for (const clientId of ['one', 'two'])
    await admin.clients.create({
      clientId,
      secret: client_secret,
      directAccessGrantsEnabled: true,
      redirectUris: [redirect_uri],
    });
  await admin.realms.update({ realm }, { eventsEnabled: true });
  const api = admin.authenticationManagement;
  const desc = await api.getConfigDescription({ providerId: provider });
  assert.deepEqual(
    desc.properties.map((p) => [p.name, p.type, p.defaultValue ?? null]),
    [
      ['userRealmLimit', 'String', '3'],
      ['userClientLimit', 'String', '0'],
      ['behavior', 'List', deny],
      ['errorMessage', 'String', null],
    ],
  );
  assert.deepEqual(desc.properties[2].options, [deny, evict]);
  const direct = await bindLimit(admin, realm, 'direct grant', limits(2, 1, deny, 'Close a session first'));
  const grant = (client_id = 'one') =>
    post(root + 'token', { grant_type: 'password', client_id, client_secret, username: 'alice', password });
  const refresh = (client_id, value) =>
    post(root + 'token', { grant_type: 'refresh_token', client_id, client_secret, refresh_token: value });
  const sessions = () => admin.users.listSessions({ id });
  const success = async (response) => {
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.ok(result.refresh_token);
    return result;
  };
  if (!REFERENCE_URL) {
    await direct(limits(1, 0));
    const results = await Promise.all([grant(), grant('two'), grant()]);
    assert.deepEqual(results.map((r) => r.status).sort(), [200, 403, 403]);
    assert.equal((await sessions()).length, 1);
    await admin.users.logout({ id });
    await direct(limits(2, 1, deny, 'Close a session first'));
    console.log('Competing direct grants share the final realm slot');
  }
  const first = await success(await grant());
  const refused = await grant();
  assert.equal(refused.status, 403);
  assert.match(refused.headers.get('content-type'), /^text\/html/);
  assert.ok((await refused.text()).includes('Close a session first'));
  assert.equal((await sessions()).length, 1);
  const second = await success(await grant('two'));
  assert.equal((await grant('two')).status, refused.status);
  assert.equal((await sessions()).length, 2);
  console.log('Realm and client limits deny new direct grants');
  await direct(limits(2, 1, evict));
  const third = await success(await grant('two'));
  assert.equal((await refresh('two', second.refresh_token)).status, 400);
  const active = await success(await refresh('one', first.refresh_token));
  assert.equal((await sessions()).length, 2);
  await direct(limits(1, 0, evict));
  await success(await grant());
  assert.equal((await sessions()).length, 1);
  assert.equal((await refresh('one', active.refresh_token)).status, 400);
  assert.equal((await refresh('two', third.refresh_token)).status, 400);
  const events = await admin.realms.findEvents({ realm });
  assert.ok(events.filter((e) => e.type === 'LOGOUT').length >= 3);
  assert.ok(events.some((e) => e.type === 'LOGIN_ERROR' && e.error === 'generic_authentication_error'));
  console.log('Client-first and multi-session eviction, refresh and events passed');
  await direct(limits(-1, 0));
  await success(await grant());
  assert.equal((await sessions()).length, 2);
  await admin.users.logout({ id });
  const browserLimit = await bindLimit(admin, realm, 'browser', limits(1, 0, deny, 'Close a session first'));
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  const login = async (page, client_id = 'one', sso = false, force = false) => {
    page.setDefaultTimeout(15000);
    await page.goto(
      root +
        'auth?' +
        new URLSearchParams({
          client_id,
          redirect_uri,
          response_type: 'code',
          scope: 'openid',
          state: 'count',
          ...(force ? { prompt: 'login' } : {}),
        }),
    );
    if (!sso) {
      if ((await page.locator('#username').isVisible()) && (await page.locator('#username').isEditable()))
        await page.locator('#username').fill('alice');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
    }
  };
  const exchange = async (page, client_id = 'one') => {
    await page.waitForURL(redirect_uri + '*', { timeout: 15000 });
    const code = new URL(page.url()).searchParams.get('code');
    assert.ok(code);
    return success(
      await post(root + 'token', {
        client_id,
        client_secret,
        redirect_uri,
        grant_type: 'authorization_code',
        code,
      }),
    );
  };
  const original = await browser.newPage();
  await login(original);
  const a = await exchange(original);
  const [shared] = await sessions();
  await login(original, 'two', true);
  const b = await exchange(original, 'two');
  const grouped = await sessions();
  assert.equal(grouped.length, 1);
  assert.equal(grouped[0].id, shared.id);
  assert.deepEqual(Object.values(grouped[0].clients).sort(), ['one', 'two']);
  const clientId = Object.keys(grouped[0].clients).find((key) => grouped[0].clients[key] === 'one');
  await login(original, 'one', true);
  await exchange(original);
  assert.equal((await admin.clients.getSessionCount({ id: clientId })).count, 1);
  const [clientView] = await admin.clients.listSessions({ id: clientId });
  assert.equal(clientView.id, shared.id);
  assert.deepEqual(Object.values(clientView.clients).sort(), ['one', 'two']);
  await login(original, 'one', false, true);
  await exchange(original);
  assert.deepEqual(
    (await sessions()).map((s) => s.id),
    [shared.id],
  );
  console.log('Forced reauthentication preserves the existing sign-in');
  const other = await browser.newPage();
  const response = other.waitForResponse(
    (r) => r.request().method() === 'POST' && r.url().includes('/login-actions/'),
    { timeout: 15000 },
  );
  await login(other);
  assert.equal((await response).status(), 403);
  assert.ok((await other.locator('body').innerText()).includes('Close a session first'));
  await browserLimit(limits(1, 0, evict));
  await login(other);
  await exchange(other);
  assert.equal((await refresh('one', a.refresh_token)).status, 400);
  assert.equal((await refresh('two', b.refresh_token)).status, 400);
  assert.equal((await sessions()).length, 1);
  await login(other, 'two', true);
  const last = await exchange(other, 'two');
  const [online] = await sessions();
  await admin.realms.deleteSession({ realm, session: online.id, isOffline: false });
  assert.equal((await sessions()).length, 0);
  assert.equal((await refresh('two', last.refresh_token)).status, 400);
  console.log('Browser denial and eviction of a shared sign-in across two clients passed');
} catch (error) {
  console.error(
    error.name,
    error.response?.status,
    error.message.split('\n')[0],
    error.stack?.split('\n').find((l) => l.includes('session-count.mjs')),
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
