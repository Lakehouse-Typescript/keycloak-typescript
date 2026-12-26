import { decodeJwt } from 'jose';
import { setTimeout as delay } from 'node:timers/promises';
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
const realm = 'timeouts-' + randomUUID();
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

  const clients = {};
  for (const clientId of ['one', 'two'])
    clients[clientId] = (
      await admin.clients.create({
        clientId,
        secret: client_secret,
        redirectUris: [redirect_uri],
        attributes: {
          'client.session.max.lifespan': clientId === 'one' ? '10' : '30',
          'client.session.idle.timeout': clientId === 'one' ? '3' : '20',
        },
      })
    ).id;
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  const page = await browser.newPage();
  const auth = async (client_id, silent = true) => {
    await page.goto(
      root +
        'auth?' +
        new URLSearchParams({
          client_id,
          redirect_uri,
          response_type: 'code',
          scope: 'openid',
          ...(silent ? { prompt: 'none' } : {}),
        }),
    );
    if (!silent) {
      await page.locator('#username').fill('alice');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
    }
    await page.waitForURL(redirect_uri + '*', { timeout: 15000 });
    const code = new URL(page.url()).searchParams.get('code');
    assert.ok(code);
    const r = await post(root + 'token', {
      client_id,
      client_secret,
      redirect_uri,
      code,
      grant_type: 'authorization_code',
    });
    assert.equal(r.status, 200);
    return r.json();
  };
  const info = async (r) =>
    (await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + r.access_token } })).status;
  const a = await auth('one', false);
  async function probe(expected, status) {
    const sessions = await admin.users.listSessions({ id });
    assert.equal(sessions.length, 1);
    assert.equal(sessions[0].id, a.session_state);
    assert.deepEqual(Object.values(sessions[0].clients).sort(), expected);
    assert.equal((await admin.clients.getSessionCount({ id: clients.one })).count, 1);
    assert.equal(await info(a), status);
  }
  await probe(['one'], 200);
  assert.ok(a.expires_in >= 8 && a.expires_in <= 10);
  assert.ok(a.refresh_expires_in <= 3 && a.refresh_expires_in > 0);
  await delay(4100);
  assert.ok(decodeJwt(a.access_token).exp > Date.now() / 1000);
  await probe([], 401);
  const expired = await post(root + 'token', {
    client_id: 'one',
    client_secret,
    grant_type: 'refresh_token',
    refresh_token: a.refresh_token,
  });
  assert.equal(expired.status, 400);
  console.log('Client idle expiry preserves the browser sign-in and closes access and renewal');
  const b = await auth('two');
  const c = await auth('one');
  for (const r of [b, c]) assert.equal(r.session_state, a.session_state);
  assert.ok(b.expires_in >= 28 && b.expires_in <= 30);
  assert.ok(c.expires_in >= 8 && c.expires_in <= 10);
  await delay(4100);
  const repeated = await auth('two');
  assert.equal(repeated.session_state, a.session_state);
  assert.equal(decodeJwt(repeated.access_token).exp, decodeJwt(b.access_token).exp);
  assert.equal(await info(c), 401);
  await probe(['two'], 401);
  const d = await auth('one');
  assert.equal(d.session_state, a.session_state);
  assert.equal(await info(d), 200);
  assert.equal(await info(b), 200);
  console.log('Silent sign-in starts a fresh client session and retains the active sibling deadline');
} catch (error) {
  console.error(
    error.name,
    error.response?.status,
    error.message.split('\n')[0],
    error.stack?.split('\n').find((l) => l.includes('session-timeouts.mjs')),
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
