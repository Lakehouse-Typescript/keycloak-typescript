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
export async function logoutFixture(run, handler, externalProvider = false) {
  const realm = 'logout-' + randomUUID();
  const callback = createServer(handler ?? ((_, res) => res.end('Signed in')));
  let browser,
    server,
    sourceServer,
    admin,
    created = false;
  try {
    callback.listen(0, '127.0.0.1');
    await once(callback, 'listening');
    const origin = 'http://127.0.0.1:' + callback.address().port;
    const bootstrapAdmin = {
      username: REFERENCE_USER ?? 'local-check',
      password: REFERENCE_PASSWORD ?? TEST_ADMIN_PASSWORD ?? randomUUID(),
    };
    if (REFERENCE_URL && !['127.0.0.1', 'localhost'].includes(new URL(REFERENCE_URL).hostname))
      throw Error('Use a loopback reference');
    let sourceBase = REFERENCE_URL;
    if (externalProvider && !sourceBase) {
      sourceServer = await createKeycloakServer({ port: 0, clientAdminOrigins: [origin], bootstrapAdmin });
      sourceBase = await sourceServer.listen();
    }
    let base = externalProvider ? undefined : REFERENCE_URL;
    const local = externalProvider
      ? { username: 'local-check', password: TEST_ADMIN_PASSWORD ?? randomUUID() }
      : bootstrapAdmin;
    if (!base) {
      server = await createKeycloakServer({
        port: 0,
        clientAdminOrigins: [origin],
        clientRequestOrigins: [origin],
        clientSectorOrigins: [origin],
        identityProviderOrigins: sourceBase ? [new URL(sourceBase).origin] : [],
        bootstrapAdmin: local,
        ...(type ? { storage: { type, url } } : {}),
      });
      base = await server.listen();
    }
    admin = await masterAdmin(base, local.username, local.password);
    const sourceAdmin = externalProvider
      ? await masterAdmin(sourceBase, bootstrapAdmin.username, bootstrapAdmin.password)
      : admin;
    const { id, password } = await tenant(admin, realm);
    created = true;

    const redirect_uri = origin + '/finish';
    const root = base + '/realms/' + realm + '/protocol/openid-connect/';
    const client_secret = randomUUID();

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
    const submit = async (page) => {
      await page.locator('#username').fill('alice');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
      return exchange(page);
    };
    const cookies = async (page) =>
      (await page.context().cookies()).filter((c) =>
        ['KEYCLOAK_IDENTITY', 'KEYCLOAK_SESSION', 'KEYCLOAK_REMEMBER_ME'].includes(c.name),
      );

    const sessions = async () => (await admin.users.listSessions({ id })).map((s) => s.id);
    const logout = (page, fields) => page.goto(root + 'logout?' + new URLSearchParams(fields));

    await run({
      password,
      id,
      admin,
      sourceAdmin,
      realm,
      browser,
      root,
      origin,
      client_secret,
      redirect_uri,
      visit,
      exchange,
      submit,
      cookies,
      sessions,
      logout,
    });
  } catch (error) {
    console.error(
      error.name,
      error.response?.status,
      error.code,
      error.stack?.split('\n').find((l) => l.includes('/scripts/')),
    );
    process.exitCode = 1;
  } finally {
    await browser?.close();
    callback.close();
    try {
      if (created) await admin.realms.del({ realm });
    } finally {
      await Promise.all([server?.close(), sourceServer?.close()]);
    }
  }
}
