import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { chromium } from 'playwright-core';
import { tenant, post } from '../test/fixture.mjs';
import { mobile, desktop } from '../test/account-devices-contract.mjs';
export async function deviceConsole(admin) {
  const realm = 'screens-' + randomUUID();
  const { password } = await tenant(admin, realm);
  let browser;
  try {
    const issuer = admin.baseUrl + '/realms/' + realm;
    const client_id = 'mobile-app';
    await admin.clients.create({
      clientId: client_id,
      name: 'Photo Sync',
      publicClient: true,
      directAccessGrantsEnabled: true,
    });
    const login = await post(
      issuer + '/protocol/openid-connect/token',
      { grant_type: 'password', client_id, username: 'alice', password, scope: 'openid offline_access' },
      { 'user-agent': mobile },
    );
    assert.equal(login.status, 200);
    const offline = await login.json();
    browser = await chromium.launch({
      executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
      headless: true,
    });
    const page = await browser.newPage({ userAgent: desktop });
    page.setDefaultTimeout(18000);
    const errors = [];
    page.on('pageerror', (e) => errors.push(e.message));
    await page.goto(issuer + '/account/');
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    await page.getByRole('textbox', { name: 'First name' }).waitFor();
    await page.getByRole('button', { name: 'Account security' }).click();
    await page.getByRole('link', { name: /Device activity/i }).click();
    await page.getByRole('heading', { name: /Device activity/i }).waitFor();
    const list = page.getByRole('list', { name: 'Signed in devices' });
    const side = list.getByRole('region').filter({ hasText: 'Mobile Safari/18.2' });
    const current = list.getByRole('region').filter({ hasText: 'Current session' });
    await side.getByText('Photo Sync', { exact: true }).waitFor();
    assert.ok((await current.innerText()).includes('Chrome/130.0.6723'));
    await side.getByRole('button', { name: 'Sign out', exact: true }).click();
    const response = page.waitForResponse(
      (r) =>
        r.request().method() === 'DELETE' &&
        new URL(r.url()).pathname.endsWith('/sessions/' + offline.session_state),
    );
    await page.getByRole('dialog').getByRole('button', { name: 'Confirm', exact: true }).click();
    assert.equal((await response).status(), 204);
    await side.waitFor({ state: 'detached' });
    await page.reload();
    await current.waitFor();
    assert.equal(await list.getByRole('region').count(), 1);
    const after = await post(issuer + '/protocol/openid-connect/token', {
      grant_type: 'refresh_token',
      client_id,
      refresh_token: offline.refresh_token,
    });
    assert.equal(after.status, 400);
    assert.equal((await after.json()).error, 'invalid_grant');
    assert.deepEqual(errors, []);
    console.log('Chrome kept the current browser signed in and removed the offline device.');
    assert.equal(
      (await admin.clients.find({ clientId: 'account-console' }))[0].name,
      '${client_account-console}',
    );
    assert.ok((await current.getByRole('definition').nth(2).innerText()).trim());
    const root = issuer + '/protocol/openid-connect/';
    const redirect_uri = root + 'certs';
    async function authorize(client_id, scope) {
      const client_secret = randomUUID();
      await admin.clients.create({
        clientId: client_id,
        name: client_id,
        secret: client_secret,
        redirectUris: [redirect_uri],
      });
      await page.goto(
        root + 'auth?' + new URLSearchParams({ client_id, scope, redirect_uri, response_type: 'code' }),
      );
      await page.waitForURL((url) => url.origin + url.pathname === redirect_uri);
      const code = new URL(page.url()).searchParams.get('code');
      assert.ok(code);
      const exchanged = await post(root + 'token', {
        grant_type: 'authorization_code',
        client_id,
        client_secret,
        code,
        redirect_uri,
      });
      assert.equal(exchanged.status, 200);
      return exchanged.json();
    }
    const online = await authorize('reader', 'openid');
    const linked = await authorize('backup', 'openid offline_access');
    assert.equal(linked.session_state, online.session_state);
    for (const grant of [online, linked]) {
      const headers = { authorization: 'Bearer ' + grant.access_token, accept: 'application/json' };
      const sessions = await (await fetch(issuer + '/account/sessions', { headers })).json();
      const devices = await (await fetch(issuer + '/account/sessions/devices', { headers })).json();
      const names = (s) => s.clients.map((c) => c.clientId).sort();
      const [browser] = sessions;
      assert.equal(sessions.length, 1);
      assert.equal(browser.id, online.session_state);
      assert.deepEqual(names(browser), ['account-console', 'backup', 'reader']);
      assert.equal(!!browser.current, grant === online);
      assert.equal(devices.length, 1);
      assert.equal(devices[0].sessions.length, 2);
      assert.ok(devices[0].current);
      for (const entry of devices[0].sessions) {
        assert.equal(entry.id, online.session_state);
        assert.equal(entry.browser, 'Chrome/130.0.6723');
        const offlineEntry = entry.clients.length === 1;
        assert.deepEqual(names(entry), offlineEntry ? ['backup'] : names(browser));
        assert.equal(!!entry.current, offlineEntry === (grant === linked));
      }
    }
    console.log('Online and offline device entries keep separate current flags and a shared browser ID.');
  } finally {
    await browser?.close();
    await admin.realms.del({ realm });
  }
}
