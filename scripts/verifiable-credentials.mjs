import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { fixture, masterAdmin, tenant } from '../test/fixture.mjs';
import { vcContract } from '../test/verifiable-credentials-contract.mjs';
const {
  REFERENCE_URL: url,
  REFERENCE_USER: user,
  REFERENCE_PASSWORD: password,
  TEST_DB_TYPE: type,
  TEST_DB_URL: db,
  TEST_ADMIN_PASSWORD: bootstrap,
} = process.env;
const consoleCheck = process.argv.includes('--console');
async function check(admin, withConsole) {
  await vcContract(admin, true, withConsole);
  if (withConsole) await checkConsole(admin);
}
let local;
try {
  if (url) {
    if (!['localhost', '127.0.0.1'].includes(new URL(url).hostname) || !user || !password)
      throw Error('Use a disposable loopback reference server');
    await check(await masterAdmin(url, user, password), consoleCheck);
  } else {
    if (
      (type || db) &&
      (!['postgres', 'mysql'].includes(type) || !db || !new URL(db).pathname.endsWith('_test') || !bootstrap)
    )
      throw Error('Use a dedicated SQL test database and administrator');
    local = await fixture(null, {
      features: ['oid4vc-vci'],
      ...(type
        ? { storage: { type, url: db }, bootstrapAdmin: { username: 'local-check', password: bootstrap } }
        : {}),
      ...(consoleCheck ? { consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles' } : {}),
    });
    await check(local.admin, consoleCheck);
  }
} finally {
  await local?.server.close();
}

async function checkConsole(admin) {
  const { chromium } = await import('playwright-core');
  const realm = 'cards-' + randomUUID();
  const { id, password } = await tenant(admin, realm);
  const name = 'oid4vc_natural_person_jwt';
  const endpoint = admin.baseUrl + '/admin/realms/' + realm + '/users/' + id + '/vc/credentials';
  let browser;
  try {
    await admin.realms.update({ realm }, { verifiableCredentialsEnabled: true });
    const headers = {
      authorization: 'Bearer ' + (await admin.getAccessToken()),
      'content-type': 'application/json',
    };
    assert.equal(
      (
        await fetch(endpoint, {
          method: 'POST',
          headers,
          body: JSON.stringify({ credentialScopeName: name }),
        })
      ).status,
      200,
    );
    browser = await chromium.launch({
      executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
      headless: true,
    });
    const page = await browser.newPage();
    page.setDefaultTimeout(18000);
    const errors = [];
    page.on('pageerror', (e) => errors.push(e.message));
    await page.goto(admin.baseUrl + '/realms/' + realm + '/account/');
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    await page.getByRole('link', { name: /Verifiable credentials/i }).click();
    const row = page.locator('#credential-' + name);
    await row.waitFor();
    const button = row.getByRole('button', { name: /revoke/i });
    const dialog = page.getByRole('dialog');
    await button.click();
    await dialog.getByRole('button', { name: /cancel/i }).click();
    await dialog.waitFor({ state: 'detached' });
    await button.click();
    const response = page.waitForResponse(
      (r) =>
        r.request().method() === 'DELETE' &&
        new URL(r.url()).pathname.endsWith('/verifiable-credentials/' + name),
    );
    await dialog.getByRole('button', { name: /revoke/i }).click();
    assert.equal((await response).status(), 204);
    await row.waitFor({ state: 'detached' });
    assert.deepEqual(await (await fetch(endpoint, { headers })).json(), []);
    assert.deepEqual(errors, []);
    console.log('Account console showed the grant, cancelled the first revocation and confirmed the second');
  } finally {
    await browser?.close();
    admin.setConfig({ realmName: 'master' });
    await admin.realms.del({ realm });
  }
}
