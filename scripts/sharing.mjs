import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { chromium } from 'playwright-core';
import { fixture, masterAdmin } from '../test/fixture.mjs';
import { sharingFixture } from '../test/sharing-contract.mjs';
const { REFERENCE_URL: base, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
if (base && !['127.0.0.1', 'localhost', '[::1]'].includes(new URL(base).hostname))
  throw Error('Use a loopback reference server');
const local = base
  ? null
  : await fixture(null, { consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles' });
const admin = local?.admin ?? (await masterAdmin(base, REFERENCE_USER, REFERENCE_PASSWORD));
const realm = 'share-' + randomUUID();
let browser;
try {
  const { update, request, direct, issuer, alice, bobpass, resource } = await sharingFixture(admin, realm);
  await update(true);
  assert.equal((await request(['view']))[0], 403);
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  const signIn = async (username, password) => {
    const page = await browser.newPage({ locale: 'en-US' });
    page.setDefaultTimeout(10000);
    page.on('pageerror', (err) => console.error(err.message.slice(0, 100)));
    await page.goto(issuer + '/account/');
    await page.locator('#username').fill(username);
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    await page.getByRole('link', { name: /Resources/i }).click();
    await page.getByTestId('myResources').waitFor();
    return page;
  };
  const owner = await signIn('alice', alice.password);
  const report = owner.getByRole('row').filter({ hasText: 'Report' });
  await report.getByRole('button', { name: '1', exact: true }).click();
  const dialog = owner.getByRole('dialog');
  await dialog.getByText('bob@example.org').waitFor();
  await dialog.getByText('view', { exact: true }).waitFor();
  const decision = owner.waitForResponse(
    (r) =>
      r.request().method() === 'PUT' && new URL(r.url()).pathname.endsWith('/' + resource + '/permissions'),
  );
  await dialog.getByRole('button', { name: 'Accept', exact: true }).click();
  assert.equal((await decision).status(), 204);
  assert.equal((await direct())[0], 200);
  assert.equal((await direct(resource + '#edit'))[0], 403);
  const reader = await signIn('bob', bobpass);
  await reader.getByTestId('sharedWithMe').click();
  const shared = reader.getByRole('row').filter({ hasText: 'Report' });
  await shared.getByText('view', { exact: true }).waitFor();
  assert.equal(await shared.getByText('edit', { exact: true }).count(), 0);
  console.log('Account console approved a pending request and showed the recipient only the granted scope');
} finally {
  await browser?.close();
  try {
    await admin.realms.del({ realm });
  } finally {
    await local?.server.close();
  }
}
