import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { chromium } from 'playwright-core';
import { tenant } from '../test/fixture.mjs';

export async function microprofileConsole(admin, { username, password }) {
  const realm = 'scopes-' + randomUUID();
  await tenant(admin, realm);
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
      headless: true,
    });
    const page = await browser.newPage();
    page.setDefaultTimeout(16000);
    const errors = [];
    page.on('pageerror', (e) => errors.push(e.message));
    page.on('response', (r) => {
      if (r.status() >= 400) errors.push(r.status() + ' ' + new URL(r.url()).pathname);
    });
    await page.goto(admin.baseUrl + '/admin/master/console/');
    await page.locator('#username').fill(username);
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    await page.getByRole('link', { name: 'Groups', exact: true }).first().waitFor();
    const scopes = await admin.clientScopes.find();
    for (const [scope, names] of [
      ['microprofile-jwt', ['groups', 'upn']],
      ['service_account', ['Client ID', 'Client Host', 'Client IP Address']],
    ]) {
      const { id } = scopes.find((s) => s.name === scope);
      await page.goto(
        admin.baseUrl + '/admin/master/console/#/' + realm + '/client-scopes/' + id + '/mappers',
      );
      await page.reload();
      for (const name of names) await page.getByRole('link', { name, exact: true }).waitFor();
    }
    assert.deepEqual(errors, []);
  } finally {
    await browser?.close();
    await admin.realms.del({ realm });
  }
}
