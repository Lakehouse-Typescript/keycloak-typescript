import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';
import { alias, redirect_uri } from './recovery-fixture.mjs';

export async function verifyRecovery({ issuer, password, codes }) {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  try {
    const page = await browser.newPage();
    await page.route(redirect_uri + '*', (route) => route.fulfill({ body: 'Signed in' }));
    const login = async (code, rotate) => {
      await page.context().clearCookies();
      await page.goto(
        issuer.href +
          '/protocol/openid-connect/auth?' +
          new URLSearchParams({
            client_id: 'app',
            redirect_uri,
            response_type: 'code',
            scope: 'openid',
            ...(rotate ? { kc_action: alias } : {}),
          }),
      );
      await page.locator('#username').fill('alice');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
      await page.locator('[name=recoveryCodeInput]').fill(code);
      await page.locator('#kc-recovery-code-login-form [type=submit]').first().click();
    };
    const done = async () => {
      await page.waitForURL(redirect_uri + '*');
      assert.ok(new URL(page.url()).searchParams.has('code'));
    };
    await login(codes[1], true);
    const items = page.locator('#kc-recovery-codes-list li');
    await items.first().waitFor();
    const replacement = (await items.allTextContents()).map((c) => c.trim());
    assert.equal(new Set(replacement).size, 12);
    await page.locator('#kcRecoveryCodesConfirmationCheck').check();
    await page.locator('#saveRecoveryAuthnCodesBtn').click();
    await done();
    await login(replacement[0], false);
    await done();
    return replacement;
  } finally {
    await browser.close();
  }
}
