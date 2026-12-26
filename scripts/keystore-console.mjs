import { readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';

import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';
import { fixture } from '../test/fixture.mjs';
let browser, local;
try {
  local = await fixture(null, {
    consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles',
    javaKeyStores: { bouncyCastleProvider: process.env.TEST_BCPROV_JAR },
  });
  const { admin, baseUrl, bootstrapAdmin } = local;
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  const page = await browser.newPage();
  page.setDefaultTimeout(23000);
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));
  page.on('response', (r) => {
    if (r.status() >= 400) errors.push(r.status() + ' ' + new URL(r.url()).pathname);
  });
  await page.goto(baseUrl + '/admin/master/console/');
  await page.locator('#username').fill(bootstrapAdmin.username);
  await page.locator('#password').fill(bootstrapAdmin.password);
  await page.locator('#kc-login').click();
  await page.getByText('Welcome to master', { exact: true }).waitFor();
  const root = baseUrl + '/admin/master/console/#/master/';
  for (const format of process.env.TEST_BCPROV_JAR ? ['JKS', 'BCFKS'] : ['JKS']) {
    const clientId = 'documents-' + format.toLowerCase();
    const { id } = await admin.clients.create({ clientId, clientAuthenticatorType: 'client-jwt' });
    await page.goto(root + 'clients/' + id + '/keys');
    await page.getByText(clientId, { exact: true }).first().waitFor();
    const button = (name) => page.getByRole('button', { name, exact: true });
    const dialog = page.getByRole('dialog');
    await button('Generate RSA keys').click();
    await dialog.waitFor();
    await button('Archive format').click();
    await page.getByRole('option', { name: format, exact: true }).click();
    await button('Key size').click();
    await page.getByText('2048', { exact: true }).last().click();
    const password = randomUUID();
    const text = (name) => dialog.getByRole('textbox', { name, exact: true });
    await text('Key password').fill(randomUUID());
    await text('Store password').fill(password);
    const pending = page.waitForEvent('download');
    await button('Generate').click();
    const download = await pending;
    await dialog.waitFor({ state: 'hidden' });
    const bytes = await readFile(await download.path());
    assert.equal(download.suggestedFilename(), 'keystore.' + format.toLowerCase());
    const ref = { id, attr: 'jwt.credential' };
    const before = await admin.clients.getKeyInfo(ref);
    assert.ok(before.certificate && !before.privateKey);
    await admin.clients.generateAndDownloadKey(ref, {
      format: 'PKCS12',
      keySize: 2048,
      storePassword: randomUUID(),
      keyPassword: randomUUID(),
    });
    assert.notEqual((await admin.clients.getKeyInfo(ref)).certificate, before.certificate);
    await button('Import').click();
    await dialog.waitFor();
    await button('Archive format').click();
    await page.getByRole('option', { name: format, exact: true }).click();
    await dialog.locator('input[type=file]').setInputFiles({
      name: download.suggestedFilename(),
      mimeType: 'application/octet-stream',
      buffer: bytes,
    });
    await text('Key alias').fill(clientId);
    await text('Store password').fill(password);
    const uploaded = page.waitForResponse((r) => r.url().includes('/certificates/jwt.credential/upload'));
    await dialog.getByRole('button', { name: 'Import', exact: true }).click();
    assert.equal((await uploaded).status(), 200);
    await dialog.waitFor({ state: 'hidden' });
    assert.deepEqual(await admin.clients.getKeyInfo(ref), before);
    assert.deepEqual(errors, []);
    console.log('Chrome generated, downloaded and reimported a ' + format + ' archive.');
  }
} finally {
  await browser?.close();
  await local?.server.close();
}
