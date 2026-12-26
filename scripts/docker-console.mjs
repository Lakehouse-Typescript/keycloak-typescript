import { readFile } from 'node:fs/promises';
import { unzipSync } from 'fflate';
import { parse } from 'yaml';
import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';
import { fixture } from '../test/fixture.mjs';
let browser, local;
try {
  local = await fixture(null, {
    consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles',
    features: ['docker'],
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
  const service = 'registry.example.org:5000';
  const { id } = await admin.clients.create({ clientId: service, protocol: 'docker-v2' });
  await page.goto(root + 'clients/' + id + '/settings');
  await page.getByText(service, { exact: true }).first().waitFor();
  await page.getByRole('button', { name: 'Action', exact: true }).click();
  await page.getByText('Download adapter config', { exact: true }).click();
  const dialog = page.getByRole('dialog');
  await dialog.waitFor();
  const format = dialog.getByRole('button', { name: 'Format option', exact: true });
  await format.click();
  await page.getByText('Registry Config File', { exact: true }).click();
  const details = dialog.getByRole('textbox');
  await details.waitFor();
  await page.waitForFunction(() => document.querySelector('[role=dialog] textarea')?.value.includes('auth:'));
  const yaml = parse(await details.inputValue());
  assert.equal(yaml.auth.token.service, service);
  assert.equal(yaml.auth.token.issuer, baseUrl + '/realms/master');
  await format.click();
  await page.getByText('Variable Override', { exact: true }).click();
  await page.waitForFunction(() =>
    document.querySelector('[role=dialog] textarea')?.value.includes('REGISTRY_AUTH_TOKEN_SERVICE'),
  );
  assert.ok((await details.inputValue()).includes('REGISTRY_AUTH_TOKEN_SERVICE=' + service));
  await format.click();
  const loaded = page.waitForRequest((r) =>
    new URL(r.url()).pathname.endsWith('/providers/docker-v2-compose-yaml'),
  );
  await page.getByText('Docker Compose YAML', { exact: true }).click();
  await details.waitFor({ state: 'hidden' });
  const archive = await (await loaded).response();
  assert.equal(archive.status(), 200);
  await archive.finished();
  // The console commits the downloaded array buffer after its format picker changes.
  await page.evaluate(
    () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))),
  );
  const downloaded = page.waitForEvent('download');
  await dialog.getByRole('button', { name: 'Download', exact: true }).click();
  const download = await downloaded;
  assert.equal(download.suggestedFilename(), 'keycloak-docker-compose-yaml.zip');
  const bytes = await readFile(await download.path());
  assert.ok(bytes.equals(await archive.body()));
  const files = unzipSync(bytes);
  assert.ok(files['keycloak-docker-compose-yaml/certs/localhost_trust_chain.pem']);
  assert.deepEqual(errors, []);
  console.log('Chrome previewed both registry configurations and downloaded the Compose archive.');
} finally {
  await browser?.close();
  await local?.server.close();
}
