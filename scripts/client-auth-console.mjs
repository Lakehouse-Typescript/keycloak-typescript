import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';
import { credential } from '../test/client-assertion-contract.mjs';
import { fixture, post } from '../test/fixture.mjs';
let browser, local;
try {
  local = await fixture(null, {
    consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles',
  });
  const { admin, baseUrl, bootstrapAdmin } = local;
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  const page = await browser.newPage();
  page.setDefaultTimeout(18000);
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));
  page.on('response', (r) => {
    if (r.status() >= 400) errors.push(r.status() + ' ' + new URL(r.url()).pathname);
  });
  const api = admin.authenticationManagement;
  const flow = 'Machine access';
  await api.copyFlow({ flow: 'clients', newName: flow });
  const shared = await credential(true);
  const issuer = baseUrl + '/realms/master';
  const clientId = 'reporting-service';
  await admin.clients.create({
    clientId,
    clientAuthenticatorType: shared.provider,
    serviceAccountsEnabled: true,
    secret: shared.secret,
    attributes: shared.attributes,
  });
  const token = async () =>
    post(issuer + '/protocol/openid-connect/token', {
      grant_type: 'client_credentials',
      ...(await shared.assertion(issuer, clientId)),
    });
  assert.equal((await token()).status, 200);
  await page.goto(baseUrl + '/admin/master/console/');
  await page.locator('#username').fill(bootstrapAdmin.username);
  await page.locator('#password').fill(bootstrapAdmin.password);
  await page.locator('#kc-login').click();
  await page.getByText('Welcome to master', { exact: true }).waitFor();
  await page.getByText('Authentication', { exact: true }).first().click();
  await page.getByText(flow, { exact: true }).first().waitFor();
  assert.ok(!(await page.locator('body').innerText()).includes('flow.undefined'));
  await page.getByText(flow, { exact: true }).first().click();
  const row = page.getByRole('row').filter({ hasText: 'Signed JWT with Client Secret' });
  await row.getByRole('button', { name: 'Alternative', exact: true }).click();

  const saved = page.waitForResponse(
    (r) => r.request().method() === 'PUT' && new URL(r.url()).pathname.endsWith('/executions'),
  );
  await page.getByText('Disabled', { exact: true }).last().click();
  assert.equal((await saved).status(), 204);
  await row.getByRole('button', { name: 'Disabled', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Action', exact: true }).click();
  await page.getByText('Bind flow', { exact: true }).click();
  const dialog = page.getByRole('dialog');
  await dialog.waitFor();
  await dialog.locator('#chooseBindingType').click();
  await page.getByText('Client authentication flow', { exact: true }).last().click();
  const bound = page.waitForResponse(
    (r) => r.request().method() === 'PUT' && new URL(r.url()).pathname.endsWith('/realms/master'),
  );
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  assert.equal((await bound).status(), 204);
  assert.equal((await admin.realms.findOne({ realm: 'master' })).clientAuthenticationFlow, flow);
  assert.equal((await token()).status, 401);
  await page.reload();
  await row.getByRole('button', { name: 'Disabled', exact: true }).waitFor();
  await admin.realms.update({ realm: 'master' }, { clientAuthenticationFlow: 'clients' });
  assert.equal((await token()).status, 200);
  assert.deepEqual(errors, []);
  console.log(
    'Chrome changed and bound a client authentication flow, verified persistence and restored service access.',
  );
} finally {
  await browser?.close();
  await local?.server.close();
}
