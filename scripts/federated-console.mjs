import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';
import { fixture } from '../test/fixture.mjs';
import { authority, setup } from '../test/federated-client-contract.mjs';
const keys = await authority();
let browser, local;
try {
  local = await fixture(null, {
    consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles',
    identityProviderOrigins: [keys.origin],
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
  const f = await setup(admin, keys, 'master');
  await admin.identityProviders.create(f.kube);
  const { id } = await admin.clients.create(f.client('workload-web', 'cluster', f.subject));
  await page.goto(baseUrl + '/admin/master/console/');
  await page.locator('#username').fill(bootstrapAdmin.username);
  await page.locator('#password').fill(bootstrapAdmin.password);
  await page.locator('#kc-login').click();
  await page.getByText('Welcome to master', { exact: true }).waitFor();
  const root = baseUrl + '/admin/master/console/#/master/';
  await page.goto(root + 'clients/' + id + '/credentials');
  await page.getByText('Federated subject', { exact: false }).first().waitFor();
  const subjectField = page.locator('input[name$="subject"],input[name$="sub"]');
  assert.equal(await subjectField.inputValue(), f.subject);
  assert.equal(await page.locator('input[name$="issuer"]').inputValue(), 'cluster');
  const changed = 'system:serviceaccount:team:replacement';
  await subjectField.fill(changed);
  const saved = page.waitForResponse(
    (r) => r.request().method() === 'PUT' && new URL(r.url()).pathname.endsWith('/clients/' + id),
  );
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  assert.equal((await saved).status(), 204);
  assert.equal((await admin.clients.findOne({ id })).attributes['jwt.credential.sub'], changed);
  const issue = async (sub) => f.call(await f.sign({ iss: f.kube.config.issuer, sub }));
  assert.equal((await issue(f.subject)).status, 401);
  assert.equal((await issue(changed)).status, 200);
  assert.deepEqual(errors, []);
  console.log('Chrome changed the federated subject and authentication switched to the new workload.');
} finally {
  await browser?.close();
  await local?.server.close();
  await keys.close();
}
