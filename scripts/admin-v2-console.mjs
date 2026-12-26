import { adminCall } from '../test/client-policy-contract.mjs';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { chromium } from 'playwright-core';
import { tenant } from '../test/fixture.mjs';

export async function adminConsole(admin, { username, password }) {
  const realm = 'permissions-' + randomUUID();
  const alice = await tenant(admin, realm);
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

    await admin.realms.update({ realm }, { adminPermissionsEnabled: true });
    const { adminPermissionsClient: owner } = await admin.realms.findOne({ realm });
    const api = 'clients/' + owner.id + '/authz/resource-server/';
    const policy = await adminCall(
      admin,
      realm,
      api + 'policy/user',
      { type: 'user', name: 'Alice reporting', users: [alice.id] },
      'POST',
    );
    assert.equal(policy.status, 201);
    const permission = await adminCall(
      admin,
      realm,
      api + 'permission/scope',
      {
        type: 'scope',
        name: 'Read accounts',
        resourceType: 'Users',
        scopes: ['view'],
        policies: [policy.data.id],
      },
      'POST',
    );
    assert.equal(permission.status, 201);
    await page.goto(admin.baseUrl + '/admin/master/console/#/' + realm + '/permissions');
    await page.reload();
    const row = page.getByRole('row').filter({ hasText: 'Read accounts' });
    await row.waitFor();
    assert.match(await row.innerText(), /Users.*View/s);
    await row.getByText('Read accounts', { exact: true }).click();
    await page.getByText('Alice reporting', { exact: true }).waitFor();
    await page.locator('#description').fill('Reporting team access');
    const changed = page.waitForResponse(
      (r) => r.request().method() === 'PUT' && r.url().includes('/permission/scope/' + permission.data.id),
    );
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    assert.ok((await changed).ok());
    const read = await adminCall(admin, realm, api + 'permission/scope/' + permission.data.id);
    assert.equal(read.data.description, 'Reporting team access');
    const linked = await adminCall(
      admin,
      realm,
      api + 'permission/' + permission.data.id + '/associatedPolicies',
    );
    assert.deepEqual(
      linked.data.map((p) => p.id),
      [policy.data.id],
    );
    assert.equal(read.data.resourceType, 'Users');
    await page.goto(admin.baseUrl + '/admin/master/console/#/' + realm + '/permissions');
    await page.reload();
    await page.getByText('Reporting team access', { exact: true }).first().waitFor();

    assert.deepEqual(errors, []);
  } finally {
    await browser?.close();
    await admin.realms.del({ realm });
  }
}
