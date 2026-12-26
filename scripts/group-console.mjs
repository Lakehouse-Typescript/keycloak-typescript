import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { chromium } from 'playwright-core';
import { tenant } from '../test/fixture.mjs';

export async function groupConsole(admin, { username, password }) {
  const realm = 'teams-' + randomUUID();
  await tenant(admin, realm);
  let browser;
  try {
    const root = await admin.groups.create({ name: 'Engineering' });
    const parent = await admin.groups.createChildGroup(root, { name: 'Platform' });
    const child = await admin.groups.createChildGroup(parent, {
      name: 'Analytics',
      description: 'Data reports',
    });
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
    await page.goto(admin.baseUrl + '/admin/master/console/#/' + realm + '/groups');
    await page.reload();
    const text = (name) => page.getByText(name, { exact: true }).first();

    await text('Engineering').waitFor();
    const search = page.getByPlaceholder('Search group', { exact: true });
    await search.fill('Analytics');
    await search.press('Enter');
    const tree = page.getByRole('tree');
    const leaf = tree.getByRole('button', { name: 'Analytics', exact: true });
    await leaf.waitFor();
    assert.equal(await tree.getByRole('treeitem').count(), 3);
    await leaf.click();
    await page.getByRole('heading', { name: 'Analytics', exact: true }).waitFor();
    await text('Data reports').waitFor();
    const crumbs = page.getByRole('navigation', { name: 'Breadcrumb' });
    assert.deepEqual(await crumbs.getByRole('link').allTextContents(), ['Groups', 'Engineering', 'Platform']);
    const button = (name) => page.getByRole('button', { name, exact: true });
    await button('Create group').click();
    await page.getByRole('dialog').waitFor();
    const dialog = page.getByRole('dialog');
    await dialog.getByRole('textbox', { name: 'Name', exact: true }).fill('Dashboards');
    await dialog.getByRole('textbox', { name: 'Description' }).fill('Monthly trends');
    await button('Create').click();
    await dialog.waitFor({ state: 'hidden' });
    await page.getByRole('link', { name: 'Dashboards' }).waitFor();
    const [created] = await admin.groups.listSubGroups({ parentId: child.id });
    assert.equal(created.path, '/Engineering/Platform/Analytics/Dashboards');
    assert.equal(created.description, 'Monthly trends');
    assert.deepEqual(errors, []);
  } finally {
    await browser?.close();
    await admin.realms.del({ realm });
  }
}
