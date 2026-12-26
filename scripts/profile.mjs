import { randomUUID } from 'node:crypto';
import { strict as assert } from 'node:assert';
import { chromium } from 'playwright-core';
import { fixture, masterAdmin, post, tenant } from '../test/fixture.mjs';

const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
const local = REFERENCE_URL ? null : await fixture(null);
const baseUrl = local?.baseUrl ?? new URL(REFERENCE_URL).origin;
if (!['localhost', '127.0.0.1', '[::1]'].includes(new URL(baseUrl).hostname))
  throw Error('Use a loopback server');
const admin = local?.admin ?? (await masterAdmin(baseUrl, REFERENCE_USER, REFERENCE_PASSWORD));
const realm = 'profile-' + randomUUID();
const client_id = 'sample',
  client_secret = randomUUID(),
  redirect_uri = 'http://127.0.0.1:19078/callback';
const endpoint = baseUrl + '/realms/' + realm + '/protocol/openid-connect/';
const url = (path = 'auth', options = {}) =>
  endpoint +
  path +
  '?' +
  new URLSearchParams({ client_id, redirect_uri, scope: 'openid', response_type: 'code', ...options });
const grant = (fields) => post(endpoint + 'token', { client_id, client_secret, ...fields });
let browser;
try {
  const alice = await tenant(admin, realm);
  await admin.realms.update({ realm }, { registrationAllowed: true });
  await admin.clients.create({
    clientId: client_id,
    secret: client_secret,
    redirectUris: [redirect_uri],
    standardFlowEnabled: true,
    directAccessGrantsEnabled: true,
  });
  const defaults = await admin.users.getProfile();
  const both = ['admin', 'user'];
  const field = {
    name: 'region',
    displayName: 'Region',
    permissions: { view: both, edit: both },
    required: { roles: ['user'] },
    annotations: { inputType: 'select' },
    validations: { options: { options: ['east', 'west'] } },
  };
  const setFields = (...more) =>
    admin.users.updateProfile({ ...defaults, attributes: [...defaults.attributes, field, ...more] });
  await setFields({
    name: 'appointment',
    displayName: 'Appointment',
    permissions: { view: both, edit: both },
    annotations: { inputType: 'html5-date' },
    validations: { 'iso-date': {} },
  });
  const passwordLogin = () => grant({ grant_type: 'password', username: 'alice', password: alice.password });
  assert.equal((await passwordLogin()).status, 400);
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  async function open(path) {
    const page = await browser.newPage();
    page.setDefaultTimeout(10000);
    await page.route(redirect_uri + '*', (route) =>
      route.fulfill({ body: 'Done', contentType: 'text/plain' }),
    );
    await page.goto(url(path));
    return page;
  }
  async function submit(page, region) {
    await page.locator('select[name="region"]').selectOption(region);
    const date = page.locator('input[name="appointment"]');
    assert.equal(await date.getAttribute('type'), 'date');
    await date.fill('2028-02-29');
    await page.locator('form:has(select[name="region"]) [type="submit"]').first().click();
    await page.waitForURL(redirect_uri + '*');
    const code = new URL(page.url()).searchParams.get('code');
    assert.ok(code);
    assert.equal((await grant({ grant_type: 'authorization_code', code, redirect_uri })).status, 200);
  }
  const page = await open('auth');
  await page.locator('#username').fill('alice');
  await page.locator('#password').fill(alice.password);
  await page.locator('#kc-login').click();
  await submit(page, 'east');
  assert.deepEqual((await admin.users.findOne({ id: alice.id })).attributes.region, ['east']);
  assert.equal((await passwordLogin()).status, 200);
  console.log('Browser profile completion enabled the authorization code exchange and password sign-in');
  const signup = await open('registrations');
  const password = randomUUID();
  for (const [key, value] of Object.entries({
    username: 'blair',
    firstName: 'Blair',
    lastName: 'Example',
    email: 'blair@example.org',
    password,
    'password-confirm': password,
  }))
    await signup.locator('#' + key).fill(value);
  await submit(signup, 'west');
  const [created] = await admin.users.find({ username: 'blair', exact: true });
  assert.deepEqual(created.attributes.region, ['west']);
  assert.deepEqual(created.attributes.appointment, ['2028-02-29']);
  assert.deepEqual((await admin.users.findOne({ id: alice.id })).attributes.appointment, ['2028-02-29']);
  console.log('Registration saved the required custom field');
} finally {
  await browser?.close();
  admin.setConfig({ realmName: 'master' });
  try {
    await admin.realms.del({ realm });
  } finally {
    await local?.server.close();
  }
}
