import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { chromium } from 'playwright-core';
import { createKeycloakServer } from '../dist/index.js';
import { masterAdmin, tenant, post } from '../test/fixture.mjs';

const {
  REFERENCE_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
  TEST_ADMIN_PASSWORD,
} = process.env;
if (
  type &&
  (!['mysql', 'postgres'].includes(type) ||
    !url ||
    !new URL(url).pathname.endsWith('_test') ||
    !TEST_ADMIN_PASSWORD)
)
  throw Error('Use a dedicated test database');
const realm = 'recovery-' + randomUUID();
const alias = 'CONFIGURE_RECOVERY_AUTHN_CODES';
const kind = 'recovery-authn-codes';
const callback = createServer((_, res) => res.end('Signed in'));
let browser,
  server,
  admin,
  page,
  created = false;
try {
  const bootstrapAdmin = {
    username: REFERENCE_USER ?? 'local-check',
    password: REFERENCE_PASSWORD ?? TEST_ADMIN_PASSWORD ?? randomUUID(),
  };
  let base = REFERENCE_URL;
  if (base) {
    if (!['127.0.0.1', 'localhost'].includes(new URL(base).hostname)) throw Error('Use a loopback reference');
  } else {
    server = await createKeycloakServer({
      port: 0,
      bootstrapAdmin,
      ...(type ? { storage: { type, url } } : {}),
    });
    base = await server.listen();
  }
  admin = await masterAdmin(base, bootstrapAdmin.username, bootstrapAdmin.password);
  const { id, password } = await tenant(admin, realm);
  created = true;
  const api = admin.authenticationManagement;
  const action = await api.getRequiredActionForAlias({ alias });
  const config = await api.getRequiredActionConfigDescription({ alias });
  assert.equal(action.priority, 130);
  assert.equal(action.enabled, true);
  assert.equal(action.defaultAction, false);
  assert.equal(config.properties.find((p) => p.name === 'warning_threshold').defaultValue, 4);
  await api.updateRequiredActionConfig({ alias }, { config: { warning_threshold: '12', max_auth_age: '0' } });
  const flow = 'Recovery sign-in';
  await api.copyFlow({ flow: 'browser', newName: flow });
  const step = (await api.getExecutions({ flow })).find(
    (s) => s.providerId === 'auth-recovery-authn-code-form',
  );
  assert.equal(step.requirement, 'DISABLED');
  await api.updateExecution({ flow }, { ...step, requirement: 'ALTERNATIVE' });
  await admin.realms.update({ realm }, { browserFlow: flow });
  await admin.users.update({ id }, { requiredActions: [alias] });
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  const redirect_uri = 'http://127.0.0.1:' + callback.address().port + '/finish';
  const client_id = 'portal',
    client_secret = randomUUID();
  await admin.clients.create({ clientId: client_id, secret: client_secret, redirectUris: [redirect_uri] });
  const issuer = base + '/realms/' + realm,
    root = issuer + '/protocol/openid-connect/';
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  page = await browser.newPage();
  page.setDefaultTimeout(25000);
  async function login(action = false) {
    await page.context().clearCookies();
    await page.goto(
      root +
        'auth?' +
        new URLSearchParams({
          client_id,
          scope: 'openid',
          response_type: 'code',
          redirect_uri,
          ...(action ? { kc_action: alias } : {}),
        }),
    );
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
  }
  async function setup() {
    const items = page.locator('#kc-recovery-codes-list li');
    await items.first().waitFor();
    const codes = (await items.allTextContents()).map((v) => v.trim());
    assert.equal(new Set(codes).size, 12);
    assert.ok(
      codes.every((c) => /^[A-Z1-9]{4}(-[A-Z1-9]{4}){2}$/.test(c)),
      'Recovery code format',
    );
    if (server) {
      const download = page.waitForEvent('download');
      await page.locator('#downloadRecoveryCodes').click();
      const file = await download;
      const text = await (await file.createReadStream()).toArray();
      assert.ok(
        Buffer.concat(text).toString() === codes.map((code, i) => i + 1 + '. ' + code + '\n').join(''),
        'Numbered recovery code download',
      );
      await file.delete();
    }
    await page.locator('#kcRecoveryCodesConfirmationCheck').check();
    await page.locator('#saveRecoveryAuthnCodesBtn').click();
    return codes;
  }
  async function done(remaining = 12) {
    await page.waitForURL(redirect_uri + '*');
    const code = new URL(page.url()).searchParams.get('code');
    assert.ok(code);
    const res = await post(root + 'token', {
      client_id,
      client_secret,
      redirect_uri,
      code,
      grant_type: 'authorization_code',
    });
    assert.equal(res.status, 200);
    const { access_token } = await res.json();
    const response = await fetch(issuer + '/account/credentials', {
      headers: { authorization: 'Bearer ' + access_token, accept: 'application/json' },
    });
    assert.equal(response.status, 200);
    const item = (await response.json()).find((c) => c.type === kind);
    assert.equal(item.createAction, alias);
    const record = (await admin.users.getCredentials({ id })).find((c) => c.type === kind);
    assert.ok(record && !record.secretData);
    const meta = item.userCredentialMetadatas[0];
    const data = JSON.parse(record.credentialData);
    assert.equal(data.totalCodes, 12);
    assert.equal(data.remainingCodes, remaining);
    assert.equal(data.algorithm, 'SHA-512');
    assert.equal(record.userLabel, 'Recovery codes');
    assert.deepEqual(meta.infoMessage, {
      key: 'recovery-codes-number-used',
      parameters: [12 - remaining + '/12'],
    });
    if (remaining < 12) {
      assert.deepEqual(meta.warningMessageTitle, {
        key: 'recovery-codes-number-remaining',
        parameters: [String(remaining)],
      });
      assert.equal(meta.warningMessageDescription.key, 'recovery-codes-generate-new-codes');
    } else assert.equal(meta.warningMessageTitle, undefined);
    return record;
  }
  async function verify(code) {
    const input = page.locator('[name=recoveryCodeInput]');
    await input.fill(code);
    await page.locator('#kc-recovery-code-login-form [type=submit]').first().click();
  }
  await login();
  const codes = await setup();
  const initial = await done();
  await login();
  await verify(codes[0]);
  const used = await done(11);
  assert.equal(used.id, initial.id);
  await login(true);
  await verify(codes[1].replaceAll('-', ''));
  const replacement = await setup();
  const updated = await done();
  assert.notEqual(initial.id, updated.id);
  assert.ok(replacement.every((c) => !codes.includes(c)));
  console.log(
    'Enrolled twelve codes, verified usage warnings and replaced the set through an application action',
  );
  if (process.argv.includes('--exhaust')) {
    for (let i = 0; i < replacement.length; i++) {
      await login();
      await verify(replacement[i]);
      if (i < 11) await done(11 - i);
    }
    await setup();
    const fresh = await done();
    assert.notEqual(updated.id, fresh.id);
    console.log('The last code required a fresh set before sign-in completed');
  }
} catch (error) {
  console.error(
    error.name,
    error.response?.status,
    error.stack?.split('\n').find((l) => l.includes('recovery-codes.mjs')),
  );
  if (page && !page.isClosed())
    console.error(
      'Page',
      new URL(page.url()).pathname,
      await page.locator('form,button,input').evaluateAll((nodes) => nodes.map((n) => n.id)),
    );
  process.exitCode = 1;
} finally {
  await browser?.close();
  callback.close();
  try {
    if (created) await admin.realms.del({ realm });
  } finally {
    await server?.close();
  }
}
