import { passwordLists, listContract } from '../test/password-list-contract.mjs';
import { hashContract } from '../test/password-hash-contract.mjs';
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
const realm = 'password-policy-' + randomUUID();
const lists = REFERENCE_URL ? undefined : await passwordLists();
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
      passwordBlacklist: { directory: lists.directory },
      bootstrapAdmin,
      ...(type ? { storage: { type, url } } : {}),
    });
    base = await server.listen();
  }
  admin = await masterAdmin(base, bootstrapAdmin.username, bootstrapAdmin.password);
  const { id, password } = await tenant(admin, realm);
  created = true;
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  const redirect_uri = 'http://127.0.0.1:' + callback.address().port + '/finish';
  const client_id = 'portal',
    client_secret = randomUUID();
  await admin.clients.create({
    clientId: client_id,
    secret: client_secret,
    directAccessGrantsEnabled: true,
    redirectUris: [redirect_uri],
  });
  const issuer = base + '/realms/' + realm,
    root = issuer + '/protocol/openid-connect/';
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  page = await browser.newPage();
  page.setDefaultTimeout(25000);

  const types = ['passwordHistory', 'passwordAge', 'forceExpiredPasswordChange'];
  const policies = (await admin.serverInfo.find()).passwordPolicies.filter((p) => types.includes(p.id));
  assert.deepEqual(policies.map((p) => [p.id, p.configType, p.defaultValue]).sort(), [
    ['forceExpiredPasswordChange', 'String', '365'],
    ['passwordAge', 'int', '30'],
    ['passwordHistory', 'int', '3'],
  ]);
  const policy = async (passwordPolicy) => {
    await admin.realms.update({ realm }, { passwordPolicy });
    assert.equal((await admin.realms.findOne({ realm })).passwordPolicy ?? '', passwordPolicy);
  };
  const reset = (value, temporary = false) =>
    admin.users.resetPassword({ id, credential: { type: 'password', temporary, value } });
  const reject = async (value) => {
    await assert.rejects(reset(value), (e) => e.response?.status === 400);
  };
  const metadata = () => admin.users.getCredentials({ id });
  const grant = (value) =>
    post(root + 'token', {
      client_id,
      client_secret,
      grant_type: 'password',
      username: 'alice',
      password: value,
    });
  const [initial] = await metadata();
  const one = randomUUID(),
    two = randomUUID(),
    three = randomUUID(),
    four = randomUUID(),
    five = randomUUID();
  await policy('passwordHistory(3)');
  await reject(password);
  await reset(one);
  await reset(two);
  await reject(password);
  await reject(one);
  await reset(three);
  await reset(password);
  const records = await metadata();
  assert.deepEqual(
    records.map((c) => c.type),
    ['password', 'password-history', 'password-history'],
  );
  assert.equal(initial.id, records[0].id);
  for (const record of records) {
    const data = JSON.parse(record.credentialData);
    assert.equal(data.algorithm, 'argon2');
    assert.ok(data.hashIterations > 0);
    assert.ok(data.additionalParameters);
  }
  await admin.users.updateCredentialLabel({ id, credentialId: initial.id }, 'Main password');
  assert.equal((await metadata())[0].userLabel, 'Main password');
  assert.ok(records.every((c) => !c.secretData && !c.value));
  await policy('passwordHistory(1) and passwordAge(30)');
  await reject(three);
  await reset(four);
  await reject(password);
  await reject(three);
  console.log('Count and age retention with administrative resets passed');
  await policy('passwordHistory(3) and forceExpiredPasswordChange(0)');
  await new Promise((resolve) => setTimeout(resolve, 1200));
  const expired = await grant(four);
  assert.deepEqual((await admin.users.findOne({ id })).requiredActions, []);
  assert.equal(expired.status, 400);
  const reason = await expired.json();
  assert.equal(reason.error, 'invalid_grant');
  assert.equal(reason.error_description, 'Account is not fully set up');
  await page.goto(
    root +
      'auth?' +
      new URLSearchParams({
        client_id,
        redirect_uri,
        response_type: 'code',
        scope: 'openid',
        state: 'policy',
      }),
  );
  await page.locator('#username').fill('alice');
  await page.locator('#password').fill(four);
  await page.locator('#kc-login').click();
  await page.locator('#password-new').waitFor();
  assert.deepEqual((await admin.users.findOne({ id })).requiredActions, ['UPDATE_PASSWORD']);
  assert.equal(await page.locator('[name=cancel-aia]').count(), 0);
  async function change(value) {
    await page.locator('#password-new').fill(value);
    await page.locator('#password-confirm').fill(value);
    await page.locator('#kc-submit').click();
  }
  await change(password);
  await page.locator('#password-new').waitFor();
  await change(five);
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
  assert.deepEqual((await admin.users.findOne({ id })).requiredActions, []);
  await policy('passwordHistory(3)');
  await reject(four);
  assert.equal((await grant(five)).status, 200);
  console.log('Expiration, browser retry, password replacement and direct grants passed');
  const six = randomUUID();
  await admin.users.update({ id }, { credentials: [{ type: 'password', value: six, temporary: true }] });
  assert.deepEqual((await admin.users.findOne({ id })).requiredActions, ['UPDATE_PASSWORD']);
  await reject(six);
  await reject(five);
  await reset(randomUUID());
  assert.deepEqual((await admin.users.findOne({ id })).requiredActions, []);
  console.log('User representation updates share the credential policy');
  await policy('');
  const last = randomUUID();
  await reset(last);
  assert.deepEqual(
    (await metadata()).map((c) => c.type),
    ['password'],
  );
  await reset(last);
  for (const limit of ['passwordHistory(0)', 'passwordAge(0)']) {
    await policy(limit);
    await reject(last);
  }
  await policy('passwordHistory(-1) and passwordAge(-1) and forceExpiredPasswordChange(-1)');
  await reset(last);
  await new Promise((resolve) => setTimeout(resolve, 1200));
  assert.equal((await grant(last)).status, 200);
  console.log('Explicitly disabled history and expiration allow reuse and sign-in');
  console.log(
    'Disabling retention clears history on the next change and zero values check the current password',
  );
  await hashContract({ admin, id, policy, reset, grant, list: metadata });
  console.log('Verified all four password providers, mixed history and policy changes at sign-in');
  await listContract(admin, realm, id, !!lists || !!process.env.TEST_PASSWORD_LISTS);
  console.log('Password patterns and configured denylist checks passed');
} catch (error) {
  console.error(
    error.name,
    error.code,
    error.message.split('\n')[0],
    error.stack
      ?.split('\n')
      .find((l) => l.includes('password-policy.mjs') || l.includes('password-hash-contract.mjs')),
  );
  process.exitCode = 1;
} finally {
  await browser?.close();
  callback.close();
  try {
    if (created) await admin.realms.del({ realm });
  } finally {
    await server?.close();
    await lists?.close();
  }
}
