import { HOTP } from 'otpauth';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { decodeJwt } from 'jose';
import { chromium } from 'playwright-core';
import { fixture, masterAdmin, tenant, post } from '../test/fixture.mjs';

const {
  REFERENCE_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
} = process.env;
if (
  (type || url) &&
  (!['mysql', 'postgres'].includes(type) || !url || !new URL(url).pathname.endsWith('_test'))
)
  throw Error('Use a dedicated test database');
const trusted = process.argv.includes('--trusted-proxy');
const realm = 'otp-policy-' + randomUUID();
const callback = createServer((_, res) => res.end('Signed in'));
let browser,
  server,
  admin,
  page,
  created = false;
try {
  if (REFERENCE_URL) {
    if (!['127.0.0.1', 'localhost'].includes(new URL(REFERENCE_URL).hostname))
      throw Error('Use a loopback reference');
    admin = await masterAdmin(REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD);
  } else {
    const app = await fixture(null, {
      ...(trusted ? { proxyHeaders: 'xforwarded', proxyTrustedAddresses: ['127.0.0.1', '::1'] } : {}),
      ...(type ? { storage: { type, url } } : {}),
    });
    server = app.server;
    admin = app.admin;
  }
  const base = admin.baseUrl;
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

  const api = admin.authenticationManagement;
  async function begin(options = {}) {
    await page.goto(
      root +
        'auth?' +
        new URLSearchParams({
          client_id,
          redirect_uri,
          response_type: 'code',
          scope: 'openid profile',
          state: 'action-check',
          ...options,
        }),
    );
  }
  async function finish() {
    await page.waitForURL(redirect_uri + '*');
    const params = new URL(page.url()).searchParams;
    assert.equal(params.get('state'), 'action-check');
    assert.ok(params.get('code'));
    const res = await post(root + 'token', {
      client_id,
      client_secret,
      redirect_uri,
      grant_type: 'authorization_code',
      code: params.get('code'),
    });
    assert.equal(res.status, 200);
    const claims = decodeJwt((await res.json()).id_token);
    assert.equal(claims.sub, id);
    assert.ok(Number.isInteger(claims.auth_time));
  }

  const providerId = 'auth-conditional-otp-form';
  const desc = await api.getConfigDescription({ providerId });
  assert.equal(desc.name, 'Conditional OTP Form');
  assert.deepEqual(
    desc.properties.map((p) => [p.name, p.type, p.defaultValue, p.options]),
    [
      ['otpControlAttribute', 'String', undefined, undefined],
      ['skipOtpRole', 'Role', undefined, undefined],
      ['forceOtpRole', 'Role', undefined, undefined],
      ['noOtpRequiredForHeaderPattern', 'String', '', undefined],
      ['forceOtpForHeaderPattern', 'String', '', undefined],
      ['defaultOtpOutcome', 'List', undefined, ['skip', 'force']],
    ],
  );
  const alias = 'Portal sign-in';
  await api.copyFlow({ flow: 'browser', newName: alias });
  const flow = (await api.getExecutions({ flow: alias })).find(
    (r) => r.level === 0 && r.displayName.endsWith('forms'),
  ).displayName;
  const rows = () => api.getExecutions({ flow });
  const usual = (await rows()).find((r) => r.displayName.endsWith('Conditional 2FA'));
  await api.updateExecution({ flow }, { ...usual, requirement: 'DISABLED' });
  const step = await api.addExecutionToFlow({ flow, provider: providerId });
  const rule = (await rows()).find((s) => s.id === step.id);
  assert.ok(rule.configurable);
  await api.updateExecution({ flow }, { ...rule, requirement: 'REQUIRED' });
  const settings = { id: step.id, alias: 'Portal OTP', config: { defaultOtpOutcome: 'skip' } };
  const stored = await api.createConfig(settings);
  const configure = async (config) => api.updateConfig({ id: stored.id, alias: settings.alias, config });
  const profile = await admin.users.getProfile();
  await admin.users.updateProfile({
    ...profile,
    attributes: [
      ...profile.attributes,
      { name: 'otpRule', multivalued: true, permissions: { view: ['admin'], edit: ['admin'] } },
    ],
  });
  await admin.realms.update(
    { realm },
    {
      browserFlow: alias,
      otpPolicyType: 'hotp',
      otpPolicyInitialCounter: 0,
      otpPolicyDigits: 6,
      otpPolicyAlgorithm: 'HmacSHA1',
      otpPolicyLookAheadWindow: 1,
    },
  );
  async function signIn(headers = {}) {
    await page.context().clearCookies();
    await page.setExtraHTTPHeaders(headers);
    await begin();
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
  }
  await signIn();
  await finish();
  console.log('Default skip completed sign-in before enrollment.');
  const extra = await api.addExecutionToFlow({ flow, provider: providerId });
  await api.createConfig({
    id: extra.id,
    alias: 'Additional OTP policy',
    config: { defaultOtpOutcome: 'force' },
  });
  await signIn();
  await page.locator('#mode-manual,#kc-totp-secret-key').first().waitFor({ state: 'attached' });
  if (await page.locator('#mode-manual').count()) await page.locator('#mode-manual').click();
  const secret = (await page.locator('#kc-totp-secret-key').textContent()).replace(/\s+/g, '');
  const device = new HOTP({ secret, counter: 0 });
  async function solve() {
    await page.locator('#totp,#otp').first().fill(device.generate());
    await page.locator('form:has(#totp,#otp) [type=submit]').first().click();
    await finish();
  }
  await page.locator('#userLabel').fill('Phone');
  await solve();
  console.log('A separate policy required first-time enrollment.');
  const check = async (config, requireOtp, headers = {}) => {
    await configure(config);
    await signIn(headers);
    if (requireOtp) await solve();
    else await finish();
  };
  await check({}, true);
  await check({ defaultOtpOutcome: 'skip' }, false);
  const role = 'portal-staff';
  await admin.roles.create({ name: role });
  await admin.users.addRealmRoleMappings({ id, roles: [await admin.roles.findOneByName({ name: role })] });
  await check({ skipOtpRole: role, forceOtpRole: role }, false);
  await check({ forceOtpRole: 'account.manage-account', defaultOtpOutcome: 'skip' }, true);
  console.log('Role precedence and inherited client roles matched.');
  const set = (otpRule) =>
    admin.users.update(
      { id },
      {
        firstName: 'Alice',
        lastName: 'Smith',
        email: 'alice@example.org',
        attributes: { otpRule: [otpRule] },
      },
    );
  await set('force');
  await check({ otpControlAttribute: 'otpRule', skipOtpRole: role }, true);
  await set('skip');
  await check({ otpControlAttribute: 'otpRule', forceOtpRole: role }, false);
  console.log('The account attribute took priority over the role.');
  const headers = { 'X-Workplace': 'Main' };
  await check({ forceOtpForHeaderPattern: 'x-workplace: MAIN', defaultOtpOutcome: 'skip' }, true, headers);
  await check({ forceOtpForHeaderPattern: 'Main', defaultOtpOutcome: 'skip' }, false, headers);
  await check(
    { noOtpRequiredForHeaderPattern: 'x-workplace: main', forceOtpForHeaderPattern: 'X-Workplace: Main' },
    !trusted,
    headers,
  );
  console.log(
    'Full header matches and proxy trust passed.',
    trusted ? 'Trusted proxy.' : 'Direct connection.',
  );
} catch (error) {
  if (page)
    console.error(
      'Visible controls',
      await page.locator('form,button,input:not([type=hidden])').evaluateAll((ns) =>
        ns
          .map((n) => n.id || n.name)
          .filter(Boolean)
          .slice(0, 16),
      ),
    );
  console.error(
    error.name,
    error.code,
    error.message.split('\n')[0].replace(/https?:\S+/g, '[link]'),
    error.stack?.split('\n').find((l) => l.includes('conditional-otp.mjs')),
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
