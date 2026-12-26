import { strict as assert } from 'node:assert';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { chromium } from 'playwright-core';
import { decodeJwt } from 'jose';
import { fixture, masterAdmin, post } from '../test/fixture.mjs';
import { reviewSetup } from '../test/broker-review-contract.mjs';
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
  (!['postgres', 'mysql'].includes(type) ||
    !url ||
    !new URL(url).pathname.endsWith('_test') ||
    !TEST_ADMIN_PASSWORD)
)
  throw Error('Use a dedicated test database');
const reference = REFERENCE_URL ? new URL(REFERENCE_URL).origin : null;
if (reference && !['localhost', '127.0.0.1', '[::1]'].includes(new URL(reference).hostname))
  throw Error('Use an isolated loopback server');
const local = reference
  ? null
  : await fixture(
      null,
      type
        ? {
            storage: { type, url },
            bootstrapAdmin: { username: 'local-check', password: TEST_ADMIN_PASSWORD },
          }
        : {},
    );
const admin = local?.admin ?? (await masterAdmin(reference, REFERENCE_USER, REFERENCE_PASSWORD));
const callback = createServer((req, res) => res.end('Signed in'));
const cleanup = [];
let browser, page;
try {
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  const redirect = 'http://127.0.0.1:' + callback.address().port + '/finish';
  const { source, people, mode, start, required, find, alias, provider, realm, issuer } = await reviewSetup(
    admin,
    redirect,
    cleanup,
  );
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  async function login(username, denied = false) {
    await page?.close();
    page = await browser.newPage();
    page.setDefaultTimeout(16000);
    await page.goto(start);
    await page.waitForURL(source + '/**');
    await page.locator('#username').fill(username);
    await page.locator('#password').fill(people[username].password);
    const callback =
      denied && page.waitForResponse((r) => r.url().startsWith(issuer + '/broker/' + alias + '/endpoint?'));
    await page.locator('#kc-login').click();
    if (callback) {
      const response = await callback;
      assert.equal(response.status(), 502);
      assert.match(await response.text(), /essential claim/i);
    }
  }
  async function done(username) {
    await page.waitForURL(redirect + '*');
    const params = new URL(page.url()).searchParams;
    assert.equal(params.get('state'), 'school-state');
    assert.ok(params.get('code'));
    const user = await find(username);
    const [link] = await admin.users.listFederatedIdentities({ id: user.id });
    assert.equal(link.identityProvider, alias);
    assert.equal(link.userId, people[username].id);
    return user;
  }
  const submit = () => page.locator('form:has(#firstName) [type=submit]').first().click();
  await required(true);
  await login('alice');
  await page.locator('#office').waitFor();
  assert.equal(await find('alice'), undefined);
  assert.equal(await page.locator('#email').inputValue(), 'alice@example.org');
  await page.locator('#firstName').fill('Alicia');
  await page.locator('#office').fill('invalid');
  await submit();
  await page.locator('#office').waitFor();
  assert.equal(await find('alice'), undefined);
  assert.equal(await page.locator('#firstName').inputValue(), 'Alicia');
  await page.locator('#office').fill('DE100');
  await submit();
  const alice = await done('alice');
  assert.equal(alice.firstName, 'Alicia');
  assert.equal(alice.emailVerified, true);
  assert.deepEqual(alice.attributes.office, ['DE100']);
  console.log(
    'Missing required field prompted review before user creation. Original provider email remained verified.',
  );
  await required(false);
  await mode('on');
  await login('river');
  await page.locator('#firstName').waitFor();
  assert.equal(await find('river'), undefined);
  await page.locator('#firstName').fill('Brooke');
  await page.locator('#email').fill('brooke@example.org');
  await submit();
  const river = await done('river');
  assert.equal(river.firstName, 'Brooke');
  assert.equal(river.email, 'brooke@example.org');
  assert.equal(river.emailVerified, false);
  await login('river');
  assert.equal((await done('river')).id, river.id);
  await mode('off');
  await login('sky');
  await done('sky');
  console.log('Always and disabled review, edited email verification and returning sign-in passed.');
  if (process.argv.includes('--parameters')) {
    const requested = {
      prompt: 'login',
      login_hint: 'sky',
      ui_locales: 'de en',
      max_age: '180',
      acr_values: '1 2',
      school: 'North & South + München',
      ignore: 'unselected',
    };
    const upstream = async (config, expected, finish = false) => {
      await admin.identityProviders.update(
        { alias },
        { ...provider, config: { ...provider.config, ...config } },
      );
      await page.close();
      page = await browser.newPage();
      page.setDefaultTimeout(16000);
      const auth = page.waitForRequest((r) => r.url().startsWith(source + '/protocol/openid-connect/auth?'));
      await page.goto(start + '&' + new URLSearchParams(requested));
      const params = new URL((await auth).url()).searchParams;
      assert.equal(params.get('client_id'), 'school-broker');
      for (const k of Object.keys(requested))
        assert.deepEqual(params.getAll(k), expected[k] === undefined ? [] : [expected[k]], k);
      if (finish) {
        assert.equal(await page.locator('#username').inputValue(), 'sky');
        await page.locator('#password').fill(people.sky.password);
        await page.locator('#kc-login').click();
        await done('sky');
      }
    };
    await upstream({}, { prompt: 'login', acr_values: '1 2' });
    await upstream(
      { prompt: 'select_account', forwardParameters: '' },
      { prompt: 'select_account', acr_values: '1 2' },
    );
    await upstream({ forwardParameters: 'school' }, { prompt: 'login', school: requested.school });
    await admin.realms.update(
      { realm },
      { internationalizationEnabled: true, supportedLocales: ['en', 'de'], defaultLocale: 'en' },
    );
    await upstream(
      { loginHint: 'true', uiLocales: 'true', passMaxAge: 'true', forwardParameters: 'school, acr_values' },
      {
        prompt: 'login',
        login_hint: 'sky',
        ui_locales: 'de',
        max_age: '180',
        school: requested.school,
        acr_values: '1 2',
      },
      true,
    );
    console.log(
      'Provider prompt, login hint, resolved locale, authentication age, ACR and custom parameters passed',
    );
  }
  if (process.argv.includes('--redirector') || process.argv.includes('--client-flow')) {
    const api = admin.authenticationManagement;
    const flow = 'School redirect';
    const providerId = 'identity-provider-redirector';
    const schema = await api.getConfigDescription({ providerId });
    assert.equal(schema.properties[0].name, 'defaultProvider');
    await api.copyFlow({ flow: 'browser', newName: flow });
    const step = (await api.getExecutions({ flow })).find((s) => s.providerId === providerId);
    assert.equal(step.requirement, 'ALTERNATIVE');
    assert.equal(step.priority, 25);
    assert.equal(step.configurable, true);
    await api.createConfig({ id: step.id, alias: 'School routing', config: { defaultProvider: alias } });
    const [{ id: portal }] = await admin.clients.find({ clientId: 'portal' });
    const clientFlow = process.argv.includes('--client-flow');
    const select = (browser) =>
      admin.clients.update({ id: portal }, { authenticationFlowBindingOverrides: { browser } });
    if (clientFlow) await select((await api.getFlows()).find((f) => f.alias === flow).id);
    else await admin.realms.update({ realm }, { browserFlow: flow });
    await admin.identityProviders.update({ alias }, provider);
    const localSignIn = new URL(start);
    localSignIn.searchParams.delete('kc_idp_hint');
    async function visit(url) {
      await page.close();
      page = await browser.newPage();
      page.setDefaultTimeout(12000);
      await page.goto(url.toString());
    }
    await visit(localSignIn);
    await page.waitForURL(source + '/**');
    if (clientFlow) {
      const sibling = new URL(localSignIn);
      await admin.clients.create({ clientId: 'sibling', redirectUris: [redirect] });
      sibling.searchParams.set('client_id', 'sibling');
      await visit(sibling);
      await page.locator('#username').waitFor();
      assert.ok(page.url().startsWith(issuer + '/'));
      console.log('Application redirector selected the provider only for the assigned client');
    }
    localSignIn.searchParams.set('kc_idp_hint', '');
    await visit(localSignIn);
    await page.locator('#username').waitFor();
    assert.ok(page.url().startsWith(issuer + '/'));
    await api.updateExecution({ flow }, { ...step, requirement: 'DISABLED' });
    await visit(start);
    await page.locator('#username').waitFor();
    assert.ok(page.url().startsWith(issuer + '/'));
    if (clientFlow) await select('');
    else await admin.realms.update({ realm }, { browserFlow: 'browser' });
    console.log('Copied browser flow, default provider, local override and disabled redirector passed');
    const passive = start + '&prompt=none&max_age=300';
    const redeemTime = async (base, client_id, client_secret) => {
      const code = new URL(page.url()).searchParams.get('code');
      assert.ok(code);
      const response = await post(base + '/protocol/openid-connect/token', {
        grant_type: 'authorization_code',
        client_id,
        client_secret,
        code,
        redirect_uri: redirect,
      });
      assert.equal(response.status, 200);
      const time = decodeJwt((await response.json()).id_token).auth_time;
      assert.ok(Number.isSafeInteger(time));
      return time;
    };
    const portalSecret = (await admin.clients.getClientSecret({ id: portal })).value;
    async function expectError(error) {
      await page.waitForURL(redirect + '*');
      const q = new URL(page.url()).searchParams;
      assert.equal(q.get('state'), 'school-state');
      assert.equal(q.get('error'), error);
      assert.ok(!q.has('code'));
    }
    await visit(passive);
    await expectError('login_required');
    await admin.identityProviders.update(
      { alias },
      {
        ...provider,
        config: { ...provider.config, acceptsPromptNoneForwardFromClient: 'true', passMaxAge: 'true' },
      },
    );
    await page.close();
    page = await browser.newPage();
    page.setDefaultTimeout(12000);
    const prompts = [];
    page.on('request', (r) => {
      if (r.url().startsWith(source + '/protocol/openid-connect/auth?'))
        prompts.push(new URL(r.url()).searchParams.get('prompt'));
    });
    await page.goto(passive);
    await expectError('login_required');
    assert.deepEqual(prompts, ['none']);
    admin.setConfig({ realmName: new URL(source).pathname.split('/').pop() });
    let campusSecret;
    try {
      const campus = await admin.clients.create({ clientId: 'campus', redirectUris: [redirect] });
      campusSecret = (await admin.clients.getClientSecret(campus)).value;
    } finally {
      admin.setConfig({ realmName: realm });
    }
    const sourceLogin =
      source +
      '/protocol/openid-connect/auth?' +
      new URLSearchParams({
        client_id: 'campus',
        scope: 'openid',
        redirect_uri: redirect,
        response_type: 'code',
      });
    await page.goto(sourceLogin);
    await page.locator('#username').fill('sky');
    await page.locator('#password').fill(people.sky.password);
    await page.locator('#kc-login').click();
    await page.waitForURL(redirect + '*');
    const authenticated = await redeemTime(source, 'campus', campusSecret);
    // Cross a second boundary so a local timestamp cannot accidentally satisfy the assertion.
    await new Promise((resolve) => setTimeout(resolve, Math.max(0, (authenticated + 1) * 1000 - Date.now())));
    const { id } = await find('sky');
    await admin.users.update({ id }, { requiredActions: ['UPDATE_PROFILE'] });
    await page.goto(passive);
    await expectError('interaction_required');
    await admin.users.update({ id }, { requiredActions: [] });
    await page.goto(passive);
    await done('sky');
    assert.equal(await redeemTime(issuer, 'portal', portalSecret), authenticated);
    assert.deepEqual(prompts, ['none', null, 'none', 'none']);
    await page.goto(passive);
    await done('sky');
    assert.equal(prompts.length, 4);
    assert.equal(await redeemTime(issuer, 'portal', portalSecret), authenticated);
    console.log(
      'Silent sign-in, required interaction, upstream authentication time and subsequent SSO passed',
    );
  }
  if (process.argv.includes('--claims')) {
    async function sourceEmail(verified) {
      admin.setConfig({ realmName: new URL(source).pathname.split('/').pop() });
      try {
        await admin.users.update({ id: people.lee.id }, { emailVerified: verified });
        assert.equal((await admin.users.findOne({ id: people.lee.id })).emailVerified, verified);
      } finally {
        admin.setConfig({ realmName: realm });
      }
    }
    const filter = async (name, value, syncMode = 'FORCE', extra = {}) =>
      admin.identityProviders.update(
        { alias },
        {
          ...provider,
          config: {
            ...provider.config,
            syncMode,
            isAccessTokenJWT: 'true',
            filteredByClaim: 'true',
            claimFilterName: name,
            claimFilterValue: value,
            ...extra,
          },
        },
      );
    await admin.realms.updateConfigEvents(
      { realm },
      { eventsEnabled: true, enabledEventTypes: ['IDENTITY_PROVIDER_LOGIN_ERROR'] },
    );
    await sourceEmail(false);
    for (const [name, value] of [
      ['email_verified', 'true'],
      ['preferred_username', 'le'],
      ['absent', '.*'],
      ['sub', '.*'],
    ]) {
      await filter(name, value);
      await login('lee', true);
      assert.equal(await find('lee'), undefined);
    }
    const events = await admin.realms.findEvents({ realm, type: ['IDENTITY_PROVIDER_LOGIN_ERROR'] });
    assert.equal(events.length, 4);
    assert.ok(events.every((event) => event.error === 'identity_provider_login_failure'));
    console.log(
      'Missing, reserved, partial and mismatched essential claims stopped first sign-in and recorded four failures',
    );
    await filter('preferred_username', 'l[e]{2}');
    await login('lee');
    const first = await done('lee');
    assert.equal(first.emailVerified, false);
    await sourceEmail(true);
    await filter('email_verified', 'true', 'IMPORT');
    await login('lee');
    assert.equal((await done('lee')).emailVerified, false);
    await filter('email_verified', 'true');
    await login('lee');
    assert.equal((await done('lee')).emailVerified, true);
    await sourceEmail(false);
    await login('lee', true);
    assert.equal((await find('lee')).emailVerified, true);
    await filter('email_verified', 'false', 'FORCE', { disableUserInfo: 'true' });
    await login('lee');
    const last = await done('lee');
    assert.equal(last.id, first.id);
    assert.equal(last.emailVerified, false);
    console.log(
      'Verified email followed the selected upstream address through IMPORT, FORCE and ID-token-only sign-in',
    );
  }
} catch (e) {
  console.error(
    e.name,
    e.message.split('\n')[0].replace(/https?:\S+/g, '[link]'),
    e.stack?.split('\n').find((line) => line.includes('broker-review')),
  );
  if (page && !page.isClosed())
    console.error(
      'Page',
      new URL(page.url()).pathname,
      await page.locator('form,input,button').evaluateAll((nodes) => nodes.map((n) => n.id)),
    );
  process.exitCode = 1;
} finally {
  await browser?.close();
  callback.close();
  try {
    for (const realm of cleanup.reverse()) await admin.realms.del({ realm });
  } finally {
    await local?.server.close();
  }
}
