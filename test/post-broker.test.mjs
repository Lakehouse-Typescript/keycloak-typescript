import { branch } from './conditional-flow-contract.mjs';
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { TOTP } from 'otpauth';
import { submit } from './forms.mjs';
import { reviewFixture } from './broker-review-contract.mjs';
import { execution, postFlow } from './post-broker-contract.mjs';

async function setup(t) {
  const context = await reviewFixture(t);
  const { admin, realm, provider } = context;
  await admin.realms.updateConfigEvents(
    { realm },
    {
      eventsEnabled: true,
      enabledEventTypes: ['IDENTITY_PROVIDER_POST_LOGIN', 'IDENTITY_PROVIDER_POST_LOGIN_ERROR'],
    },
  );
  const bind = (...args) => postFlow(admin, provider, ...args);
  const events = () => admin.realms.findEvents({ realm });
  return { ...context, api: admin.authenticationManagement, bind, events };
}
async function device(page) {
  assert.equal(page.status, 200);
  const html = await page.clone().text();
  assert.doesNotMatch(html, /type="password"/);
  const secret = html.match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret, 'Expected an authenticator setup page');
  return new TOTP({ secret });
}
test('provider OTP follows profile review and protects returning sign-in independently of browser OTP', async (t) => {
  const { admin, begin, mode, bind, find, events } = await setup(t);
  await mode('on');
  const otp = await bind('School OTP', 'auth-otp-form');
  const review = await begin();
  assert.match(await review.clone().text(), /kc-idp-review-profile-form/);
  const page = await submit(review, {
    username: 'alice',
    firstName: 'A',
    lastName: 'B',
    email: 'alice@example.org',
  });
  const phone = await device(page);
  const { id } = await find('alice');
  assert.deepEqual(await admin.users.listSessions({ id }), []);
  const retry = await submit(page, { otp: 'incomplete' });
  assert.equal(retry.status, 200);
  assert.deepEqual(await admin.users.getCredentials({ id }), []);
  assert.equal((await submit(retry, { otp: phone.generate(), userLabel: 'Phone' })).status, 302);
  assert.deepEqual(
    (await admin.users.getCredentials({ id })).map((c) => c.type),
    ['otp'],
  );
  const again = await begin();
  assert.match(await again.clone().text(), /id="otp"/);
  assert.doesNotMatch(await again.clone().text(), /kc-totp-secret-key/);
  assert.equal((await submit(again, { otp: phone.generate({ timestamp: Date.now() + 30000 }) })).status, 302);
  assert.deepEqual(
    (await events()).map((e) => e.type),
    Array(2).fill('IDENTITY_PROVIDER_POST_LOGIN'),
  );
  await otp.bind(undefined);
  assert.equal((await begin()).status, 302);
  assert.equal((await events()).length, 2);
});
test('changing a provider or removing a link during setup stops enrollment before credential storage', async (t) => {
  const { admin, begin, bind, find, alias } = await setup(t);
  const otp = await bind('School OTP', 'auth-otp-form');
  for (const name of ['river', 'sky']) {
    const page = await begin(name);
    const phone = await device(page);
    const { id } = await find(name);
    if (name === 'river') await admin.users.delFromFederatedIdentity({ id, federatedIdentityId: alias });
    else await otp.bind(undefined);
    assert.equal((await submit(page, { otp: phone.generate() })).status, 400);
    assert.deepEqual(await admin.users.getCredentials({ id }), []);
    assert.deepEqual(await admin.users.listSessions({ id }), []);
  }
});
test('mapped roles, group attributes and previous credential conditions govern access before session creation', async (t) => {
  const { admin, begin, bind, find, alias, api, events } = await setup(t);
  await admin.roles.create({ name: 'staff' });
  await admin.groups.create({ name: 'Work', attributes: { office: ['NY002', 'DE101'] } });
  for (const [identityProviderMapper, config] of [
    ['oidc-hardcoded-role-idp-mapper', { role: 'staff' }],
    ['oidc-hardcoded-group-idp-mapper', { group: '/Work' }],
  ])
    await admin.identityProviders.createMapper({
      alias,
      identityProviderMapper: {
        identityProviderAlias: alias,
        identityProviderMapper,
        name: identityProviderMapper,
        config,
      },
    });
  const flow = 'Office check';
  const { id, parent } = await bind(flow, 'deny-access-authenticator', [
    ['conditional-user-role', { condUserRole: 'staff' }],
    [
      'conditional-user-attribute',
      {
        attribute_name: 'office',
        attribute_expected_value: 'DE[0-9]+',
        include_group_attributes: 'true',
        regex: 'true',
      },
    ],
    ['conditional-credential', { credentials: 'none', included: 'true' }],
  ]);
  await api.createConfig({ id, alias: 'Office message', config: { denyErrorMessage: 'Check with <staff>' } });
  await execution(admin, flow, 'allow-access-authenticator');
  const denied = await begin();
  assert.equal(denied.status, 401);
  assert.match(denied.headers.get('content-type'), /text\/html/);
  assert.match(await denied.text(), /id="kc-error-message" role="alert">Check with &lt;staff&gt;/);
  const alice = await find('alice');
  assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
  const [event] = await events();
  assert.equal(event.type, 'IDENTITY_PROVIDER_POST_LOGIN_ERROR');
  assert.equal(event.error, 'access_denied');
  const step = (await api.getExecutions({ flow: parent })).find(
    (s) => s.providerId === 'conditional-user-role',
  );
  const config = await api.getConfig({ id: step.authenticationConfig });
  await api.updateConfig({ ...config, config: { ...config.config, negate: 'true' } });
  assert.equal((await begin()).status, 302);
});
test('an inactive conditional flow requires another successful execution and disabled setup cannot grant access', async (t) => {
  const { admin, begin, api, bind, find } = await setup(t);
  const flow = 'Conditional';
  await bind(flow, 'auth-otp-form', [['conditional-user-configured']]);
  assert.equal((await begin()).status, 401);
  await execution(admin, flow, 'allow-access-authenticator');
  assert.equal((await begin()).status, 302);
  await bind('Required', 'auth-otp-form');
  const alias = 'CONFIGURE_TOTP';
  const action = await api.getRequiredActionForAlias({ alias });
  await api.updateRequiredAction({ alias }, { ...action, enabled: false });
  assert.equal((await begin('sky')).status, 400);
  assert.deepEqual(await admin.users.listSessions({ id: (await find('sky')).id }), []);
});
test('renaming a bound flow preserves its provider binding and invalidates a pending challenge', async (t) => {
  const { admin, begin, api, bind, alias, find } = await setup(t);
  const { flowId } = await bind('School OTP', 'auth-otp-form');
  const pending = await begin();
  const phone = await device(pending);
  const flow = await api.getFlow({ flowId });
  await api.updateFlow({ flowId }, { ...flow, alias: 'New policy' });
  assert.equal((await admin.identityProviders.findOne({ alias })).postBrokerLoginFlowAlias, 'New policy');
  await assert.rejects(api.deleteFlow({ flowId }), (e) => e.response.status === 400);
  assert.equal((await submit(pending, { otp: phone.generate() })).status, 400);
  assert.deepEqual(await admin.users.getCredentials({ id: (await find('alice')).id }), []);
  await device(await begin());
});
test('a conditional branch completes every required execution after the first factor changes the condition', async (t) => {
  const { admin, begin, bind, find } = await setup(t);
  const flow = 'Two steps';
  const { parent } = await bind(flow, 'auth-otp-form', [
    ['conditional-credential', { credentials: 'none', included: 'true' }],
  ]);
  await execution(admin, parent, 'webauthn-authenticator');
  await execution(admin, flow, 'allow-access-authenticator');
  const pending = await begin();
  const phone = await device(pending);
  const next = await submit(pending, { otp: phone.generate() });
  assert.equal(next.status, 200);
  assert.match(await next.text(), /id="registerWebAuthn"/);
  assert.deepEqual(await admin.users.listSessions({ id: (await find('alice')).id }), []);
});
test('disabling authenticator setup invalidates an outstanding enrollment', async (t) => {
  const { admin, begin, bind, api, find } = await setup(t);
  await bind('Setup', 'auth-otp-form');
  const pending = await begin();
  const phone = await device(pending);
  const alias = 'CONFIGURE_TOTP';
  const action = await api.getRequiredActionForAlias({ alias });
  await api.updateRequiredAction({ alias }, { ...action, enabled: false });
  assert.equal((await submit(pending, { otp: phone.generate() })).status, 400);
  const { id } = await find('alice');
  assert.deepEqual(await admin.users.getCredentials({ id }), []);
  assert.deepEqual(await admin.users.listSessions({ id }), []);
});

test('A broker evaluates scopes of the local application independently of upstream scopes', async (t) => {
  const { admin, begin, bind } = await setup(t);
  const [portal] = await admin.clients.find({ clientId: 'portal' });
  const scope = await admin.clientScopes.create({ name: 'internal', protocol: 'openid-connect' });
  const flow = 'Portal scope rule';
  await bind(flow, 'deny-access-authenticator', [['conditional-client-scope', { client_scope: 'internal' }]]);
  await execution(admin, flow, 'allow-access-authenticator');
  assert.equal((await begin()).status, 302);
  await admin.clients.addDefaultClientScope({ id: portal.id, clientScopeId: scope.id });
  assert.equal((await begin()).status, 401);
});

test('A provider rule follows completion of its own named subflow', async (t) => {
  const { admin, begin, bind, find } = await setup(t);
  const flow = 'Verify and check';
  const { parent } = await bind(flow, 'auth-otp-form', [
    ['conditional-client-scope', { client_scope: 'basic' }],
  ]);
  await branch(
    admin,
    flow,
    'After verification',
    [['conditional-sub-flow-executed', { flow_to_check: parent, check_result: 'executed' }]],
    'deny-access-authenticator',
    { denyErrorMessage: 'Verified externally' },
  );
  const page = await begin();
  const phone = await device(page);
  const denied = await submit(page, { otp: phone.generate(), userLabel: 'Phone' });
  assert.equal(denied.status, 401);
  assert.match(await denied.text(), /Verified externally/);
  assert.deepEqual(await admin.users.listSessions({ id: (await find('alice')).id }), []);
});

test('A conditional OTP policy after an identity provider applies to new and returning users', async (t) => {
  const { bind, api, begin } = await setup(t);
  const { id } = await bind('Provider policy', 'auth-conditional-otp-form');
  const alias = 'External login';
  const config = await api.createConfig({ id, alias, config: { defaultOtpOutcome: 'skip' } });
  assert.equal((await begin()).status, 302);
  await api.updateConfig({ id: config.id, alias, config: { defaultOtpOutcome: 'force' } });
  const form = await begin();
  const phone = await device(form);
  assert.equal((await submit(form, { otp: phone.generate(), userLabel: 'Phone' })).status, 302);
  assert.match(await (await begin()).text(), /id="otp"/);
  await api.updateConfig({ id: config.id, alias, config: { skipOtpRole: 'account.manage-account' } });
  assert.equal((await begin()).status, 302);
});
