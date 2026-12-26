import { TOTP } from 'otpauth';
import { postFlow } from './post-broker-contract.mjs';
import { accessSetup } from './broker-access-contract.mjs';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { fixture } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { samlBrokerSetup } from './saml-broker-contract.mjs';

async function setup(t) {
  const upstream = await fixture(t);
  const local = await fixture(t, { identityProviderOrigins: [upstream.baseUrl] });
  const context = await samlBrokerSetup(local, upstream, 'https://portal.example.org/finish', []);
  async function begin(username = 'alice', password = context.alice.password) {
    const first = await fetch(context.start, { redirect: 'manual' });
    const login = first.status === 302 ? await fetch(first.headers.get('location')) : await submit(first, {});
    assert.equal(login.status, 200);
    const response = await submit(login, { username, password });
    assert.equal(response.status, 200);
    assert.match(await response.clone().text(), /name="SAMLResponse"/);
    return (bound = true) => submit(response, {}, bound ? cookie(first) : '');
  }
  return { ...context, begin, upstream: upstream.admin };
}
test('SAML broker authenticates signed POST and Redirect requests and reuses the same linked subject', async (t) => {
  const { begin, check, change, admin, alias, provider, alice, upstream } = await setup(t);
  const checkAccess = await accessSetup(admin, alias, true);
  const resume = await begin();
  const result = await resume();
  if (result.status !== 302) assert.fail((await result.text()).slice(0, 180));
  const sub = await check(result.headers.get('location'));
  await checkAccess(sub, false);
  assert.equal((await resume()).status, 400);
  await change({ postBindingAuthnRequest: 'false' }, { 'saml.server.signature': 'false' });
  const again = await (await begin())();
  assert.equal(again.status, 302);
  assert.equal(await check(again.headers.get('location')), sub);
  await change({ wantAssertionsSigned: 'false' }, { 'saml.assertion.signature': 'false' });
  const third = await (await begin())();
  assert.equal(third.status, 302);
  assert.equal(await check(third.headers.get('location')), sub);
  await upstream.users.update({ id: alice.id }, { firstName: 'Changed', lastName: 'Remote' });
  assert.equal((await (await begin())()).status, 302);
  const refreshed = await admin.users.findOne({ id: sub });
  await checkAccess(sub, true);
  assert.equal(refreshed.firstName, 'Changed');
  assert.equal(refreshed.lastName, 'B');
  await assert.rejects(
    admin.identityProviders.update(
      { alias },
      { ...provider, config: { ...provider.config, principalType: 'ATTRIBUTE', principalAttribute: 'mail' } },
    ),
    (e) => e.response.status === 400,
  );
});
test('SAML broker requires a bound browser, a current certificate and the configured signatures', async (t) => {
  const { begin, change, cert, start, admin, alias, provider } = await setup(t);
  assert.equal((await (await begin())(false)).status, 400);
  const pending = await begin();
  await admin.identityProviders.update({ alias }, { ...provider, enabled: false });
  assert.equal((await pending()).status, 400);
  await change({}, { 'saml.assertion.signature': 'false' });
  assert.equal((await (await begin())()).status, 400);
  await change({ signingCertificate: cert.raw.toString('base64') });
  assert.equal((await (await begin())()).status, 400);
  await change({ signingCertificate: '', validateSignature: 'false' });
  assert.equal((await fetch(start, { redirect: 'manual' })).status, 400);
  assert.deepEqual(await admin.users.find({ username: 'alice@example.org' }), []);
});
test('SAML attributes supply the principal and verified email independently of a persistent NameID', async (t) => {
  const { begin, change, admin, alias, check, cert, provider } = await setup(t);
  await change({
    nameIDPolicyFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
    principalType: 'ATTRIBUTE',
    principalAttribute: 'mail',
    signingCertificate: cert.raw.toString('base64') + ',' + provider.config.signingCertificate,
  });
  await admin.realms.update({ realm: admin.realmName }, { registrationEmailAsUsername: true });
  await admin.identityProviders.createMapper({
    alias,
    identityProviderMapper: {
      name: 'Email',
      identityProviderAlias: alias,
      identityProviderMapper: 'saml-user-attribute-idp-mapper',
      config: { 'attribute.name': 'mail', 'user.attribute': 'email', syncMode: 'FORCE' },
    },
  });
  const result = await (await begin())();
  assert.equal(result.status, 302);
  const sub = await check(result.headers.get('location'));
  assert.equal((await admin.users.findOne({ id: sub })).username, 'alice@example.org');
});
test('SAML sign-in asks the matching local account to authenticate before linking', async (t) => {
  const { begin, admin, check, start } = await setup(t);
  const password = randomUUID();
  const { id } = await admin.users.create({
    username: 'resident',
    enabled: true,
    firstName: 'A',
    lastName: 'B',
    email: 'alice@example.org',
    emailVerified: true,
    credentials: [{ type: 'password', value: password, temporary: false }],
  });
  const page = await fetch(start.split('&kc_idp_hint')[0]);
  assert.match(await page.text(), /id="social-school"/);
  const prompt = await (await begin())();
  assert.match(await prompt.clone().text(), /Link your existing account/);
  assert.deepEqual(await admin.users.listFederatedIdentities({ id }), []);
  const result = await submit(prompt, { username: 'resident', password });
  assert.equal(result.status, 302);
  assert.equal(await check(result.headers.get('location'), { confirming: true }), id);
  const returning = await (await begin())();
  assert.equal(returning.status, 302);
  assert.equal(await check(returning.headers.get('location')), id);
});

test('two students with the same mapped identifier keep their distinct source identities', async (t) => {
  const { begin, alias, admin, upstream } = await setup(t);
  await admin.identityProviders.createMapper({
    alias,
    identityProviderMapper: {
      name: 'Directory ID',
      identityProviderAlias: alias,
      identityProviderMapper: 'saml-username-idp-mapper',
      config: { target: 'BROKER_ID', template: '${ATTRIBUTE.first}.${ATTRIBUTE.surname}' },
    },
  });
  const password = randomUUID();
  await upstream.users.create({
    username: 'alex',
    email: 'alex@example.org',
    emailVerified: true,
    enabled: true,
    firstName: 'A',
    lastName: 'B',
    credentials: [{ type: 'password', value: password, temporary: false }],
  });
  assert.equal((await (await begin())()).status, 302);
  const [alice] = await admin.users.find({ email: 'alice@example.org' });
  const links = await admin.users.listFederatedIdentities({ id: alice.id });
  assert.equal(links[0].userId, 'A.B');
  const other = await (await begin('alex', password))();
  assert.equal(other.status, 400);
  assert.deepEqual(await admin.users.listFederatedIdentities({ id: alice.id }), links);
  assert.deepEqual(await admin.users.find({ email: 'alex@example.org' }), []);
  assert.equal((await (await begin())()).status, 302);
});
test('a SAML user supplies missing profile values before first sign-in creates the link', async (t) => {
  const { begin, admin, alias, check } = await setup(t);
  const mappers = await admin.identityProviders.findMappers({ alias });
  const surname = mappers.find((m) => m.name === 'Surname');
  await admin.identityProviders.delMapper({ alias, id: surname.id });
  const review = await (await begin())();
  assert.match(await review.clone().text(), /id="kc-idp-review-profile-form"/);
  assert.deepEqual(await admin.users.find({ email: 'alice@example.org' }), []);
  const done = await submit(review, {
    username: 'alice',
    firstName: 'A',
    lastName: 'Student',
    email: 'alice@example.org',
  });
  assert.equal(done.status, 302);
  const id = await check(done.headers.get('location'));
  assert.equal((await admin.users.findOne({ id })).lastName, 'Student');
});
test('SAML broker sign-in enrolls a local authenticator and challenges the same linked user on return', async (t) => {
  const { admin, begin, provider, check } = await setup(t);
  await postFlow(admin, provider, 'SAML OTP', 'auth-otp-form');
  const page = await (await begin())();
  const secret = (await page.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  const phone = new TOTP({ secret });
  const done = await submit(page, { otp: phone.generate(), userLabel: 'Phone' });
  assert.equal(done.status, 302);
  const id = await check(done.headers.get('location'));
  const challenge = await (await begin())();
  assert.match(await challenge.clone().text(), /id="otp"/);
  const result = await submit(challenge, { otp: phone.generate({ timestamp: Date.now() + 30000 }) });
  assert.equal(result.status, 302);
  assert.equal(await check(result.headers.get('location')), id);
});
