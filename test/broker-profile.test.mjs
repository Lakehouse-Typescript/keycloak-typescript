import assert from 'node:assert/strict';
import { test } from 'node:test';
import { alias, clientId, example } from './broker-auth-fixture.mjs';

test('Essential claims are checked only in the signed ID token before UserInfo, linking or local sign-in', async (t) => {
  const { admin, realm, set, mock, login, start } = await example(t);
  await admin.realms.updateConfigEvents(
    { realm },
    { eventsEnabled: true, enabledEventTypes: ['IDENTITY_PROVIDER_LOGIN_ERROR'] },
  );
  const filter = {
    filteredByClaim: 'true',
    claimFilterName: 'office.region',
    claimFilterValue: 'eu-(west|north)',
  };
  await set(filter);
  mock.profileFields = { 'office.region': 'eu-west' };
  for (const value of [undefined, null, [], {}, ['not-eu-west'], [['eu-west']], 'eu-west-extra']) {
    mock.idFields = { office: { region: 'eu-west' }, 'office.region': value };
    const denied = await login(502);
    assert.equal(denied.headers.get('location'), null);
    const html = await denied.text();
    assert.match(html, /essential claim/i);
    assert.doesNotMatch(html, /eu-west|office\.region/);
  }
  assert.ok(!mock.paths.includes('/info'));
  assert.deepEqual(await admin.users.find({ username: 'river' }), []);
  const events = await admin.realms.findEvents({ realm });
  assert.equal(events.length, 7);
  assert.ok(
    events.every(
      (e) =>
        e.type === 'IDENTITY_PROVIDER_LOGIN_ERROR' &&
        e.error === 'identity_provider_login_failure' &&
        e.clientId === 'portal' &&
        e.details.identity_provider === alias,
    ),
  );
  assert.doesNotMatch(JSON.stringify(events), /eu-west|office\.region/);
  mock.idFields = { 'office.region': ['other', 'eu-north'] };
  await login();
  const [river] = await admin.users.find({ username: 'river' });
  const pending = await start();
  await set({ ...filter, claimFilterName: 'staff', claimFilterValue: 'true' });
  assert.equal((await pending()).status, 400);
  const count = (await admin.users.listSessions({ id: river.id })).length;
  mock.idFields = { staff: false };
  await login(502);
  assert.equal((await admin.users.listSessions({ id: river.id })).length, count);
  mock.idFields = { staff: true };
  await login();
  await set({ ...filter, claimFilterName: 'level', claimFilterValue: '2[0-9]' });
  mock.idFields = { level: 27 };
  await login();
  for (const changes of [
    { claimFilterValue: '[' },
    { claimFilterName: '' },
    { claimFilterValue: 'a'.repeat(4097) },
  ])
    await assert.rejects(set({ ...filter, ...changes }), (e) => e.response?.status === 400);
  await set({ ...filter, filteredByClaim: 'false' });
  await login();
});

test('Trusted email uses the verdict for the selected address across first sign-in, IMPORT and FORCE', async (t) => {
  const { admin, set, mock, login } = await example(t);
  const user = async () => (await admin.users.find({ username: 'river' }))[0];
  const email = 'river@example.org';
  mock.idFields = { email: email.toUpperCase(), email_verified: false };
  mock.profileFields = { email_verified: undefined };
  await login();
  const first = await user();
  assert.equal(first.emailVerified, false);
  mock.profileFields = { email_verified: true };
  await set({ syncMode: 'IMPORT' });
  await login();
  assert.equal((await user()).emailVerified, false);
  const force = { syncMode: 'FORCE' };
  await set(force);
  await login();
  assert.equal((await user()).emailVerified, true);
  mock.idFields = { email, email_verified: true };
  mock.profileFields = { email_verified: 'false' };
  await login();
  assert.equal((await user()).emailVerified, false);
  mock.profileFields = { email: undefined, email_verified: false };
  await login();
  assert.equal((await user()).emailVerified, true);
  mock.idFields = { email, email_verified: false };
  mock.profileFields = { email: 'updated@example.org', email_verified: undefined };
  await login();
  const updated = await user();
  assert.equal(updated.id, first.id);
  assert.equal(updated.email, 'updated@example.org');
  assert.equal(updated.emailVerified, true);
  await admin.users.update({ id: first.id }, { emailVerified: false });
  await login();
  assert.equal((await user()).emailVerified, false);
  mock.profileFields = { email: 'updated@example.org', email_verified: true };
  await set(force, false);
  await login();
  assert.equal((await user()).emailVerified, false);
  await set(force);
  await login();
  assert.equal((await user()).emailVerified, true);
  await set(force, false);
  await login();
  assert.equal((await user()).emailVerified, true);
});

test('OIDC full names split at the final space and profile fallbacks stay separate from raw mapper claims', async (t) => {
  const { admin, mock, login } = await example(t);
  await admin.users.updateProfile({
    ...(await admin.users.getProfile()),
    unmanagedAttributePolicy: 'ADMIN_VIEW',
  });
  await admin.identityProviders.createMapper({
    alias,
    identityProviderMapper: {
      name: 'Given name from raw claims',
      identityProviderAlias: alias,
      identityProviderMapper: 'oidc-user-attribute-idp-mapper',
      config: { claim: 'given_name', 'user.attribute': 'originalGivenName' },
    },
  });
  mock.idFields = {
    given_name: 'Token',
    family_name: 'Person',
    preferred_username: 'old',
    email: 'fallback@example.org',
    email_verified: true,
  };
  mock.profileFields = {
    given_name: undefined,
    family_name: undefined,
    preferred_username: undefined,
    name: 'Mary Jane Watson',
    email: undefined,
    email_verified: undefined,
  };
  await login();
  const [person] = await admin.users.find({ email: 'fallback@example.org' });
  assert.equal(person.username, 'fallback@example.org');
  assert.equal(person.firstName, 'Mary Jane');
  assert.deepEqual(person.attributes.originalGivenName, ['Token']);
  assert.equal(person.lastName, 'Watson');
  assert.equal(person.emailVerified, true);
  assert.equal((await admin.users.listFederatedIdentities({ id: person.id }))[0].userId, 'member');
});

test('A mapped OIDC address gets its own verification state', async (t) => {
  const { admin, login, set } = await example(t);
  await admin.identityProviders.createMapper({
    alias,
    identityProviderMapper: {
      name: 'Routing address',
      identityProviderAlias: alias,
      identityProviderMapper: 'hardcoded-attribute-idp-mapper',
      config: { attribute: 'email', 'attribute.value': 'other@example.org', syncMode: 'FORCE' },
    },
  });
  await set({ syncMode: 'FORCE' });
  for (let i = 0; i < 2; ++i) {
    await login();
    const [user] = await admin.users.find({ username: 'river' });
    assert.equal(user.email, 'other@example.org');
    assert.equal(user.emailVerified, false);
  }
});

for (const provider of ['oidc', 'keycloak-oidc']) {
  test(
    provider +
      ' verifies required access tokens even without role mappers and uses only the ID token for entry',
    async (t) => {
      const { set, keys, login, mock, admin } = await example(t, provider);
      const generic = provider === 'oidc';
      const options = { isAccessTokenJWT: String(generic) };
      await set(options);
      await login(400);
      const valid = generic ? { scope: 'openid' } : { azp: clientId, typ: 'Bearer' };
      for (const invalid of [
        { sub: 'another-user' },
        { azp: 'another-client' },
        { iss: 'https://different.example.org' },
        ...(generic ? [] : [{ typ: 'ID' }, { azp: undefined }]),
      ]) {
        mock.accessFields = { ...valid, ...invalid };
        await login(400);
      }
      mock.accessFields = valid;
      mock.accessKey = keys[1];
      await login(400);
      mock.accessKey = keys[0];
      await set({ ...options, filteredByClaim: 'true', claimFilterName: 'region', claimFilterValue: 'eu' });
      mock.accessFields = { ...valid, region: 'eu' };
      await login(502);
      assert.ok(!mock.paths.includes('/info'));
      assert.deepEqual(await admin.users.find({ username: 'river' }), []);
      mock.idFields = { region: 'eu' };
      await login();
      assert.equal((await admin.users.find({ username: 'river' })).length, 1);
    },
  );
}
