import Database from 'better-sqlite3';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { fixture } from './fixture.mjs';
import { submit } from './forms.mjs';
import { reviewFixture as setup } from './broker-review-contract.mjs';
const fields = { username: 'alice', email: 'alice@example.org', firstName: 'A', lastName: 'B' };
test('first sign-in validates before persistence, retains edits and binds a review to one browser submission', async (t) => {
  const { admin, begin, find, required, people } = await setup(t);
  await required(true);
  const review = await begin();
  const html = await review.clone().text();
  assert.match(html, /kc-idp-review-profile-form/);
  assert.doesNotMatch(html, /type="password"|id="kc-social-providers"/);
  assert.equal(await find('alice'), undefined);
  const submitted = { ...fields, firstName: 'Alicia', office: 'invalid' };
  const retry = await submit(review, submitted);
  assert.equal(retry.status, 200);
  assert.match(await retry.clone().text(), /role="alert"/);
  assert.match(await retry.clone().text(), /value="Alicia"/);
  assert.equal(await find('alice'), undefined);
  assert.equal((await submit(review, { ...submitted, office: 'DE100' })).status, 400);
  const done = await submit(retry, {
    ...submitted,
    email: 'ALICE@example.org',
    office: 'DE100',
    enabled: 'false',
    emailVerified: 'false',
  });
  assert.equal(done.status, 302);
  const user = await find('alice');
  assert.equal(user.firstName, 'Alicia');
  assert.equal(user.enabled, true);
  assert.equal(user.emailVerified, true);
  assert.deepEqual(user.attributes.office, ['DE100']);
  assert.equal((await admin.users.listFederatedIdentities({ id: user.id }))[0].userId, people.alice.id);
  assert.equal((await begin()).status, 302);
});
test('review edits cannot inherit trust from the original provider address or change a linked account', async (t) => {
  const { admin, begin, find, mode, alias } = await setup(t);
  await mode('on');
  const done = await submit(await begin(), {
    ...fields,
    email: 'changed@example.org',
    emailVerified: 'true',
  });
  assert.equal(done.status, 302);
  assert.equal((await find('alice')).emailVerified, false);
  const password = randomUUID();
  const { id } = await admin.users.create({
    username: 'resident',
    email: 'resident@example.org',
    firstName: 'Local',
    lastName: 'Account',
    emailVerified: true,
    enabled: true,
    credentials: [{ type: 'password', value: password, temporary: false }],
  });
  await admin.groups.create({ name: 'Enrolled' });
  await admin.identityProviders.createMapper({
    alias,
    identityProviderMapper: {
      name: 'Confirmed',
      identityProviderAlias: alias,
      identityProviderMapper: 'oidc-hardcoded-group-idp-mapper',
      config: { group: '/Enrolled', syncMode: 'FORCE' },
    },
  });
  const review = await begin('river');
  const prompt = await submit(review, { ...fields, username: 'river', email: 'resident@example.org' });
  assert.match(await prompt.clone().text(), /Link your existing account/);
  assert.deepEqual(await admin.users.listFederatedIdentities({ id }), []);
  assert.equal(await find('river'), undefined);
  assert.deepEqual(await admin.users.listGroups({ id }), []);
  const linked = await submit(prompt, { username: 'resident', password });
  assert.equal((await admin.users.listGroups({ id }))[0]?.path, '/Enrolled');
  assert.equal(linked.status, 302);
  const user = await find('resident');
  assert.equal(user.firstName, 'Local');
  assert.equal(user.email, 'resident@example.org');
  assert.equal((await admin.users.listFederatedIdentities({ id })).length, 1);
});
test('review rechecks flow configuration, pending identities and provider availability', async (t) => {
  const { admin, begin, mode, provider, alias, find } = await setup(t);
  await mode('on');
  const obsolete = await begin();
  await mode('off');
  assert.equal((await submit(obsolete, fields)).status, 400);
  assert.equal(await find('alice'), undefined);
  await mode('on');
  const cancelled = await begin();
  await admin.identityProviders.update({ alias }, { ...provider, enabled: false });
  assert.equal((await submit(cancelled, fields)).status, 400);
  assert.equal(await find('alice'), undefined);
  await admin.identityProviders.update({ alias }, provider);
  const a = await begin(),
    b = await begin();
  assert.equal((await submit(a, fields)).status, 302);
  assert.equal((await submit(b, { ...fields, username: 'other', email: 'other@example.org' })).status, 400);
  assert.equal(await find('other'), undefined);
});
test('a copied broker flow retains its review mode and boolean settings on realm transfer', async (t) => {
  const { admin, realm, mode } = await setup(t);
  await mode('on');
  const { authenticationFlows, authenticatorConfig } = await admin.realms.export({
    realm,
    exportClients: false,
    exportGroupsAndRoles: false,
  });
  const copy = 'review-copy';
  await admin.realms.create({ realm: copy, enabled: true, authenticationFlows, authenticatorConfig });
  admin.setConfig({ realmName: copy });
  const api = admin.authenticationManagement;
  const steps = await api.getExecutions({ flow: 'School onboarding' });
  for (const [provider, key, expected] of [
    ['idp-review-profile', 'update.profile.on.first.login', 'on'],
    ['idp-create-user-if-unique', 'require.password.update.after.registration', 'false'],
  ]) {
    const { authenticationConfig: id } = steps.find((s) => s.providerId === provider);
    assert.equal((await api.getConfig({ id })).config[key], expected);
  }
});

test('upgrading a realm adds profile review and keeps existing authentication settings', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'broker-review-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'realm.db') };
  const first = await fixture(null, { storage });
  const flow = 'first broker login',
    custom = 'Existing login';
  let before;
  try {
    await first.admin.authenticationManagement.copyFlow({ flow: 'browser', newName: custom });
    before = await first.admin.authenticationManagement.getExecutions({ flow: custom });
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    const state = JSON.parse(db.prepare('SELECT data FROM realm_authentication').get().data);
    state.flows = state.flows.filter((f) => f.alias !== flow);
    state.configs = state.configs.filter(
      (c) =>
        ![
          'review profile config',
          'create unique user config',
          'first-broker-login-conditional-credential',
        ].includes(c.alias),
    );
    db.prepare('UPDATE realm_authentication SET data=?').run(JSON.stringify(state));
    assert.equal(
      db.prepare('DELETE FROM knex_migrations WHERE name=?').run('035-first-broker-login').changes,
      1,
    );
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  const api = admin.authenticationManagement;
  assert.deepEqual(await api.getExecutions({ flow: custom }), before);
  const [review] = await api.getExecutions({ flow });
  assert.equal(review.providerId, 'idp-review-profile');
  assert.equal(
    (await api.getConfig({ id: review.authenticationConfig })).config['update.profile.on.first.login'],
    'missing',
  );
});
test('review uses upstream values and checks inherited administrative roles before assigning access', async (t) => {
  const { admin, begin, mode, find, alias } = await setup(t);
  await mode('on');
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const permission = await admin.clients.findRole({ id: management.id, roleName: 'view-users' });
  const parent = await admin.groups.create({ name: 'Staff' });
  await admin.groups.createChildGroup({ id: parent.id }, { name: 'Team' });
  for (const name of ['original', 'edited', 'lead', 'mixed']) await admin.roles.create({ name });
  const lead = await admin.roles.findOneByName({ name: 'lead' });
  let count = 0;
  const add = (identityProviderMapper, config) =>
    admin.identityProviders.createMapper({
      alias,
      identityProviderMapper: {
        identityProviderAlias: alias,
        identityProviderMapper,
        config: { syncMode: 'FORCE', ...config },
        name: 'Access ' + ++count,
      },
    });
  for (const role of ['lead', 'realm-management.view-users', 'mixed', 'absent'])
    await add('oidc-hardcoded-role-idp-mapper', { role });
  for (const group of ['/Staff/Team', '/Missing']) await add('oidc-hardcoded-group-idp-mapper', { group });
  for (const [role, value] of [
    ['original', 'A'],
    ['edited', 'Edited'],
    ['mixed', 'Other'],
  ])
    await add('oidc-role-idp-mapper', { role, claim: 'given_name', 'claim.value': value });
  const review = await begin();
  await admin.roles.createComposite({ roleId: lead.id }, [permission]);
  await admin.groups.addRealmRoleMappings({ id: parent.id, roles: [lead] });
  assert.equal((await submit(review, { ...fields, firstName: 'Edited' })).status, 302);
  const { id } = await find('alice');
  for (let i = 0; i < 2; i++) {
    if (i) assert.equal((await begin()).status, 302);
    const names = (await admin.users.listRealmRoleMappings({ id })).map((r) => r.name);
    assert.deepEqual(names.filter((n) => ['original', 'edited', 'mixed', 'lead'].includes(n)).sort(), [
      'mixed',
      'original',
    ]);
    assert.deepEqual(await admin.users.listClientRoleMappings({ id, clientUniqueId: management.id }), []);
    assert.deepEqual(await admin.users.listGroups({ id }), []);
  }
});

test('The realm first login binding supplies profile review when the provider uses the realm default', async (t) => {
  const { admin, provider, realm, alias, begin, mode } = await setup(t);
  const flow = provider.firstBrokerLoginFlowAlias;
  const api = admin.authenticationManagement;
  const { id } = (await api.getFlows()).find((f) => f.alias === flow);
  const ui = async (path) => {
    const res = await fetch(
      admin.baseUrl + '/admin/realms/' + realm + '/ui-ext/authentication-management/' + path,
      { headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
    );
    assert.equal(res.status, 200);
    return res.json();
  };
  assert.deepEqual((await ui('flows')).find((f) => f.id === id).usedBy, {
    type: 'SPECIFIC_PROVIDERS',
    values: [alias],
  });
  assert.deepEqual(await ui('idp/' + id + '?search=school'), [{ label: alias }]);
  await mode('on');
  await admin.identityProviders.update({ alias }, { ...provider, firstBrokerLoginFlowAlias: undefined });
  await admin.realms.update({ realm }, { firstBrokerLoginFlow: flow });
  assert.deepEqual((await ui('flows')).find((f) => f.id === id).usedBy, { type: 'DEFAULT', values: [flow] });
  assert.deepEqual(await ui('idp/' + id), []);
  assert.match(await (await begin()).text(), /kc-idp-review-profile-form/);
  await admin.realms.update({ realm }, { firstBrokerLoginFlow: 'first broker login' });
  assert.equal((await begin('sky')).status, 302);
  await assert.rejects(
    admin.realms.update({ realm }, { firstBrokerLoginFlow: 'clients' }),
    (e) => e.response?.status === 400,
  );
});
