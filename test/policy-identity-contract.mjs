import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin, tenant, post } from './fixture.mjs';
import { adminCall, profile, policy, auto } from './client-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

export async function policyActor(admin, realm) {
  const alice = await tenant(admin, realm);
  const [mgmt] = await admin.clients.find({ clientId: 'realm-management' });
  const manage = await admin.clients.findRole({ id: mgmt.id, roleName: 'realm-admin' });
  await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: mgmt.id, roles: [manage] });
  const top = await admin.groups.create({ name: 'Team' });
  const sub = await admin.groups.createChildGroup({ id: top.id }, { name: 'Blue' });
  await admin.users.addToGroup({ id: alice.id, groupId: sub.id });
  const issuer = admin.baseUrl + '/realms/' + realm;
  const login = (client_id) =>
    post(issuer + '/protocol/openid-connect/token', {
      client_id,
      username: 'alice',
      password: alice.password,
      grant_type: 'password',
    });
  const response = await login('admin-cli');
  assert.equal(response.status, 200);
  const access = (await response.json()).access_token;
  const actor = { baseUrl: admin.baseUrl, getAccessToken: () => access };
  const put = async (condition, configuration, mode, extra = [], name = 'Consent') => {
    const p = policy('Review', [name], condition, configuration);
    p.conditions.push(...extra);
    if (mode) p.mode = mode;
    const result = await adminCall(admin, realm, 'client-policies/policies', { policies: [p] });
    assert.equal(result.status, 204, condition);
    if (mode) assert.equal((await admin.clientPolicies.listPolicies()).policies[0].mode, mode);
  };
  await admin.clientPolicies.createProfiles({
    profiles: [
      profile('Consent', auto('consent-required')),
      profile('Block password', 'reject-ropc-grant'),
      profile('Mapper types', {
        executor: 'allowed-protocol-mappers',
        configuration: { 'allowed-protocol-mapper-types': ['oidc-full-name-mapper'] },
      }),
    ],
  });
  async function create(who = actor) {
    const clientId = 'client-' + randomUUID();
    const r = await adminCall(who, realm, 'clients', { clientId, consentRequired: false }, 'POST');
    assert.equal(r.status, 201);
    const [app] = await admin.clients.find({ clientId });
    return app.consentRequired;
  }
  return { alice, actor, login, issuer, access, top, sub, put, create };
}

export async function policyIdentityContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'policy-' + randomUUID();
  try {
    const { alice, actor, login, issuer, access, top, sub, put, create } = await policyActor(admin, realm);
    const groups = 'client-updater-source-groups',
      roles = 'client-updater-source-roles';
    const blue = { groups: ['/Team/Blue'] };
    const other = await admin.groups.create({ name: 'Other' });
    await admin.groups.createChildGroup({ id: other.id }, { name: 'Blue' });
    await put(groups, blue);
    assert.equal(await create(), true);
    assert.equal(await create(admin), false);
    const dyn = await registrationRequest('POST', issuer + '/clients-registrations/default', access, {
      clientId: 'dynamic',
      consentRequired: false,
    });
    assert.equal(dyn.status, 201);
    assert.equal(dyn.data.consentRequired, true);
    for (const group of ['Team', 'Blue', 'Team/Blue', '/Other/Blue']) {
      await put(groups, { groups: [group] });
      assert.equal(await create(), false, group);
    }
    await put(groups, { ...blue, 'is-negative-logic': true });
    assert.equal(await create(), false);
    await admin.roles.create({ name: 'reviewer' });
    await admin.roles.create({ name: 'lead' });
    const reviewer = await admin.roles.findOneByName({ name: 'reviewer' });
    const lead = await admin.roles.findOneByName({ name: 'lead' });
    await admin.roles.createComposite({ roleId: lead.id }, [reviewer]);
    await admin.groups.addRealmRoleMappings({ id: top.id, roles: [lead] });
    await put(roles, { roles: ['missing', 'reviewer'] });
    assert.equal(await create(), true);
    await put(roles, { roles: ['realm-management.realm-admin'] });
    assert.equal(await create(), true);
    await put(roles, { roles: ['realm-admin'] });
    assert.equal(await create(), false);
    const attributes = JSON.stringify([{ key: 'tier', value: 'review' }]);
    await put('client-attributes', { attributes });
    const target = await admin.clients.create({
      clientId: 'changes',
      attributes: { tier: 'review' },
      publicClient: true,
    });
    const consent = async () => (await admin.clients.findOne(target)).consentRequired;
    assert.equal(await consent(), false);
    await admin.clients.update(target, { clientId: 'changes', attributes: { tier: 'ordinary' } });
    assert.equal(await consent(), true);
    await admin.clients.update(target, {
      clientId: 'changes',
      consentRequired: false,
      attributes: { tier: 'review' },
    });
    assert.equal(await consent(), false);
    await put('client-access-type', { type: ['public'] });
    await admin.clients.update(target, { clientId: 'changes', publicClient: false });
    assert.equal(await consent(), true);
    await admin.clients.update(target, { clientId: 'changes', publicClient: true, consentRequired: false });
    assert.equal(await consent(), true);
    const any = { condition: 'any-client', configuration: {} };
    for (const mode of ['DEFAULT', 'STRICT']) {
      await put('grant-type', { grant_types: ['password'], 'is-negative-logic': true }, mode, [any]);
      assert.equal(await create(), mode === 'DEFAULT');
      await put('client-roles', { roles: ['review'] }, mode, [any]);
      assert.equal(await create(), mode === 'DEFAULT');
      await put(groups, blue, mode, [any]);
      assert.equal(await create(), true);
    }
    await put('client-roles', { roles: ['review'] });
    const app = await admin.clients.create({
      clientId: 'app',
      publicClient: true,
      directAccessGrantsEnabled: true,
    });
    assert.equal((await admin.clients.findOne(app)).consentRequired, false);
    await admin.clients.createRole({ id: app.id, name: 'review' });
    await admin.clients.update(app, { clientId: 'app', consentRequired: false });
    assert.equal((await admin.clients.findOne(app)).consentRequired, true);
    await put('client-roles', { roles: ['missing'] });
    await admin.clients.update(app, { clientId: 'app', consentRequired: false });
    await put('client-roles', { roles: ['missing', 'review'] }, undefined, [], 'Block password');
    const refused = await login('app');
    assert.equal(refused.status, 400);
    assert.equal((await refused.json()).error, 'invalid_grant');
    await admin.clients.delRole({ ...app, roleName: 'review' });
    assert.equal((await login('app')).status, 200);
    await put(groups, blue, undefined, [], 'Mapper types');
    const mapper = 'clients/' + app.id + '/protocol-mappers/';
    const add = (who, body, op = 'models') => adminCall(who, realm, mapper + op, body, 'POST');
    const change = {
      name: 'Custom',
      protocol: 'openid-connect',
      protocolMapper: 'oidc-hardcoded-claim-mapper',
      config: { 'claim.name': 'color', 'claim.value': 'blue' },
    };
    const allowed = { ...change, name: 'Full name', protocolMapper: 'oidc-full-name-mapper', config: {} };
    const denied = await add(actor, change);
    assert.equal(denied.status, 400);
    assert.equal(denied.data.error, 'invalid_request');
    assert.equal((await add(actor, [allowed, change], 'add-models')).status, 400);
    assert.equal((await add(actor, allowed)).status, 201);
    assert.equal((await add(admin, change)).status, 201);
    const mappers = async () => (await adminCall(admin, realm, mapper + 'models')).data;
    const existing = (await mappers()).find((m) => m.name === change.name);
    const url = mapper + 'models/' + existing.id;
    assert.equal((await adminCall(actor, realm, url, { ...existing, name: 'Renamed' })).status, 204);
    assert.equal(
      (
        await adminCall(actor, realm, url, {
          ...existing,
          config: { ...existing.config, 'claim.value': 'red' },
        })
      ).status,
      400,
    );
    assert.equal((await adminCall(admin, realm, url)).data.config['claim.value'], 'blue');
    assert.equal((await adminCall(actor, realm, url, undefined, 'DELETE')).status, 204);
    await admin.users.delFromGroup({ id: alice.id, groupId: sub.id });
    await put(roles, { roles: ['reviewer'] });
    assert.equal(await create(), false);
    await put(groups, blue);
    assert.equal(await create(), false);
    return { updaterRoles: 'ok', groups: 'ok', clientRoles: 'ok', policyModes: 'ok', mapperPolicies: 'ok' };
  } finally {
    await admin.realms.del({ realm });
  }
}
