import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import Admin from '@keycloak/keycloak-admin-client';
import { fixture, tenant, post } from './fixture.mjs';
import { roundTrip } from './realm-roundtrip.mjs';
import { transferData } from './transfer-contract.mjs';

test('An exported realm restores on another server and grants access through its default group', async (t) => {
  const from = await fixture(t),
    to = await fixture(t);
  await roundTrip(from.admin, to.admin);
});

test('Imports roll back overwritten resources on a late conflict or invalid reference', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const realm = 'teams';
  const alice = await tenant(admin, realm);
  const apply = (rep) => admin.realms.partialImport({ realm, rep });
  const { data, secret } = transferData();
  const initial = await apply(data);
  const id = (type) => initial.results.find((r) => r.resourceType === type).id;
  const login = async () =>
    post(baseUrl + '/realms/teams/protocol/openid-connect/token', {
      client_id: 'portal',
      client_secret: secret,
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
    });
  assert.equal((await login()).status, 200);
  const lookup = () => admin.realms.getGroupByPath({ realm, path: 'HQ' });
  const check = async () => {
    assert.equal((await lookup()).id, id('GROUP'));
    assert.equal((await admin.clients.findOne({ id: id('CLIENT') })).clientId, 'portal');
    assert.equal((await admin.users.findOne({ id: id('USER') })).username, 'mira');
    assert.equal((await admin.identityProviders.findOne({ alias: 'partner' })).internalId, id('IDP'));
    assert.equal((await admin.users.findOne({ id: alice.id })).username, 'alice');
    assert.equal((await login()).status, 200);
  };
  await assert.rejects(
    apply({ ...data, ifResourceExists: 'OVERWRITE', users: [{ username: 'mira', groups: ['/missing'] }] }),
    (e) => e.response?.status === 404,
  );
  await check();
  await assert.rejects(
    apply({
      clients: [{ clientId: 'new-client' }],
      users: [{ username: 'someone', email: 'alice@example.org' }],
    }),
    (e) => e.response?.status === 409,
  );
  assert.equal((await admin.clients.find({ clientId: 'new-client' })).length, 0);
  await assert.rejects(
    apply({
      roles: {
        realm: [
          { name: 'lead', composites: { realm: ['editor'] } },
          { name: 'editor', composites: { realm: ['lead'] } },
        ],
      },
    }),
    (e) => e.response?.status === 400,
  );
  assert.equal((await admin.roles.find({ search: 'lead' })).length, 0);
  await assert.rejects(
    apply({ ifResourceExists: 'UNKNOWN', clients: [{ clientId: 'demo' }] }),
    (e) => e.response?.status === 400,
  );
  const overwritten = await apply({ ...data, ifResourceExists: 'OVERWRITE' });
  assert.deepEqual([overwritten.overwritten, overwritten.added, overwritten.skipped], [9, 4, 0]);
  assert.notEqual((await lookup()).id, id('GROUP'));
  assert.equal(await admin.users.findOne({ id: id('USER') }), null);
  assert.equal((await login()).status, 200);
});

test('Transfer permissions follow the selected sections and the active realm', async (t) => {
  const { baseUrl, admin } = await fixture(t);
  const { id, password } = await tenant(admin);
  const realm = 'teams';
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const actor = new Admin({ baseUrl, realmName: realm });
  const denied = (promise) => assert.rejects(promise, (e) => e.response?.status === 403);
  async function add(name) {
    const role = await admin.clients.findRole({ id: management.id, roleName: name });
    await admin.users.addClientRoleMappings({ id, clientUniqueId: management.id, roles: [role] });
    await actor.auth({ grantType: 'password', clientId: 'admin-cli', username: 'alice', password });
  }
  const groups = () => actor.realms.export({ realm, exportGroupsAndRoles: true });
  const clients = () => actor.realms.export({ realm, exportClients: true });
  const apply = () =>
    actor.realms.partialImport({ realm, rep: { groups: [{ name: 'team', path: '/team' }] } });
  await add('view-realm');
  await denied(actor.realms.export({ realm }));
  await denied(apply());
  await add('manage-realm');
  assert.equal((await apply()).added, 1);
  assert.equal((await actor.realms.export({ realm })).realm, realm);
  await denied(groups());
  await denied(clients());
  await denied(actor.realms.getGroupByPath({ realm, path: 'team' }));
  await add('view-users');
  assert.equal((await groups()).groups[0].path, '/team');
  assert.equal((await actor.realms.getGroupByPath({ realm, path: 'team' })).path, '/team');
  await denied(clients());
  await add('view-clients');
  assert.ok((await clients()).clients.length);
  await assert.rejects(actor.realms.export({ realm: 'master' }), (e) =>
    [401, 403].includes(e.response?.status),
  );
});

test('Restoring configuration remaps custom flows and keeps credentials local to the destination', async (t) => {
  const { admin } = await fixture(t);
  const realm = 'source';
  await tenant(admin, realm);
  const flow = 'Work login';
  await admin.authenticationManagement.copyFlow({ flow: 'browser', newName: flow });
  await admin.authenticationManagement.copyFlow({ flow: 'registration', newName: 'Join' });
  const executions = () => admin.authenticationManagement.getExecutions({ flow });
  const original = await executions();
  const mail = randomUUID(),
    secret = randomUUID();
  await admin.realms.update(
    { realm },
    { browserFlow: flow, registrationFlow: 'Join', smtpServer: { host: 'localhost', password: mail } },
  );
  const alias = 'UPDATE_EMAIL';
  const action = await admin.authenticationManagement.getRequiredActionForAlias({ alias });
  await admin.authenticationManagement.updateRequiredAction({ alias }, { ...action, enabled: true });
  const originalClient = await admin.clients.create({
    clientId: 'console-test',
    secret,
    attributes: { 'api.key': secret },
    serviceAccountsEnabled: true,
    authorizationServicesEnabled: true,
  });
  await admin.clients.createResource(originalClient, {
    name: 'Invoice',
    type: 'invoice',
    uris: ['/invoices/*'],
  });
  const exported = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true });
  assert.equal(JSON.stringify(exported).includes(mail), false);
  assert.equal(JSON.stringify(exported).includes(secret), false);
  assert.equal(exported.signing, undefined);
  const before = await admin.realms.getKeys({ realm });
  admin.setConfig({ realmName: 'master' });
  const target = 'target';
  await admin.realms.create({ ...exported, realm: target });
  admin.setConfig({ realmName: target });
  const restored = await admin.realms.findOne({ realm: target });
  assert.equal(restored.browserFlow, flow);
  assert.equal(restored.registrationFlow, 'Join');
  assert.equal(restored.smtpServer.password, undefined);
  assert.notEqual((await admin.realms.getKeys({ realm: target })).active.RS256, before.active.RS256);
  const current = await executions();
  assert.deepEqual(
    current.map((s) => s.providerId),
    original.map((s) => s.providerId),
  );
  assert.ok(current.every((s) => !original.some((a) => a.id === s.id)));
  assert.equal((await admin.authenticationManagement.getRequiredActionForAlias({ alias })).enabled, true);
  const [client] = await admin.clients.find({ clientId: 'console-test' });
  const provisioned = await admin.clients.getClientSecret({ id: client.id });
  assert.ok(provisioned.value && provisioned.value !== secret && provisioned.value !== '**********');
  assert.ok(client.authorizationServicesEnabled);
  const account = await admin.clients.getServiceAccountUser({ id: client.id });
  const assigned = await admin.users.listClientRoleMappings({ id: account.id, clientUniqueId: client.id });
  assert.ok(assigned.some((r) => r.name === 'uma_protection'));
  assert.equal((await admin.clients.listResources({ id: client.id }))[0].name, 'Invoice');
  const malformed = structuredClone(exported);
  malformed.realm = 'invalid';
  malformed.authenticationFlows.find((f) => f.alias === flow).authenticationExecutions[0].flowAlias = flow;
  admin.setConfig({ realmName: 'master' });
  await assert.rejects(admin.realms.create(malformed), (e) => e.response?.status === 400);
  assert.equal(await admin.realms.findOne({ realm: 'invalid' }), null);
});
