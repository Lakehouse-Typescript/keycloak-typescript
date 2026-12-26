import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { fixture, tenant, post } from './fixture.mjs';
import { clientAuthFlowContract } from './client-auth-flow-contract.mjs';

const realm = 'teams',
  flow = 'Services';
const invalid = (e) => e.response?.status === 400;
const unknown = (e) => e.response?.status === 404;
const storageFor = async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'client-flow-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(folder, 'test.sqlite') };
};
const service = async (admin, realm) => {
  const client_id = 'workload',
    client_secret = randomUUID();
  await admin.clients.create({ clientId: client_id, serviceAccountsEnabled: true, secret: client_secret });
  return (base) =>
    post(base + '/realms/' + realm + '/protocol/openid-connect/token', {
      grant_type: 'client_credentials',
      client_id,
      client_secret,
    });
};
async function disableSecret(admin) {
  const api = admin.authenticationManagement;
  await api.copyFlow({ flow: 'clients', newName: flow });
  const item = (await api.getExecutions({ flow })).find((e) => e.providerId === 'client-secret');
  await api.updateExecution({ flow }, { ...item, requirement: 'DISABLED' });
  return item.id;
}
test('Realm client authentication follows the Java method and priority matrix', async (t) => {
  const { admin } = await fixture(t);
  await clientAuthFlowContract(admin);
});
test('Bound client flows enforce provider families and stay valid after rejected changes', async (t) => {
  const { admin } = await fixture(t);
  await tenant(admin, realm);
  const api = admin.authenticationManagement;
  await disableSecret(admin);
  const flowId = (await api.getFlows()).find((f) => f.alias === flow).id;
  await admin.realms.update({ realm }, { clientAuthenticationFlow: flow });
  await assert.rejects(api.deleteFlow({ flowId }), invalid);
  for (const candidate of ['browser', 'direct grant', 'registration', 'reset credentials', 'absent']) {
    await assert.rejects(admin.realms.update({ realm }, { clientAuthenticationFlow: candidate }), invalid);
  }
  for (const field of ['browserFlow', 'directGrantFlow', 'registrationFlow', 'resetCredentialsFlow']) {
    await assert.rejects(admin.realms.update({ realm }, { [field]: flow }), invalid);
  }
  await assert.rejects(api.addExecutionToFlow({ flow, provider: 'auth-cookie' }), unknown);
  await assert.rejects(
    api.addFlowToFlow({ flow, alias: 'Child', type: 'basic-flow', provider: 'basic-flow' }),
    invalid,
  );
  await api.copyFlow({ flow: 'browser', newName: 'Interactive' });
  await assert.rejects(api.addExecutionToFlow({ flow: 'Interactive', provider: 'client-secret' }), unknown);
  await assert.rejects(api.addExecutionToFlow({ flow: 'clients', provider: 'client-secret' }), invalid);
  assert.equal((await admin.realms.findOne({ realm })).clientAuthenticationFlow, flow);
  assert.equal((await api.getExecutions({ flow })).length, 5);
  assert.ok(!(await api.getAuthenticatorProviders()).some((p) => p.id === 'client-secret'));
  assert.equal((await api.getClientAuthenticatorProviders()).filter((p) => p.supportsSecret).length, 2);
});
test('Realm import rebuilds execution IDs and keeps each client policy independent', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  await tenant(admin, realm);
  const id = await disableSecret(admin);
  const send = await service(admin, realm);
  await admin.realms.update({ realm }, { clientAuthenticationFlow: flow });
  const snapshot = await admin.realms.export({ realm, exportClients: false, exportGroupsAndRoles: false });
  const copy = 'transferred';
  await admin.realms.create({ ...snapshot, realm: copy });
  admin.setConfig({ realmName: copy });
  const api = admin.authenticationManagement;
  const second = await service(admin, copy);
  assert.equal((await second(baseUrl)).status, 401);
  const step = (await api.getExecutions({ flow })).find((s) => s.providerId === 'client-secret');
  assert.notEqual(step.id, id);
  await api.updateExecution({ flow }, { ...step, requirement: 'ALTERNATIVE' });
  assert.equal((await second(baseUrl)).status, 200);
  assert.equal((await send(baseUrl)).status, 401);
  const custom = snapshot.authenticationFlows.find((f) => f.alias === flow);
  custom.authenticationExecutions[0].authenticator = 'auth-cookie';
  await assert.rejects(admin.realms.create({ ...snapshot, realm: 'invalid-family' }), invalid);
  custom.authenticationExecutions[0].authenticator = 'client-secret';
  custom.authenticationExecutions[0].requirement = 'CONDITIONAL';
  await assert.rejects(admin.realms.create({ ...snapshot, realm: 'invalid-requirement' }), invalid);
});
test('Two nodes see method changes immediately and retain the realm binding after restart', async (t) => {
  const storage = await storageFor(t);
  const first = await fixture(null, { storage });
  const options = { storage, bootstrapAdmin: first.bootstrapAdmin };
  let send;
  try {
    const { admin } = first;
    await tenant(admin, realm);
    send = await service(admin, realm);
    await disableSecret(admin);
    const other = await fixture(null, options);
    try {
      assert.equal((await send(other.baseUrl)).status, 200);
      await admin.realms.update({ realm }, { clientAuthenticationFlow: flow });
      assert.equal((await send(other.baseUrl)).status, 401);
      const api = admin.authenticationManagement;
      const secret = (await api.getExecutions({ flow })).find((e) => e.providerId === 'client-secret');
      await api.updateExecution({ flow }, { ...secret, requirement: 'REQUIRED' });
      assert.equal((await send(other.baseUrl)).status, 200);
      await api.updateExecution({ flow }, { ...secret, requirement: 'DISABLED' });
    } finally {
      await other.server.close();
    }
  } finally {
    await first.server.close();
  }
  const restarted = await fixture(t, options);
  assert.equal((await send(restarted.baseUrl)).status, 401);
  restarted.admin.setConfig({ realmName: realm });
  assert.equal((await restarted.admin.realms.findOne({ realm })).clientAuthenticationFlow, flow);
});
test('Disabling federated client authentication affects both provider selection and newly seeded realms', async (t) => {
  const { admin } = await fixture(t, { oidc: { clientAuthFederated: false } });
  const api = admin.authenticationManagement;
  for (const name of ['master', realm]) {
    if (name === realm) await tenant(admin, realm);
    const methods = await api.getExecutions({ flow: 'clients' });
    assert.deepEqual(
      methods.map((m) => m.providerId),
      ['client-secret', 'client-jwt', 'client-secret-jwt', 'client-x509'],
    );
    assert.ok(!(await api.getClientAuthenticatorProviders()).some((p) => p.id === 'federated-jwt'));
    await api.copyFlow({ flow: 'clients', newName: flow });
    await assert.rejects(api.addExecutionToFlow({ flow, provider: 'federated-jwt' }), unknown);
  }
});
test('Upgrade and subsequent exports preserve a previous custom flow named clients', async (t) => {
  const storage = await storageFor(t);
  const first = await fixture(null, { storage });
  let send;
  try {
    await tenant(first.admin, realm);
    send = await service(first.admin, realm);
    await first.admin.authenticationManagement.copyFlow({ flow: 'browser', newName: 'Legacy' });
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    const row = db
      .prepare('select id,settings,data from realms join realm_authentication on id=realm where name=?')
      .get(realm);
    const state = JSON.parse(row.data),
      settings = JSON.parse(row.settings);
    delete settings.clientAuthenticationFlow;
    state.flows = state.flows.filter((f) => f.providerId !== 'client-flow');
    state.flows.find((f) => f.alias === 'Legacy').alias = 'clients';
    settings.browserFlow = 'clients';
    db.prepare('update realm_authentication set data=? where realm=?').run(JSON.stringify(state), row.id);
    db.prepare('update realms set settings=? where id=?').run(JSON.stringify(settings), row.id);
    assert.equal(
      db.prepare('delete from knex_migrations where name=?').run('064-client-authentication').changes,
      1,
    );
  } finally {
    db.close();
  }
  const { admin, baseUrl } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  assert.equal((await send(baseUrl)).status, 200);
  admin.setConfig({ realmName: realm });
  const snapshot = await admin.realms.export({ realm, exportClients: false, exportGroupsAndRoles: false });
  assert.equal(snapshot.browserFlow, 'clients');
  assert.equal(snapshot.clientAuthenticationFlow, 'clients built-in');
  for (const copy of ['upgraded', 'legacy']) {
    if (copy === 'legacy') {
      delete snapshot.clientAuthenticationFlow;
      snapshot.authenticationFlows = snapshot.authenticationFlows.filter(
        (f) => f.providerId !== 'client-flow',
      );
    }
    await admin.realms.create({ ...snapshot, realm: copy });
    admin.setConfig({ realmName: copy });
    const imported = await admin.realms.findOne({ realm: copy });
    assert.equal(imported.browserFlow, 'clients');
    assert.equal(imported.clientAuthenticationFlow, 'clients built-in');
    const grant = await service(admin, copy);
    assert.equal((await grant(baseUrl)).status, 200);
  }
});

test('The console scopes realm names and authentication usage to current view permissions', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { id, password } = await tenant(admin, realm);
  await admin.realms.update({ realm }, { displayName: 'Teams' });
  await admin.realms.create({ realm: 'teams-other', enabled: true });
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const role = await admin.clients.findRole({ id: management.id, roleName: 'view-realm' });
  const access = async () => {
    const result = await post(baseUrl + '/realms/' + realm + '/protocol/openid-connect/token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      username: 'alice',
      password,
    });
    assert.equal(result.status, 200);
    return (await result.json()).access_token;
  };
  const ui = (token, path) =>
    fetch(baseUrl + '/admin/realms/' + realm + '/ui-ext/' + path, {
      headers: { authorization: 'Bearer ' + token },
    });
  const names = 'realms/names',
    flows = 'authentication-management/flows';
  const prior = await access();
  assert.equal((await ui(prior, names)).status, 403);
  assert.equal((await ui(prior, flows)).status, 403);
  const mapping = { id, clientUniqueId: management.id, roles: [role] };
  await admin.users.addClientRoleMappings(mapping);
  const viewer = await access();
  assert.deepEqual(await (await ui(viewer, names)).json(), [{ name: realm, displayName: 'Teams' }]);
  assert.ok((await (await ui(viewer, flows)).json()).some((f) => f.alias === 'clients'));
  const root = await admin.getAccessToken();
  assert.deepEqual(await (await ui(root, names + '?search=teams&first=1&max=1')).json(), [
    { name: 'teams-other' },
  ]);
  await admin.users.delClientRoleMappings(mapping);
  assert.equal((await ui(viewer, names)).status, 403);
  assert.equal((await ui(viewer, flows)).status, 403);
});
