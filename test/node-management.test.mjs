import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './fixture.mjs';
import { nodeApp, nodeProfile, nodeEvents } from './node-management-contract.mjs';
import { policy } from './client-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

async function setup(t) {
  const { baseUrl, admin } = await fixture(t);
  const realm = 'nodes';
  await admin.realms.create({ realm, enabled: true, eventsEnabled: true, enabledEventTypes: nodeEvents });
  admin.setConfig({ realmName: realm });
  return { baseUrl, admin, realm, ...(await nodeApp(admin, realm)) };
}

test('Concurrent node heartbeats merge and repeated removals affect only the authenticated client', async (t) => {
  const { admin, realm, send, nodes } = await setup(t);
  const other = await nodeApp(admin, realm, 'other');
  const names = Array.from({ length: 8 }, (_, i) => 'host-' + i + '.example.test');
  const results = await Promise.all([...names, names[0]].map((name) => send(name)));
  assert.ok(results.every((r) => r.status === 204));
  assert.deepEqual(Object.keys(await nodes()).sort(), names);
  assert.equal((await other.send(names[0])).status, 204);
  const removed = await Promise.all([...names, names[0]].map((name) => send(name, true)));
  assert.ok(removed.every((r) => r.status === 204));
  assert.deepEqual(await nodes(), {});
  assert.deepEqual(Object.keys(await other.nodes()), [names[0]]);
});

test('Registered hosts still require explicit callback origins', async (t) => {
  const { admin, app, send } = await setup(t);
  await admin.clients.update(app, { adminUrl: 'https://portal.example.test/adapter' });
  assert.equal((await send('east.example.test')).status, 204);
  const expected = { failedRequests: ['https://east.example.test/adapter'] };
  assert.deepEqual(await admin.clients.testNodesAvailable(app), expected);
  assert.deepEqual(await admin.clients.pushRevocation(app), expected);
});

test('Policy conditions use the existing client and require every selected hostname rule', async (t) => {
  const { admin, app, send, nodes } = await setup(t);
  await admin.clientPolicies.createProfiles({
    profiles: [nodeProfile('Region', ['(east|west)[.]test']), nodeProfile('Primary', ['[', 'east[.]test'])],
  });
  await admin.clientPolicies.updatePolicy({
    policies: [policy('Eligible', ['Region', 'Primary'], 'client-roles', { roles: ['cluster'] })],
  });
  assert.equal((await send('legacy.test')).status, 204);
  await admin.clients.createRole({ ...app, name: 'cluster' });
  assert.equal((await send('west.test')).status, 400);
  assert.equal((await send('east.test.invalid')).status, 400);
  assert.equal((await send('EAST.test')).status, 204);
  await admin.clients.update(app, { registeredNodes: { 'legacy.test': 1 } });
  assert.equal((await nodes())['legacy.test'], 1);
  assert.equal((await send('legacy.test')).status, 400);
  assert.equal((await send('legacy.test', true)).status, 204);
  assert.deepEqual(Object.keys(await nodes()), ['EAST.test']);
});

test('Invalid submissions preserve registration state and keep request metadata out of events', async (t) => {
  const { admin, realm, root, params, send, nodes } = await setup(t);
  const invalid = 'https://example.test/invalid/path';
  for (const name of [
    '',
    ' node.example.test',
    'name:443',
    '[::1]:80',
    invalid,
    '127.1',
    'hello world',
    'a'.repeat(254),
  ]) {
    const response = await send(name);
    assert.equal(response.status, 400, name);
    assert.equal((await response.json()).error, 'invalid_request');
  }
  assert.equal((await fetch(root + 'register-node')).status, 405);
  assert.equal((await send('apps.example.test', false, {})).status, 401);
  assert.deepEqual(await nodes(), {});
  const events = JSON.stringify(await admin.realms.findEvents({ realm }));
  assert.ok(!events.includes(invalid));
  assert.ok(!events.includes(params.client_secret));
  await admin.realms.update({ realm }, { enabled: false });
  assert.equal((await send('apps.example.test')).status, 401);
  await admin.realms.update({ realm }, { enabled: true });
  assert.deepEqual(await nodes(), {});
});

test('Dynamic node policy refusal rolls back the initial count, client changes and token rotation', async (t) => {
  const { admin, realm, baseUrl } = await setup(t);
  await admin.clientPolicies.createProfiles({ profiles: [nodeProfile('Region', ['east[.]test'])] });
  await admin.clientPolicies.updatePolicy({ policies: [policy('Nodes', ['Region'])] });
  const grant = await admin.realms.createClientsInitialAccess({ realm }, { count: 1 });
  const endpoint = baseUrl + '/realms/' + realm + '/clients-registrations/default';
  const write = (nodes, token) =>
    registrationRequest(token ? 'PUT' : 'POST', endpoint + (token ? '/dynamic' : ''), token ?? grant.token, {
      clientId: 'dynamic',
      registeredNodes: nodes,
    });
  assert.equal((await write({ 'west.test': 1 })).status, 400);
  const created = await write({ 'east.test': 1 });
  assert.equal(created.status, 201);
  const token = created.data.registrationAccessToken;
  assert.equal((await write({ 'east.test': 2, 'west.test': 2 }, token)).status, 400);
  const read = await registrationRequest('GET', endpoint + '/dynamic', token);
  assert.equal(read.status, 200);
  assert.deepEqual(read.data.registeredNodes, { 'east.test': 1 });
  const renewed = await write({ 'east.test': 3 }, token);
  assert.equal(renewed.status, 200);
  assert.deepEqual(renewed.data.registeredNodes, { 'east.test': 3 });
  assert.ok(renewed.data.registrationAccessToken !== token);
});
