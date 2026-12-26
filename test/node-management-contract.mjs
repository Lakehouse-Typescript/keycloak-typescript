import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { masterAdmin, post } from './fixture.mjs';
import { adminCall, policy, profile } from './client-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

export const nodeEvents = [
  'REGISTER_NODE',
  'UNREGISTER_NODE',
  'REGISTER_NODE_ERROR',
  'UNREGISTER_NODE_ERROR',
];
export function nodeProfile(name, patterns) {
  return profile(name, {
    executor: 'secure-client-node-hostname',
    configuration: { 'hostname-allowed-patterns': patterns },
  });
}
export async function nodeApp(admin, realm, clientId = 'service') {
  const app = await admin.clients.create({ clientId });
  const { value: secret } = await admin.clients.getClientSecret(app);
  const root = admin.baseUrl + '/realms/' + realm + '/clients-managements/';
  const params = { client_id: clientId, client_secret: secret };
  const send = (node, remove = false, credentials = params, headers = {}) =>
    post(
      root + (remove ? 'unregister-node' : 'register-node'),
      { ...credentials, ...(node === undefined ? {} : { client_cluster_host: node }) },
      headers,
    );
  const nodes = async () => (await admin.clients.findOne(app)).registeredNodes ?? {};
  return { app, send, nodes, params, root };
}
export async function nodeManagementContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'node-api-' + randomUUID();
  await admin.realms.create({ realm, enabled: true, eventsEnabled: true, enabledEventTypes: nodeEvents });
  admin.setConfig({ realmName: realm });
  try {
    const { app, send, nodes, params } = await nodeApp(admin, realm);
    const denied = async (response, error = 'invalid_request') => {
      assert.equal(response.status, 400);
      const data = await response.json();
      assert.equal(data.error, error);
      return data.error_description;
    };
    const ok = async (response) => {
      assert.equal(response.status, 204);
      assert.equal(await response.text(), '');
    };
    await ok(await send('legacy.test'));
    await ok(await send('missing.test', true));
    assert.equal(await denied(await send(undefined)), 'Client cluster host not specified');
    await admin.clients.create({ clientId: 'public', publicClient: true });
    await denied(await send('host.example.test', false, { client_id: 'public' }), 'invalid_client');
    const set = async (patterns) =>
      admin.clientPolicies.createProfiles({ profiles: [nodeProfile('Nodes', patterns)] });
    const allowed = ['[a-z]+[.]example[.]test', '2001:db8::1', '192[.]0[.]2[.]15'];
    await set(allowed);
    await admin.clientPolicies.updatePolicy({ policies: [policy('Node registration', ['Nodes'])] });
    const basic = {
      authorization: 'Basic ' + Buffer.from(params.client_id + ':' + params.client_secret).toString('base64'),
    };
    await ok(await send('WEST.example.test', false, {}, basic));
    await ok(await send('WEST.example.test'));
    await ok(await send('[2001:db8::1]'));
    await ok(await send('192.0.2.15'));
    assert.equal(
      await denied(await send('outside.test')),
      'Client cluster node hostname is not permitted by policy.',
    );
    await denied(await send('east.example.test:8080'));
    const before = await nodes();
    assert.deepEqual(Object.keys(before).sort(), [
      '192.0.2.15',
      '2001:db8::1',
      'WEST.example.test',
      'legacy.test',
    ]);
    for (const value of Object.values(before)) assert.ok(Math.abs(Date.now() / 1000 - value) < 60);
    const path = 'clients/' + app.id;
    const add = (node) => adminCall(admin, realm, path + '/nodes', { node }, 'POST');
    assert.equal((await add('bad.test')).status, 400);
    assert.equal((await add('east.example.test')).status, 204);
    const mixed = { 'south.example.test': 15, 'bad.test': 16 };
    const snapshot = await nodes();
    const attempted = await adminCall(admin, realm, path, { clientId: 'service', registeredNodes: mixed });
    assert.equal(attempted.status, 400);
    assert.deepEqual(await nodes(), snapshot);
    await admin.clients.update(app, {
      clientId: 'service',
      registeredNodes: { ...snapshot, 'south.example.test': 15 },
    });
    assert.equal((await nodes())['south.example.test'], 15);
    const create = await adminCall(
      admin,
      realm,
      'clients',
      { clientId: 'mixed', registeredNodes: mixed },
      'POST',
    );
    assert.equal(create.status, 400);
    assert.deepEqual(await admin.clients.find({ clientId: 'mixed' }), []);
    const ticket = await admin.realms.createClientsInitialAccess({ realm }, { count: 3 });
    const dynamic = (registeredNodes) =>
      registrationRequest(
        'POST',
        baseUrl + '/realms/' + realm + '/clients-registrations/default',
        ticket.token,
        { clientId: 'dynamic', registeredNodes },
      );
    const rejected = await dynamic(mixed);
    assert.equal(rejected.status, 400);
    assert.equal(rejected.data.error, 'invalid_request');
    const registered = await dynamic({ 'north.example.test': 88 });
    assert.equal(registered.status, 201);
    assert.deepEqual(registered.data.registeredNodes, { 'north.example.test': 88 });
    await set(['[', 'x'.repeat(301)]);
    assert.match(await denied(await send('WEST.example.test')), /No valid hostname patterns/);
    await ok(await send('[2001:db8::1]', true));
    await ok(await send('legacy.test', true));
    assert.equal((await nodes())['2001:db8::1'], undefined);
    const events = await admin.realms.findEvents({ realm });
    assert.ok(
      events.some(
        (e) =>
          e.type === 'REGISTER_NODE' &&
          e.clientId === 'service' &&
          e.details.node_host === 'WEST.example.test' &&
          e.details.client_auth_method === 'client-secret',
      ),
    );
    assert.ok(events.some((e) => e.type === 'UNREGISTER_NODE' && e.details.node_host === '[2001:db8::1]'));
    assert.ok(
      events.some(
        (e) =>
          e.type === 'REGISTER_NODE_ERROR' &&
          e.error === 'invalid_input' &&
          e.details.node_host === 'outside.test',
      ),
    );
    assert.ok(events.some((e) => e.type === 'REGISTER_NODE_ERROR' && e.error === 'invalid_code'));
    assert.ok(
      events.some(
        (e) => e.type === 'REGISTER_NODE_ERROR' && e.error === 'invalid_client' && e.clientId === 'public',
      ),
    );
    assert.ok(!JSON.stringify(events).includes(params.client_secret));
    return 'Application node registration, removal, hostname restrictions, batch updates and events passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
