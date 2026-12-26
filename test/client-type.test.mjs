import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fixture, tenant } from './fixture.mjs';
import { adminCall } from './client-policy-contract.mjs';
import { clientTypeContract, definition } from './client-type-contract.mjs';

const features = ['client-types'];
const view = async (admin, realm = 'teams') => adminCall(admin, realm, 'client-types');
const put = async (admin, types, realm = 'teams') =>
  adminCall(admin, realm, 'client-types', { 'client-types': types });
const info = async (admin) => (await admin.serverInfo.find()).features.find((f) => f.name === 'CLIENT_TYPES');
const denied = (e) => e.response?.status === 400;
test('client types are opt-in for each server, including imports and server information', async (t) => {
  const { admin } = await fixture(t);
  await tenant(admin);
  assert.equal((await info(admin)).enabled, false);
  assert.equal((await view(admin)).status, 501);
  assert.equal((await put(admin, [])).status, 501);
  await assert.rejects(admin.clients.create({ clientId: 'test', type: 'sla' }), denied);
  await assert.rejects(
    admin.realms.create({ realm: 'other', clients: [{ clientId: 'test', type: 'sla' }] }),
    denied,
  );
  const other = await fixture(t, { features: ['client-types:v1'] });
  assert.equal((await info(other.admin)).enabled, true);
  assert.equal((await view(other.admin, 'master')).status, 200);
  assert.equal((await view(admin)).status, 501);
});
test('global and custom types match the Java client administration and grant contract', async (t) => {
  const { baseUrl, bootstrapAdmin } = await fixture(t, { features });
  await clientTypeContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password);
});
test('client type changes roll back incompatible clients, cycles, dangling references and metadata', async (t) => {
  const { admin } = await fixture(t, { features });
  await tenant(admin);
  const original = definition('internal', { publicClient: { applicable: true, value: true } });
  const config = [original, definition('another', {}, 'internal')];
  assert.equal((await put(admin, config)).status, 204);
  const one = await admin.clients.create({ clientId: 'frontend', type: 'another' });
  const two = await admin.clients.create({ clientId: 'website', type: 'internal' });
  for (const invalid of [
    [],
    [definition('internal', {}, 'internal')],
    [definition('a', {}, 'b'), definition('b', {}, 'a')],
    [definition('missing', {}, 'undefined')],
    [definition('invalid', { publicClient: { applicable: true, value: 'false' } })],
    [definition('internal', { publicClient: { applicable: true, value: false } })],
    [
      definition('internal', {
        serviceAccountsEnabled: { applicable: true, value: true },
        publicClient: { applicable: true, value: true },
      }),
      config[1],
    ],
  ]) {
    assert.equal((await put(admin, invalid)).status, 400);
    assert.deepEqual((await view(admin)).data['client-types'], config);
    assert.equal((await admin.clients.findOne(one)).publicClient, true);
    assert.equal((await admin.clients.findOne(two)).publicClient, true);
  }
  assert.deepEqual((await view(admin, 'master')).data['client-types'], []);
  await assert.rejects(
    admin.clients.create({ realm: 'master', clientId: 'other', type: 'internal' }),
    denied,
  );
});
test('typed clients and definitions survive a restart and transfer to a separate realm', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'client-types-'));
  t.after(() => rm(dir, { force: true, recursive: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'data.sqlite') };
  const first = await fixture(null, { features, storage });
  const config = [
    definition('public-web', {
      publicClient: { applicable: true, value: true },
      webOrigins: { applicable: false },
    }),
  ];
  try {
    await tenant(first.admin);
    assert.equal((await put(first.admin, config)).status, 204);
    await first.admin.clients.create({
      clientId: 'site',
      type: 'public-web',
      webOrigins: ['https://example.org'],
    });
  } finally {
    await first.server.close();
  }
  const { admin } = await fixture(t, { features, storage, bootstrapAdmin: first.bootstrapAdmin });
  assert.deepEqual((await view(admin)).data['client-types'], config);
  const snapshot = await admin.realms.export({
    realm: 'teams',
    exportClients: true,
    exportGroupsAndRoles: true,
  });
  await admin.realms.create({ ...snapshot, realm: 'copy', enabled: true });
  const [client] = await admin.clients.find({ realm: 'copy', clientId: 'site' });
  assert.equal(client.type, 'public-web');
  assert.deepEqual(client.webOrigins, []);
  assert.equal(client.publicClient, true);
  assert.deepEqual((await view(admin, 'copy')).data['client-types'], config);
  assert.equal(
    (
      await put(
        admin,
        [definition('public-web', { publicClient: { applicable: true, value: false } })],
        'copy',
      )
    ).status,
    204,
  );
  assert.equal((await admin.clients.findOne({ realm: 'copy', id: client.id })).publicClient, false);
  assert.equal((await admin.clients.find({ realm: 'teams', clientId: 'site' }))[0].publicClient, true);
});
