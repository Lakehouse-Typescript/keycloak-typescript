import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFile, writeFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { migrateRealms } from '../dist/index.js';
import { fixture, post } from './fixture.mjs';

export const storage = (filename) => ({ storage: { type: 'sqlite', filename } });
export function sample(realm = 'offline') {
  const id = randomUUID();
  return {
    realm,
    enabled: true,
    organizationsEnabled: true,
    roles: { realm: [{ name: 'analyst' }, { name: 'manager' }], client: { reports: [{ name: 'review' }] } },
    groups: [{ name: 'Team', realmRoles: ['analyst'], subGroups: [{ name: 'West' }] }],
    clients: [
      {
        clientId: 'reports',
        enabled: true,
        serviceAccountsEnabled: true,
        directAccessGrantsEnabled: true,
        secret: randomUUID(),
      },
    ],
    organizations: [
      {
        name: 'Acme',
        alias: 'acme',
        domains: [{ name: 'acme.example', verified: true }],
        groups: [{ name: 'Finance', subGroups: [{ id, name: 'Approvers', realmRoles: ['manager'] }] }],
        members: [{ username: 'alice', membershipType: 'UNMANAGED', groups: [id] }],
      },
    ],
    users: ['alice', 'bob', 'carl'].map((username) => ({
      username,
      firstName: 'Test',
      lastName: 'Member',
      email: username + '@example.org',
      emailVerified: true,
      enabled: true,
      credentials: [{ type: 'password', value: randomUUID(), temporary: false }],
      realmRoles: ['manager'],
      clientRoles: { reports: ['review'] },
      groups: ['/Team/West'],
    })),
  };
}
export const read = async (file) => JSON.parse(await readFile(file, 'utf8'));
export const write = (file, data) => writeFile(file, JSON.stringify(data), { mode: 0o600 });
export async function checkAccount(options, model) {
  const { admin, server, baseUrl } = await fixture(null, options);
  try {
    const { realm } = model;
    admin.setConfig({ realmName: realm });
    const [alice] = await admin.users.find({ username: 'alice', exact: true });
    assert.equal((await admin.users.find()).length, 3);
    assert.deepEqual(
      (await admin.users.listGroups({ id: alice.id })).map((g) => g.path),
      ['/Team/West'],
    );
    assert.ok(
      (await admin.users.listRealmRoleMappings({ id: alice.id })).some((role) => role.name === 'manager'),
    );
    const [app] = await admin.clients.find({ clientId: 'reports' });
    assert.ok(
      (await admin.users.listClientRoleMappings({ id: alice.id, clientUniqueId: app.id })).some(
        (role) => role.name === 'review',
      ),
    );
    const login = await post(baseUrl + '/realms/' + realm + '/protocol/openid-connect/token', {
      grant_type: 'password',
      client_id: 'reports',
      client_secret: model.clients[0].secret,
      username: 'alice',
      password: model.users[0].credentials[0].value,
    });
    assert.equal(login.status, 200);
    if (model.components) {
      const [workflow] = await admin.workflows.find({ search: 'Review new accounts' });
      const restored = await admin.workflows.findOne({ id: workflow.id });
      assert.equal(restored.on, 'user-created');
      assert.equal(restored.steps[0].with.review, 'pending');
      assert.equal(restored.steps[1].after, '1h');
      assert.equal(restored.steps[1].with.region, 'West');
      assert.deepEqual(await admin.workflows.scheduled({ userId: alice.id }), []);
    }
    const [org] = await admin.organizations.find();
    assert.equal(org.alias, 'acme');
    assert.equal((await admin.organizations.listMembers({ orgId: org.id }))[0].username, 'alice');
    const masked = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true });
    assert.equal(masked.clients.find((c) => c.clientId === 'reports').secret, '**********');
    assert.equal(masked.users, undefined);
    assert.equal(masked.organizations, undefined);
  } finally {
    await server.close();
  }
}
export function checkOrganization(data) {
  const [org] = data.organizations;
  const group = org.groups.find((g) => g.name === 'Finance').subGroups[0];
  assert.equal(group.name, 'Approvers');
  assert.ok(group.realmRoles.includes('manager'));
  assert.deepEqual(org.members.find((m) => m.username === 'alice').groups, [group.id]);
}
export async function roundTrip(root, java) {
  const source = join(root, 'source.json'),
    directory = join(root, 'shards'),
    result = join(root, 'destination.json');
  const model = sample();
  const workflow = 'org.keycloak.models.workflow.WorkflowProvider';
  const step = 'org.keycloak.models.workflow.WorkflowStepProvider';
  model.components = {
    [workflow]: [
      {
        providerId: 'default',
        config: {
          name: ['Review new accounts'],
          on: ['user-created'],
          supports: ['USERS'],
          enabled: ['true'],
        },
        subComponents: {
          [step]: [
            {
              providerId: 'set-user-attribute',
              config: { priority: ['2'], after: ['1h'], region: ['West'] },
            },
            { providerId: 'set-user-attribute', config: { priority: ['1'], review: ['pending'] } },
          ],
        },
      },
    ],
  };
  await write(source, model);
  const first = storage(join(root, 'first.sqlite'));
  await migrateRealms(first, { action: 'import', options: { file: source } });
  await migrateRealms(first, {
    action: 'export',
    options: { dir: directory, realm: model.realm, usersPerFile: 2 },
  });
  assert.deepEqual((await readdir(directory)).sort(), [
    'offline-realm.json',
    'offline-users-0.json',
    'offline-users-1.json',
  ]);
  checkOrganization(await read(join(directory, 'offline-realm.json')));
  const second = storage(join(root, 'second.sqlite'));
  if (java) {
    await java('import', '--dir=' + directory);
    await java('export', '--file=' + result, '--realm=offline');
  } else {
    await migrateRealms(second, { action: 'import', options: { dir: directory } });
    await migrateRealms(second, { action: 'export', options: { file: result, realm: model.realm } });
  }
  const data = await read(result);
  assert.equal(data.users.length, 4);
  assert.equal(data.users.filter((u) => u.serviceAccountClientId === 'reports').length, 1);
  checkOrganization(data);
  assert.equal(data.components[workflow][0].config.name[0], 'Review new accounts');
  assert.equal(data.components[workflow][0].subComponents[step].length, 2);
  const restored = storage(join(root, 'restored.sqlite'));
  await migrateRealms(restored, { action: 'import', options: { file: result } });
  await checkAccount(restored, model);
}
