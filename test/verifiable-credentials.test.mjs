import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { migrateRealms } from '../dist/index.js';
import { fixture, post, tenant } from './fixture.mjs';
import { vcContract } from './verifiable-credentials-contract.mjs';

const features = ['oid4vc-vci:v1'];
test('Credential grants require server and realm enablement and follow Java account permissions', async (t) => {
  const a = await fixture(t, { features }),
    b = await fixture(t);
  await vcContract(b.admin, false);
  await vcContract(a.admin);
});

test('Issued credentials and grants survive transfer and revocation is scoped to the owner', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'vc-transfer-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const path = (name) => join(dir, name);
  const store = (name) => ({ features, storage: { type: 'sqlite', filename: path(name + '.sqlite') } });
  const first = store('first'),
    second = store('second');
  const alice = randomUUID(),
    bob = randomUUID(),
    wallet = randomUUID(),
    password = randomUUID();
  const grant = {
    credentialScopeName: 'oid4vc_natural_person_jwt',
    revision: randomUUID(),
    createdDate: 123,
    updatedDate: 456,
    userAttributes: { team: ['red'] },
  };
  const issued = {
    id: randomUUID(),
    userId: alice,
    clientId: wallet,
    credentialType: grant.credentialScopeName,
    revision: grant.revision,
    issuedAt: 789,
    expiresAt: 1893456000000,
  };
  const prior = { ...issued, id: randomUUID(), issuedAt: 500, revision: randomUUID() };
  const realm = 'wallets';
  const users = [alice, bob].map((id, i) => ({
    id,
    username: i ? 'bob' : 'alice',
    firstName: 'Member',
    lastName: 'Team',
    email: id + '@example.org',
    enabled: true,
    credentials: [{ type: 'password', value: password, temporary: false }],
    realmRoles: ['default-roles-wallets'],
    verifiableCredentials: [grant],
    issuedVerifiableCredentials: i ? [] : [issued, prior],
  }));
  const model = {
    realm,
    enabled: true,
    verifiableCredentialsEnabled: true,
    clients: [
      {
        id: wallet,
        clientId: 'wallet',
        publicClient: true,
        rootUrl: 'https://wallet.example.org',
        baseUrl: '/app',
        name: 'Mobile wallet',
      },
    ],
    users,
  };
  const file = path('input.json');
  const write = () => writeFile(file, JSON.stringify(model), { mode: 0o600 });
  await write();
  await migrateRealms(first, { action: 'import', options: { file } });
  const output = path('out.json');
  await migrateRealms(first, { action: 'export', options: { file: output, realm } });
  const saved = JSON.parse(await readFile(output, 'utf8'));
  const account = saved.users.find((u) => u.id === alice);
  assert.deepEqual(account.verifiableCredentials, [
    { ...grant, credentialConfigurationId: grant.credentialScopeName },
  ]);
  const walletId = saved.clients.find((c) => c.clientId === 'wallet').id;
  assert.deepEqual(
    account.issuedVerifiableCredentials,
    [issued, prior].map((card) => ({ ...card, clientId: walletId })),
  );
  await migrateRealms(second, { action: 'import', options: { file: output } });
  issued.userId = bob;
  await write();
  await assert.rejects(
    migrateRealms(second, { action: 'import', options: { file } }),
    /Credential user does not match/,
  );
  const { admin, baseUrl } = await fixture(t, second);
  const issuer = baseUrl + '/realms/' + realm;
  const request = async (username, route, status = 200, method = 'GET') => {
    const auth = await post(issuer + '/protocol/openid-connect/token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      username,
      password,
    });
    assert.equal(auth.status, 200);
    const res = await fetch(issuer + '/account/' + route, {
      method,
      headers: { authorization: 'Bearer ' + (await auth.json()).access_token, accept: 'application/json' },
    });
    assert.equal(res.status, status);
    if (status === 200) return res.json();
  };
  const list = 'issued-verifiable-credentials';
  assert.deepEqual(await request('bob', list), []);
  await request('bob', list + '/' + issued.id, 404, 'DELETE');
  const [record, older] = await request('alice', list);
  assert.equal(older.revision, prior.revision);
  await request('alice', list + '/' + prior.id, 204, 'DELETE');
  await request('alice', list + '/' + prior.id, 404, 'DELETE');
  assert.deepEqual(
    (await request('alice', list)).map((card) => card.id),
    [issued.id],
  );
  assert.equal(record.clientName, 'Mobile wallet');
  assert.equal(record.clientBaseUrl, 'https://wallet.example.org/app');
  assert.equal(record.userId, alice);
  assert.equal(record.id, issued.id);
  admin.setConfig({ realmName: realm });
  const [app] = await admin.clients.find({ clientId: 'wallet' });
  assert.equal(record.clientId, app.id);
  const entry = (await admin.clientScopes.find()).find((s) => s.name === grant.credentialScopeName);
  await admin.clientScopes.update({ id: entry.id }, { ...entry, name: 'renamed' });
  assert.equal((await request('alice', list))[0].credentialType, 'renamed');
  await request('alice', 'verifiable-credentials/renamed', 204, 'DELETE');
  assert.deepEqual(await request('alice', list), []);
  assert.equal((await request('bob', 'verifiable-credentials')).length, 1);
});

test('Concurrent grants preserve one snapshot and admin-only attributes stay out of account responses', async (t) => {
  const { admin, baseUrl } = await fixture(t, { features });
  const { id, password } = await tenant(admin);
  const headers = {
    authorization: 'Bearer ' + (await admin.getAccessToken()),
    'content-type': 'application/json',
  };
  const endpoint = baseUrl + '/admin/realms/teams/users/' + id + '/vc/credentials';
  await admin.realms.update({ realm: 'teams' }, { verifiableCredentialsEnabled: true });
  const profile = await admin.users.getProfile();
  await admin.users.updateProfile({
    ...profile,
    attributes: [
      ...profile.attributes,
      { name: 'private', permissions: { view: ['admin'], edit: ['admin'] } },
    ],
  });
  await admin.users.update(
    { id },
    {
      username: 'alice',
      firstName: 'A',
      lastName: 'B',
      email: 'alice@example.org',
      attributes: { private: ['note'] },
    },
  );
  await admin.realms.updateConfigEvents(
    { realm: 'teams' },
    { adminEventsEnabled: true, adminEventsDetailsEnabled: true },
  );
  const create = () =>
    fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({ credentialScopeName: 'oid4vc_natural_person_sd' }),
    });
  const results = await Promise.all([create(), create()]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 409]);
  const rows = await (await fetch(endpoint, { headers })).json();
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0].userAttributes.private, ['note']);
  const events = (await admin.realms.findAdminEvents({ realm: 'teams' })).filter((e) =>
    e.resourcePath.endsWith('/vc/credentials'),
  );
  assert.deepEqual(
    events.map((e) => e.operationType),
    ['CREATE'],
  );
  assert.equal(JSON.stringify(events).includes('note'), false);
  const issuer = baseUrl + '/realms/teams';
  const auth = await post(issuer + '/protocol/openid-connect/token', {
    client_id: 'admin-cli',
    grant_type: 'password',
    username: 'alice',
    password,
  });
  assert.equal(auth.status, 200);
  const personal = await fetch(issuer + '/account/verifiable-credentials', {
    headers: { authorization: 'Bearer ' + (await auth.json()).access_token, accept: 'application/json' },
  });
  assert.equal(personal.status, 200);
  const { userAttributes, ...visible } = rows[0];
  assert.ok(userAttributes.private);
  assert.deepEqual(await personal.json(), [visible]);
  await admin.users.del({ id });
  assert.equal((await fetch(endpoint, { headers })).status, 404);
});
