import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, tenant } from './fixture.mjs';

test('admin user search handles words, wildcards, explicit lookups and inclusive time ranges', async (t) => {
  const { admin } = await fixture(t);
  const { id } = await tenant(admin);
  const { users } = admin;
  const names = async (query) => (await users.find(query)).map((user) => user.username);
  const alice = await users.findOne({ id });
  await users.create({ username: 'river', firstName: 'River', lastName: 'West', enabled: false });
  await admin.clients.create({ clientId: 'worker', serviceAccountsEnabled: true });
  assert.deepEqual(await names({}), ['alice', 'river']);
  assert.deepEqual(await names({ username: 'service-account-worker' }), ['service-account-worker']);
  assert.deepEqual(await names({ search: 'R*E WE' }), ['river']);
  assert.deepEqual(await names({ search: 'R*E WE', enabled: true }), []);
  assert.equal(await users.count({ search: '*iv*' }), 1);
  assert.deepEqual(await names({ search: 'iv' }), []);
  assert.deepEqual(await names({ search: '"Ri"' }), []);
  assert.deepEqual(await names({ search: '"RIVER"' }), ['river']);
  assert.deepEqual(await names({ search: 'username:river alice river' }), ['river', 'alice', 'river']);
  assert.deepEqual(await names({ search: 'email:ALICE@example.org' }), ['alice']);
  assert.deepEqual(await names({ search: 'id:' + id }), ['alice']);
  assert.deepEqual(await names({ search: '*', first: 1, max: 1 }), ['river']);
  assert.deepEqual(await names({ search: 'al', username: 'river' }), ['alice']);
  const now = alice.createdTimestamp;
  assert.deepEqual(await names({ username: 'alice', createdBefore: String(now - 1) }), []);
  assert.deepEqual(
    await names({ username: 'alice', createdBefore: String(now), createdAfter: String(now) }),
    ['alice'],
  );
  const day = new Date(now).toISOString().slice(0, 10);
  assert.deepEqual(await names({ username: 'alice', createdBefore: day, createdAfter: day }), ['alice']);
  await assert.rejects(users.find({ createdBefore: '2025-02-30' }), (e) => e.response?.status === 400);
});

test('admin custom fields compose with linked identity filters on a single provider', async (t) => {
  const { admin } = await fixture(t);
  const { id } = await tenant(admin);
  const { users } = admin;
  await users.updateProfile({ ...(await users.getProfile()), unmanagedAttributePolicy: 'ADMIN_EDIT' });
  await users.update({ id }, { attributes: { region: ['North West'], department: ['Sales', 'Support'] } });
  assert.equal(await users.count({ q: 'region:"North West" department:support' }), 1);
  assert.equal(await users.count({ q: 'department:Supp' }), 0);
  assert.equal(await users.count({ q: 'department:Supp', exact: false }), 1);
  assert.equal(await users.count({ q: 'region:"North West" department:engineering' }), 0);
  for (const alias of ['campus', 'office']) {
    await admin.identityProviders.create({
      providerId: 'oidc',
      alias,
      enabled: true,
      config: { clientId: 'portal' },
    });
    await users.addToFederatedIdentity({
      id,
      federatedIdentityId: alias,
      federatedIdentity: { identityProvider: alias, userId: alias + '-id', userName: 'alice' },
    });
  }
  assert.equal(await users.count({ idpAlias: 'campus', idpUserId: 'campus-id' }), 1);
  assert.equal(await users.count({ idpAlias: 'campus', idpUserId: 'office-id' }), 0);
  assert.equal(await users.count({ idpUserId: 'CAMPUS-ID' }), 0);
  assert.equal((await users.find({ idpAlias: 'office', q: 'department:Support' }))[0].id, id);
});
