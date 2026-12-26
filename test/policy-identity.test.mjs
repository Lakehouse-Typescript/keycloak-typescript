import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixture } from './fixture.mjs';
import { policyActor } from './policy-identity-contract.mjs';
import { adminCall, policy } from './client-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

const realm = 'review';
async function setup(t) {
  const { admin } = await fixture(t);
  return { admin, ...(await policyActor(admin, realm)) };
}

test('Only matching votes count and an invalid policy replacement preserves the active rules', async (t) => {
  const { admin, create, put } = await setup(t);
  const groups = 'client-updater-source-groups';
  const group = { condition: groups, configuration: { groups: ['/Team/Blue'] } };
  await put(groups, { groups: ['/Other'] }, 'DEFAULT', [group]);
  assert.equal(await create(), false);
  await put('grant-type', { grant_types: ['password'], 'is-negative-logic': true });
  assert.equal(await create(), false);
  await put('grant-type', { grant_types: ['password'] }, undefined, [group]);
  assert.equal(await create(), true);
  const prior = await admin.clientPolicies.listPolicies();
  const replace = (policies) => adminCall(admin, realm, 'client-policies/policies', { policies });
  for (const mode of ['strict', 'EVERY', false, 2, {}]) {
    const next = { ...policy('New', ['Consent']), mode };
    assert.equal((await replace([next])).status, 400);
  }
  assert.deepEqual(await admin.clientPolicies.listPolicies(), prior);
  assert.equal((await replace([{ ...policy('Empty', ['Consent']), conditions: [] }])).status, 204);
  assert.equal(await create(), false);
});

test('An application and a role can both contain dots, and roles stay private to their client', async (t) => {
  const { admin, alice, put, create } = await setup(t);
  const short = await admin.clients.create({ clientId: 'reports' });
  const long = await admin.clients.create({ clientId: 'reports.app' });
  const assign = async (app, roleName) => {
    await admin.clients.createRole({ ...app, name: roleName });
    const role = await admin.clients.findRole({ ...app, roleName });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: app.id, roles: [role] });
  };
  await assign(short, 'app.reader.ops');
  await put('client-updater-source-roles', { roles: ['reports.app.reader.ops'] });
  assert.equal(await create(), false);
  await assign(long, 'reader.ops');
  assert.equal(await create(), true);
  await put('client-roles', { roles: ['reader.ops'] });
  await admin.clients.update(short, { consentRequired: false });
  await admin.clients.update(long, { consentRequired: false });
  assert.equal((await admin.clients.findOne(short)).consentRequired, false);
  const detail = await admin.clients.findOne(long);
  assert.equal(detail.consentRequired, true);
  assert.equal(detail.roles, undefined);
  assert.equal(detail.clientRoles, undefined);
  await admin.clients.updateRole({ ...long, roleName: 'reader.ops' }, { name: 'other' });
  await admin.clients.update(long, { consentRequired: false });
  assert.equal((await admin.clients.findOne(long)).consentRequired, false);
});

test('Registration credentials carry their own context independently of the issuing user', async (t) => {
  const { admin, put, issuer, access } = await setup(t);
  const url = issuer + '/clients-registrations/default';
  const groups = { groups: ['/Team/Blue'] };
  await put('client-updater-source-groups', groups);
  const grant = await admin.realms.createClientsInitialAccess({ realm }, { count: 1 });
  const data = { clientId: 'managed', consentRequired: false };
  const registration = await registrationRequest('POST', url, grant.token, data);
  assert.equal(registration.status, 201);
  assert.equal(registration.data.consentRequired, false);
  const edit = (token) => registrationRequest('PUT', url + '/managed', token, data);
  const updated = await edit(access);
  assert.equal(updated.status, 200);
  assert.equal(updated.data.consentRequired, true);
  const tokenEdit = await edit(updated.data.registrationAccessToken);
  assert.equal(tokenEdit.status, 200);
  assert.equal(tokenEdit.data.consentRequired, false);
  await put('client-updater-source-groups', { ...groups, 'is-negative-logic': true });
  const negative = await edit(tokenEdit.data.registrationAccessToken);
  assert.equal(negative.status, 200);
  assert.equal(negative.data.consentRequired, true);
});

test('Object and serialized attribute settings agree and repeated keys cannot match', async (t) => {
  const { admin, put } = await setup(t);
  const app = await admin.clients.create({
    clientId: 'changes',
    attributes: { tier: 'review', org: 'primary' },
  });
  const pairs = [
    { key: 'tier', value: 'review' },
    { key: 'org', value: 'primary' },
  ];
  for (const [attributes, expected] of [
    [{ tier: 'review', org: 'primary' }, true],
    [JSON.stringify(pairs), true],
    [JSON.stringify([...pairs, pairs[0]]), false],
    [{ tier: 'review', org: 'other' }, false],
  ]) {
    await put('client-attributes', { attributes });
    await admin.clients.update(app, { consentRequired: false });
    assert.equal((await admin.clients.findOne(app)).consentRequired, expected);
  }
  for (const attributes of ['{', '{}', '[]', '[null]', '[{"key":"tier"}]', { tier: 42 }]) {
    const rule = policy('Review', ['Consent'], 'client-attributes', { attributes });
    assert.equal(
      (await adminCall(admin, realm, 'client-policies/policies', { policies: [rule] })).status,
      400,
    );
  }
});
