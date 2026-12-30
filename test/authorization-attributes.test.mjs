import { legacy } from './management-contract.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decodeJwt } from 'jose';
import { fixture, post } from './fixture.mjs';
import { attributeFixture, hardcoded, scopedPreview } from './authorization-attributes-contract.mjs';
import { push } from './uma-claims-contract.mjs';
import { claimPath, writeClaim } from '../dist/claims/claim-mapping.js';
import { policyAttribute, previewAttributes } from '../dist/authz/attributes.js';
import { mappedClaims } from '../dist/claims/scopes.js';
import { noteMapper } from './broker-notes-contract.mjs';
import { noteClaims } from '../dist/sessions/session-notes.js';

test('Claim writers preserve sibling fields and scalar parents and isolate token fields', () => {
  const base = Object.freeze({ office: Object.freeze({ city: 'Delft' }), description: 'Example' });
  const data = { ...base };
  for (const key of [
    'iss.domain',
    'sub.nested',
    'realm_access.roles',
    'resource_access.portal',
    'authorization.grants',
    'cnf.jkt',
    'office.__proto__.x',
    'office.constructor.test',
    'office..nested',
    'description.detail',
  ]) {
    writeClaim(data, claimPath(key), 'ignored');
  }
  assert.deepEqual(data, base);
  writeClaim(data, claimPath('office.room\\.number'), '3', 'int');
  writeClaim(data, claimPath('office.active'), 'TrUe', 'boolean');
  assert.deepEqual(data.office, { city: 'Delft', 'room.number': 3, active: true });
  assert.deepEqual(base.office, { city: 'Delft' });
  const output = noteClaims(
    [noteMapper('floor', 'office.floor', { 'jsonType.label': 'long' })],
    { floor: '7' },
    'access',
    data,
  );
  assert.equal(output.office.floor, 7);
  assert.equal(data.office.floor, undefined);
});

test('User attributes convert each value independently and respect mapper destinations', async () => {
  const attributes = { floors: ['1', '3'], desks: ['{"room":1}', '{"room":2}'] };
  const mappers = Object.keys(attributes).map((name) => ({
    name,
    protocolMapper: 'oidc-usermodel-attribute-mapper',
    config: {
      'user.attribute': name,
      'claim.name': 'building.' + name,
      multivalued: 'true',
      'jsonType.label': name === 'floors' ? 'int' : 'JSON',
      'access.token.claim': 'true',
      'id.token.claim': 'false',
    },
  }));
  const read = async (target) => ({ ...(await mappedClaims(null, { attributes }, mappers, target, [])) });
  assert.deepEqual(await read('access'), { building: { floors: [1, 3], desks: [{ room: 1 }, { room: 2 }] } });
  assert.deepEqual(await read('id'), {});
  assert.deepEqual(attributes.floors, ['1', '3']);
});

test('Nested conditions select only valid JSON members and the first supplied attribute', () => {
  const order = { lines: [{ price: 13 }, { price: 14 }], active: false, tags: ['a', 'b'], empty: [] };
  for (const data of [{ order }, { order: [JSON.stringify(order), '{"active":true}'] }]) {
    assert.equal(policyAttribute(data, 'order.lines[1].price'), '14');
    assert.equal(policyAttribute(data, 'order.active'), 'false');
    assert.equal(policyAttribute(data, 'order.tags'), '[a, b]');
    for (const path of [
      'empty',
      'missing',
      'constructor',
      'lines[-1]',
      'lines[2]',
      'lines[n]',
      'active.value',
      'active[0]',
      'lines.1.price',
    ])
      assert.equal(policyAttribute(data, 'order.' + path), undefined, path);
  }
  assert.equal(policyAttribute({ order: ['not JSON', JSON.stringify(order)] }, 'order.active'), undefined);
  assert.equal(policyAttribute({ flag: 0 }, 'flag'), '0');
  assert.deepEqual(
    { ...previewAttributes({ first: 'x,y,x,', second: '', none: null }) },
    { first: ['x', 'y'], second: [''] },
  );
});

test('Role, property and hardcoded claims coexist in the signed token and the selected client preview', async (t) => {
  const { admin } = await fixture(t);
  const { add, issue, preview, rule, bob, send, c } = await attributeFixture(admin, 'mapped');
  await admin.roles.create({ name: 'reviewer' });
  const role = await admin.roles.findOneByName({ name: 'reviewer' });
  await admin.users.addRealmRoleMappings({ id: bob.id, roles: [role] });
  await add(hardcoded('team.name', 'Ops'));
  await add({
    name: 'Member',
    protocol: 'openid-connect',
    protocolMapper: 'oidc-usermodel-property-mapper',
    config: { 'user.attribute': 'username', 'claim.name': 'team.member', 'access.token.claim': 'true' },
  });
  await add({
    name: 'Roles',
    protocol: 'openid-connect',
    protocolMapper: 'oidc-usermodel-realm-role-mapper',
    config: { 'claim.name': 'team.roles', multivalued: 'true', 'access.token.claim': 'true' },
  });
  const login = await issue();
  await rule('team.member', 'bob');
  assert.equal((await send({}, login.access_token))[0], 200);
  const report = (await preview())[1];
  assert.equal(report.status, 'PERMIT');
  const team = decodeJwt(login.access_token).team;
  assert.equal(team.name, 'Ops');
  assert.equal(team.member, 'bob');
  assert.ok(team.roles.includes('reviewer'));
  assert.deepEqual(report.rpt.team, team);
  const other = (await preview({}, { clientId: c.id }))[1];
  assert.equal(other.status, 'DENY');
  assert.equal(other.rpt.team, undefined);
});

test('Ticket attributes stay separate from signed claims and a policy update is enforced at refresh', async (t) => {
  const { admin } = await fixture(t);
  const { rule, send, root, credentials, ticket } = await attributeFixture(admin, 'claims');
  const review = (code) => ({ review: [JSON.stringify({ steps: [{ code }] })] });
  await rule('review.steps[0].code', 'yes', false);
  assert.equal((await send(push(review('yes'))))[0], 403);
  await rule('kc.client.id', 'portal', true);
  assert.equal(
    (await send(push({ kc: ['{"client":{"id":"portal"}}'], 'kc.client.id': ['portal'] })))[0],
    403,
  );
  await rule('review.steps[0].code', 'yes', true);
  const [status, grant] = await send({ ticket: await ticket(review('yes')) }, undefined, 'view', null);
  assert.equal(status, 200);
  const refresh = (refresh_token) =>
    post(root + 'token', { ...credentials, grant_type: 'refresh_token', refresh_token });
  const result = await refresh(grant.refresh_token);
  assert.equal(result.status, 200);
  const renewed = await result.json();
  assert.deepEqual(decodeJwt(renewed.access_token).authorization.permissions[0].claims, review('yes'));
  await rule('review.steps[0].code', 'no', true);
  assert.equal((await refresh(renewed.refresh_token)).status, 400);
});

test('Policy previews require current delegated visibility of both the selected client and user', async (t) => {
  const { baseUrl, bootstrapAdmin } = await fixture(t, { features: [legacy] });
  await scopedPreview(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password);
});
