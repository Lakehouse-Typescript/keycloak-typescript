import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Admin from '@keycloak/keycloak-admin-client';
import Database from 'better-sqlite3';
import { decodeJwt } from 'jose';
import { fixture, post, tenant } from './fixture.mjs';

async function setup(t, options) {
  const local = await fixture(t, options);
  const { admin, baseUrl } = local;
  const alice = await tenant(admin);
  const { id } = await admin.clients.create({
    clientId: 'portal',
    publicClient: true,
    directAccessGrantsEnabled: true,
  });
  const input = { id, userId: alice.id, scope: 'openid' };
  const endpoint = baseUrl + '/realms/teams/protocol/openid-connect/';
  const login = async (scope = 'openid') => {
    const res = await post(endpoint + 'token', {
      grant_type: 'password',
      client_id: 'portal',
      username: 'alice',
      password: alice.password,
      scope,
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    const info = await fetch(endpoint + 'userinfo', {
      headers: { authorization: 'Bearer ' + data.access_token },
    });
    assert.equal(info.status, 200);
    return {
      access: decodeJwt(data.access_token),
      identity: decodeJwt(data.id_token),
      info: await info.json(),
    };
  };
  return { ...local, alice, id, input, login };
}

test('Client views, user previews and available scopes require distinct administrative roles', async (t) => {
  const { admin, baseUrl, alice, id, input } = await setup(t);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const actor = new Admin({ baseUrl, realmName: 'teams' });
  const denied = (promise) => assert.rejects(promise, (e) => e.response?.status === 403);
  for (const roleName of ['view-realm', 'query-clients', 'view-clients', 'view-users', 'manage-clients']) {
    const role = await admin.clients.findRole({ id: management.id, roleName });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: management.id, roles: [role] });
    await actor.auth({
      clientId: 'admin-cli',
      username: 'alice',
      password: alice.password,
      grantType: 'password',
    });
    const response = await fetch(baseUrl + '/admin/realms/teams/client-templates', {
      headers: { authorization: 'Bearer ' + actor.accessToken },
    });
    if (roleName === 'view-realm') {
      assert.equal(response.status, 403);
      await denied(actor.clientScopes.find());
    } else if (roleName === 'query-clients') {
      assert.deepEqual(await response.json(), []);
      assert.deepEqual(await actor.clientScopes.find(), []);
    } else {
      assert.ok((await response.json()).some((s) => s.name === 'profile'));
      assert.ok((await actor.clients.evaluateListProtocolMapper({ id })).length);
      assert.ok(
        (await actor.clients.evaluatePermission({ id, roleContainer: 'teams', type: 'granted' })).length,
      );
    }
    if (roleName === 'view-users' || roleName === 'manage-clients') {
      assert.equal((await actor.clients.evaluateGenerateUserInfo(input)).sub, alice.id);
    } else {
      await denied(actor.clients.evaluateGenerateUserInfo(input));
      await denied(actor.clients.evaluateGenerateAccessToken(input));
      await denied(actor.clients.evaluateGenerateIdToken(input));
    }
    if (roleName !== 'manage-clients') await denied(actor.clients.listAvailableClientScopes({ id }));
    else assert.ok((await actor.clients.listAvailableClientScopes({ id })).length);
  }
});

test('Mapper changes apply to signed tokens, UserInfo and previews without adding sessions or approving consent', async (t) => {
  const { admin, id, input, alice, login } = await setup(t);
  await admin.users.updateProfile({
    ...(await admin.users.getProfile()),
    unmanagedAttributePolicy: 'ADMIN_EDIT',
  });
  await admin.users.update(
    { id: alice.id },
    {
      ...(await admin.users.findOne({ id: alice.id })),
      attributes: {
        phoneNumber: ['+4930123456'],
        phoneNumberVerified: ['true'],
        street: ['First Street'],
        postal_code: ['12345'],
        locale: ['de'],
        middleName: ['Anne'],
      },
    },
  );
  const baseline = await login();
  assert.equal(baseline.access.phone_number, undefined);
  assert.equal(baseline.info.address, undefined);
  const scopes = await admin.clientScopes.find();
  const email = scopes.find((s) => s.name === 'email');
  const mapper = email.protocolMappers.find((m) => m.name === 'email');
  await admin.clientScopes.updateProtocolMapper(
    { id: email.id, mapperId: mapper.id },
    {
      ...mapper,
      config: { ...mapper.config, 'access.token.claim': 'false', 'userinfo.token.claim': 'false' },
    },
  );
  const profile = scopes.find((s) => s.name === 'profile');
  await admin.clientScopes.delProtocolMapper({
    id: profile.id,
    mapperId: profile.protocolMappers.find((m) => m.name === 'full name').id,
  });
  const scope = 'openid phone address';
  const { access, info, identity } = await login(scope);
  assert.equal(access.email, undefined);
  assert.equal(info.email, undefined);
  assert.equal(identity.email, 'alice@example.org');
  await admin.clients.update({ id }, { consentRequired: true });
  const preview = { ...input, scope };
  const example = await admin.clients.evaluateGenerateAccessToken(preview);
  assert.equal(example.email, undefined);
  assert.equal((await admin.clients.evaluateGenerateIdToken(preview)).email, identity.email);
  assert.deepEqual(await admin.clients.evaluateGenerateUserInfo(preview), info);
  for (const obj of [access, info, identity, example]) {
    assert.equal(obj.name, undefined);
    assert.equal(obj.middle_name, 'Anne');
    assert.equal(obj.locale, 'de');
    assert.equal(obj.phone_number, '+4930123456');
    assert.equal(obj.phone_number_verified, true);
    assert.deepEqual(obj.address, { street_address: 'First Street', postal_code: '12345' });
  }
  assert.deepEqual(await admin.users.listConsents({ id: alice.id }), []);
  assert.equal((await admin.clients.getSessionCount({ id })).count, 2);
});

test('A composite scope admits a child role, and removing it suppresses both the scope and its mapped claim', async (t) => {
  const { admin, id, input, alice, login } = await setup(t);
  await admin.clients.update({ id }, { fullScopeAllowed: false });
  await admin.roles.create({ name: 'department' });
  await admin.roles.create({ name: 'accountant' });
  const parent = await admin.roles.findOneByName({ name: 'department' });
  const child = await admin.roles.findOneByName({ name: 'accountant' });
  await admin.roles.createComposite({ roleId: parent.id }, [child]);
  const { id: sid } = await admin.clientScopes.create({
    name: 'staff',
    protocol: 'openid-connect',
    attributes: { 'include.in.token.scope': 'true' },
    protocolMappers: [
      {
        name: 'staff roles',
        protocol: 'openid-connect',
        protocolMapper: 'oidc-usermodel-realm-role-mapper',
        config: {
          'claim.name': 'staff_roles',
          'usermodel.realmRoleMapping.rolePrefix': 'staff-',
          'access.token.claim': 'true',
          'id.token.claim': 'true',
          'userinfo.token.claim': 'true',
          multivalued: 'true',
        },
      },
    ],
  });
  await admin.clientScopes.addRealmScopeMappings({ id: sid }, [parent]);
  await admin.clients.addOptionalClientScope({ id, clientScopeId: sid });
  const scope = 'openid staff';
  const preview = () => admin.clients.evaluateGenerateAccessToken({ ...input, scope });
  assert.equal((await preview()).staff_roles, undefined);
  assert.equal((await login(scope)).access.scope.split(' ').includes('staff'), false);
  await admin.users.addRealmRoleMappings({ id: alice.id, roles: [child] });
  const { access, identity, info } = await login(scope);
  for (const obj of [access, identity, info, await preview()])
    assert.deepEqual(obj.staff_roles, ['staff-accountant']);
  assert.deepEqual(access.realm_access.roles, ['accountant']);
  await admin.users.delRealmRoleMappings({ id: alice.id, roles: [child] });
  assert.equal((await preview()).staff_roles, undefined);
  assert.equal((await login(scope)).info.staff_roles, undefined);
});

test('The mapper upgrade keeps custom records and limits profile disclosure to previously issued fields', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'mapper-upgrade-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'db.sqlite') };
  const first = await setup(null, { storage });
  let profile, original;
  try {
    profile = (await first.admin.clientScopes.find()).find((s) => s.name === 'profile');
    original = await first.admin.clients.findOne({ id: first.id });
    await first.admin.users.updateProfile({
      ...(await first.admin.users.getProfile()),
      unmanagedAttributePolicy: 'ADMIN_EDIT',
    });
    await first.admin.users.update(
      { id: first.alice.id },
      { ...(await first.admin.users.findOne({ id: first.alice.id })), attributes: { locale: ['de'] } },
    );
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  const custom = {
    id: 'existing-mapper',
    name: 'custom',
    protocol: 'openid-connect',
    protocolMapper: 'oidc-hardcoded-claim-mapper',
    config: { 'claim.name': 'custom', 'claim.value': 'retained', 'access.token.claim': 'true' },
  };
  try {
    db.prepare('UPDATE entities SET data=? WHERE id=?').run(
      JSON.stringify({ ...profile, protocolMappers: [custom] }),
      profile.id,
    );
    assert.equal(db.prepare('DELETE FROM knex_migrations WHERE name=?').run('028-scope-mappers').changes, 1);
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  admin.setConfig({ realmName: 'teams' });
  const saved = await admin.clientScopes.findOne({ id: profile.id });
  assert.deepEqual(
    saved.protocolMappers.find((m) => m.id === custom.id),
    custom,
  );
  const client = await admin.clients.findOne({ id: first.id });
  assert.deepEqual(client.defaultClientScopes, original.defaultClientScopes);
  assert.deepEqual(client.optionalClientScopes, original.optionalClientScopes);
  const result = await admin.clients.evaluateGenerateAccessToken(first.input);
  assert.equal(result.custom, 'retained');
  assert.equal(result.name, 'A B');
  assert.equal(result.locale, undefined);
});
