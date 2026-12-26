import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { jwtVerify, createRemoteJWKSet } from 'jose';
import { masterAdmin, post } from './fixture.mjs';

export async function adminContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'org-' + randomUUID();
  await admin.realms.create({ realm, enabled: true });
  try {
    admin.setConfig({ realmName: realm });
    const realmUrl = baseUrl + '/realms/' + realm + '/protocol/openid-connect/';
    const userPassword = randomUUID();
    const { id } = await admin.users.create({
      username: 'ben',
      firstName: 'Benjamin',
      lastName: 'Day',
      email: 'ben@example.org',
      emailVerified: true,
      enabled: true,
      credentials: [{ type: 'password', temporary: false, value: userPassword }],
    });
    await admin.users.update({ id }, { firstName: 'Ben' });
    assert.equal((await admin.users.findOne({ id })).firstName, 'Ben');
    assert.equal(await admin.users.count({ username: 'ben' }), 1);
    await admin.roles.create({ name: 'staff' });
    await admin.roles.create({ name: 'manager' });
    const staff = await admin.roles.findOneByName({ name: 'staff' });
    const manager = await admin.roles.findOneByName({ name: 'manager' });
    await admin.roles.createComposite({ roleId: manager.id }, [staff]);
    assert.equal((await admin.roles.getCompositeRoles({ id: manager.id }))[0].id, staff.id);
    const parent = await admin.groups.create({ name: 'sales' });
    const child = await admin.groups.createChildGroup({ id: parent.id }, { name: 'east' });
    await admin.groups.addRealmRoleMappings({ id: parent.id, roles: [manager] });
    await admin.users.addToGroup({ id, groupId: child.id });
    const { id: cid } = await admin.clients.create({
      clientId: 'reports',
      enabled: true,
      publicClient: true,
      directAccessGrantsEnabled: true,
    });
    await admin.clients.createRole({ id: cid, name: 'export' });
    const role = await admin.clients.findRole({ id: cid, roleName: 'export' });
    await admin.users.addClientRoleMappings({ id, clientUniqueId: cid, roles: [role] });
    assert.equal((await admin.users.listClientRoleMappings({ id, clientUniqueId: cid }))[0].name, 'export');
    const auth = await post(realmUrl + 'token', {
      grant_type: 'password',
      username: 'ben',
      password: userPassword,
      client_id: 'reports',
      scope: 'openid',
    });
    assert.equal(auth.status, 200);
    const { access_token } = await auth.json();
    const { payload } = await jwtVerify(access_token, createRemoteJWKSet(new URL(realmUrl + 'certs')), {
      issuer: baseUrl + '/realms/' + realm,
    });
    for (const name of ['staff', 'manager']) assert.ok(payload.realm_access.roles.includes(name));
    assert.deepEqual(payload.resource_access.reports.roles, ['export']);
    await admin.users.delClientRoleMappings({ id, clientUniqueId: cid, roles: [role] });
    assert.equal((await admin.users.listClientRoleMappings({ id, clientUniqueId: cid })).length, 0);
    await admin.users.delFromGroup({ id, groupId: child.id });
    assert.equal((await admin.users.listGroups({ id })).length, 0);
    await admin.groups.del({ id: parent.id });
    assert.equal(await admin.groups.findOne({ id: child.id }), null);
    await admin.clients.del({ id: cid });
    await admin.roles.delByName({ name: 'manager' });
    await admin.roles.delByName({ name: 'staff' });
    return { realmRoles: 'ok', clientRoles: 'ok', composites: 'ok', nestedGroups: 'ok', deletion: 'ok' };
  } finally {
    admin.setConfig({ realmName: 'master' });
    await admin.realms.del({ realm });
  }
}
