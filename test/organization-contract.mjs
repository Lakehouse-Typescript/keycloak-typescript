import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { masterAdmin, tenant, post } from './fixture.mjs';

export async function organizationContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'org-' + randomUUID();
  const { id: userId, password: secret } = await tenant(admin, realm);
  const issuer = baseUrl + '/realms/' + realm,
    endpoint = issuer + '/protocol/openid-connect/';
  const jwks = createRemoteJWKSet(new URL(endpoint + 'certs'));
  const root = baseUrl + '/admin/realms/' + realm + '/organizations';
  const organizations = admin.organizations;
  async function request(path, method = 'GET', body, expected = 200) {
    const response = await fetch(root + path, {
      method,
      headers: {
        authorization: 'Bearer ' + (await admin.getAccessToken()),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      body: JSON.stringify(body),
    });
    const text = await response.text();
    assert.equal(response.status, expected, method + ' ' + path + ' ' + text.slice(0, 160));
    return text ? JSON.parse(text) : undefined;
  }
  async function login(scope, expected = 200) {
    const response = await post(endpoint + 'token', {
      client_id: 'portal',
      grant_type: 'password',
      username: 'alice',
      password: secret,
      scope,
    });
    const grant = await response.json();
    assert.equal(response.status, expected, grant.error_description);
    if (expected !== 200) return grant.error;
    const access = (await jwtVerify(grant.access_token, jwks, { issuer })).payload;
    const identity = (await jwtVerify(grant.id_token, jwks, { issuer, audience: 'portal' })).payload;
    assert.deepEqual(identity.organization, access.organization);
    return { access, grant };
  }
  try {
    await request('', 'GET', undefined, 404);
    await admin.realms.update({ realm }, { organizationsEnabled: true });
    assert.equal((await admin.realms.findOne({ realm })).organizationsEnabled, true);
    const { id: clientId } = await admin.clients.create({
      clientId: 'portal',
      enabled: true,
      publicClient: true,
      directAccessGrantsEnabled: true,
    });
    const org = {
      name: 'West Region',
      alias: 'west',
      description: 'West office',
      domains: [{ name: 'example.org' }],
      attributes: { team: ['sales'] },
    };
    const { id: orgId } = await organizations.create(org);
    const path = '/' + orgId,
      member = path + '/members/' + userId;
    const west = await organizations.findOne({ id: orgId });
    assert.equal(west.enabled, true);
    assert.equal(west.domains[0].verified, false);
    assert.deepEqual(west.attributes, org.attributes);
    assert.equal((await organizations.find({ search: 'example.org', exact: true }))[0].id, orgId);
    assert.equal(
      (await organizations.find({ q: 'team:sales', briefRepresentation: false }))[0].attributes.team[0],
      'sales',
    );
    await request(path, 'PUT', { ...org, alias: 'renamed' }, 400);
    await organizations.updateById({ id: orgId }, { ...org, description: 'West branch' });
    assert.equal((await organizations.findOne({ id: orgId })).description, 'West branch');
    await request('', 'POST', { name: 'Elsewhere', alias: 'west' }, 409);
    await request('', 'POST', { name: 'Elsewhere', alias: 'elsewhere', domains: org.domains }, 400);
    const { id: east } = await organizations.create({ name: 'East', alias: 'east' });
    assert.equal(await organizations.count(), 2);
    await organizations.addMember({ orgId, userId });
    await request(path + '/members', 'POST', userId, 409);
    assert.equal(await request(path + '/members/count'), 1);
    assert.equal((await organizations.getMember({ orgId, userId })).membershipType, 'UNMANAGED');
    assert.equal((await organizations.listMembers({ orgId, search: 'alice' }))[0].id, userId);
    assert.equal((await organizations.memberOrganizations({ userId }))[0].id, orgId);
    assert.equal((await request(member + '/organizations'))[0].id, orgId);
    const groups = organizations.groups(orgId);
    const { id: parent } = await groups.create({ name: 'sales' });
    const { id: child } = await groups.createChildGroup({ id: parent }, { name: 'inbound' });
    assert.equal((await groups.find())[0].id, parent);
    assert.equal((await groups.listSubGroups({ parentId: parent }))[0].id, child);
    await groups.update({ id: parent }, { name: 'revenue' });
    assert.equal((await groups.findOne({ id: child })).path, '/revenue/inbound');
    assert.equal((await request(path + '/groups/group-by-path/revenue%2Finbound')).id, child);
    assert.equal((await admin.groups.find()).length, 0);
    await groups.addMemberToOrgGroup({ groupId: child, userId });
    assert.equal((await groups.listMembers({ id: child }))[0].id, userId);
    assert.equal((await request(member + '/groups'))[0].path, '/revenue/inbound');
    assert.deepEqual(await admin.users.listGroups({ id: userId }), []);
    await admin.roles.create({ name: 'regional' });
    await admin.clients.createRole({ id: clientId, name: 'pipeline' });
    const realmRole = await admin.roles.findOneByName({ name: 'regional' });
    const clientRole = await admin.clients.findRole({ id: clientId, roleName: 'pipeline' });
    const mapping = path + '/groups/' + child + '/role-mappings';
    const assignments = [
      ['realm', realmRole],
      ['clients/' + clientId, clientRole],
    ];
    for (const [segment, role] of assignments) {
      const target = mapping + '/' + segment;
      assert.ok((await request(target + '/available')).some((r) => r.id === role.id));
      await request(target, 'POST', [role], 204);
      assert.equal((await request(target))[0].id, role.id);
      assert.ok((await request(target + '/composite')).some((r) => r.id === role.id));
    }
    assert.equal((await request(mapping)).realmMappings[0].id, realmRole.id);
    assert.equal((await login('openid')).access.organization, undefined);
    const single = await login('openid organization');
    assert.deepEqual(single.access.organization, ['west']);
    assert.ok(!single.access.realm_access.roles.includes('regional'));
    assert.equal(single.access.resource_access?.portal, undefined);
    const account = await fetch(issuer + '/account/organizations/', {
      headers: { authorization: 'Bearer ' + single.grant.access_token, accept: 'application/json' },
    });
    assert.equal(account.status, 200);
    assert.deepEqual((await account.json())[0].domains, ['example.org']);
    assert.equal(await login('openid organization:unknown', 400), 'invalid_scope');
    await organizations.addMember({ orgId: east, userId });
    assert.equal((await login('openid organization')).access.organization, undefined);
    assert.deepEqual((await login('openid organization:*')).access.organization.sort(), ['east', 'west']);
    assert.deepEqual((await login('openid organization:west')).access.organization, ['west']);
    const scope = (await admin.clientScopes.find()).find((s) => s.name === 'organization');
    const mapper = scope.protocolMappers.find(
      (m) => m.protocolMapper === 'oidc-organization-membership-mapper',
    );
    await admin.clientScopes.updateProtocolMapper(
      { id: scope.id, mapperId: mapper.id },
      {
        ...mapper,
        config: {
          ...mapper.config,
          'jsonType.label': 'JSON',
          addOrganizationId: 'true',
          addOrganizationAttributes: 'true',
          addOrganizationDomain: 'true',
        },
      },
    );
    await admin.clientScopes.addProtocolMapper(
      { id: scope.id },
      {
        name: 'teams',
        protocol: 'openid-connect',
        protocolMapper: 'oidc-organization-group-membership-mapper',
        config: { 'access.token.claim': 'true', 'id.token.claim': 'true', addGroupRoleMappings: 'true' },
      },
    );
    const nested = (await login('openid organization:west')).access.organization.west;
    assert.equal(nested.id, orgId);
    assert.deepEqual(nested.team, ['sales']);
    assert.equal(nested.domain, 'example.org');
    assert.deepEqual(nested.groups, ['/revenue/inbound']);
    assert.deepEqual(nested.realm_access.roles, ['regional']);
    assert.deepEqual(nested.resource_access.portal.roles, ['pipeline']);
    for (const [segment, role] of assignments) await request(mapping + '/' + segment, 'DELETE', [role], 204);
    await groups.removeMemberFromOrgGroup({ groupId: child, userId });
    assert.deepEqual(await request(member + '/groups'), []);
    await groups.del({ id: parent });
    assert.deepEqual(await groups.find(), []);
    await organizations.delMember({ orgId, userId });
    assert.equal((await admin.users.findOne({ id: userId })).username, 'alice');
    await organizations.delById({ id: orgId });
    await request('/' + east + '/members/' + userId + '/membership-type', 'PUT', 'MANAGED', 204);
    assert.equal((await organizations.getMember({ orgId: east, userId })).membershipType, 'MANAGED');
    await organizations.delMember({ orgId: east, userId });
    assert.equal(await admin.users.findOne({ id: userId }), null);
    return 'Organizations, scoped claims, group roles and membership lifecycle passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
