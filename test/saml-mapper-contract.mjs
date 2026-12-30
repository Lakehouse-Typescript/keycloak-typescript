import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { DOMParser } from '@xmldom/xmldom';
import { mapperTypes, builtinProtocolMappers } from '../dist/claims/mapper-metadata.js';
import { masterAdmin, tenant } from './fixture.mjs';
import { serviceProvider } from './saml-contract.mjs';
import { submit } from './forms.mjs';

const emailFormat = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
export const samlMap = (key, config = {}, name = key) => ({
  name,
  protocol: 'saml',
  protocolMapper: 'saml-' + key + '-mapper',
  config,
});
export const standardMappings = () => [
  samlMap('user-attribute-nameid', { 'mapper.nameid.format': emailFormat, 'user.attribute': 'staffId' }),
  samlMap('group-membership', {
    'attribute.name': 'teams',
    'full.path': 'true',
    single: 'true',
    'friendly.name': 'Team paths',
    'attribute.nameformat': 'URI Reference',
  }),
  samlMap(
    'group-membership',
    { 'attribute.name': 'team', 'full.path': 'false', single: 'false' },
    'team names',
  ),
  samlMap('role-name', { role: 'offline_access', 'new.role.name': 'Offline user' }),
  samlMap('hardcode-role', { role: 'Support & Research' }),
  samlMap('user-attribute', {
    'user.attribute': 'area',
    'attribute.name': 'regions',
    'aggregate.attrs': 'true',
  }),
  samlMap('user-attribute', { 'user.attribute': 'area', 'attribute.name': 'local' }, 'local area'),
  samlMap('audience', { 'included.custom.audience': 'urn:app:reports' }),
];

export async function configureStaff(admin, id) {
  await admin.users.updateProfile({
    ...(await admin.users.getProfile()),
    unmanagedAttributePolicy: 'ADMIN_EDIT',
  });
  await admin.users.update(
    { id },
    {
      ...(await admin.users.findOne({ id })),
      attributes: { staffId: ['staff@example.org'], area: ['west'] },
    },
  );
  const sales = await admin.groups.create({ name: 'Sales', attributes: { area: ['east'] } });
  const parent = await admin.groups.create({ name: 'Support', attributes: { area: ['north'] } });
  const child = await admin.groups.createChildGroup(
    { id: parent.id },
    { name: 'R&D', attributes: { area: ['west', 'south'] } },
  );
  for (const groupId of [sales.id, child.id]) await admin.users.addToGroup({ id, groupId });
}

export function readAssertion(xml) {
  const doc = new DOMParser().parseFromString(xml, 'application/xml');
  const nodes = (tag, element = doc) =>
    Array.from(element.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', tag));
  const attrs = (name) => nodes('Attribute').filter((a) => a.getAttribute('Name') === name);
  const values = (name) =>
    attrs(name)
      .flatMap((a) => nodes('AttributeValue', a).map((v) => v.textContent))
      .sort();
  return {
    attrs,
    values,
    subject: nodes('NameID')[0]?.textContent,
    audiences: nodes('Audience')
      .map((n) => n.textContent)
      .sort(),
  };
}
export function checkStaff(xml) {
  const { attrs, values, subject, audiences } = readAssertion(xml);
  assert.equal(subject, 'staff@example.org');
  assert.equal(attrs('teams').length, 1);
  assert.equal(attrs('teams')[0].getAttribute('FriendlyName'), 'Team paths');
  assert.equal(
    attrs('teams')[0].getAttribute('NameFormat'),
    'urn:oasis:names:tc:SAML:2.0:attrname-format:uri',
  );
  assert.deepEqual(values('teams'), ['/Sales', '/Support/R&D']);
  assert.equal(attrs('team').length, 2);
  assert.deepEqual(values('team'), ['R&D', 'Sales']);
  assert.deepEqual(values('mail'), ['alice@example.org']);
  assert.deepEqual(values('regions'), ['east', 'north', 'south', 'west']);
  assert.deepEqual(values('local'), ['west']);
  const roles = values('Role');
  assert.ok(roles.includes('Support & Research') && roles.includes('Offline user'));
  assert.ok(!roles.includes('offline_access'));
  assert.ok(audiences.includes('urn:app:reports'));
}
function catalog(providers) {
  return Object.fromEntries(
    providers.map(({ id, name, category, priority, properties }) => [
      id,
      {
        name,
        category,
        priority,
        fields: Object.fromEntries(
          properties.map((p) => [p.name, [p.type, p.defaultValue ?? null, p.options ?? []]]),
        ),
      },
    ]),
  );
}
function templates(items) {
  return Object.fromEntries(items.map((m) => [m.name, [m.protocol, m.protocolMapper, m.config]]));
}
export async function samlMapperContract(base, username, password) {
  const admin = await masterAdmin(base, username, password);
  const server = await admin.serverInfo.find();
  assert.equal(server.protocolMapperTypes.saml.length, 14);
  assert.deepEqual(catalog(server.protocolMapperTypes.saml), catalog(mapperTypes.saml));
  assert.deepEqual(templates(server.builtinProtocolMappers.saml), templates(builtinProtocolMappers.saml));
  const realm = 'saml-maps-' + randomUUID();
  const alice = await tenant(admin, realm);
  const issuer = base + '/realms/' + realm;
  const audience = 'https://ledger.example.org/sp';
  const clientId = 'https://portal.example.org/sp';
  const root = base + '/admin/realms/' + realm;
  const request = async (path, method = 'GET', body) =>
    fetch(root + path, {
      method,
      headers: {
        authorization: 'Bearer ' + (await admin.getAccessToken()),
        'content-type': 'application/json',
      },
      body: body ? JSON.stringify(body) : undefined,
    });
  try {
    await configureStaff(admin, alice.id);
    const other = await admin.clients.create({ protocol: 'saml', clientId: audience });
    await admin.clients.createRole({ ...other, name: 'audit' });
    const audit = await admin.clients.findRole({ ...other, roleName: 'audit' });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: other.id, roles: [audit] });
    const config = serviceProvider(clientId, 'https://portal.example.org/acs');
    config.protocolMappers.push(
      ...standardMappings(),
      samlMap('role-name', { role: audience + '.audit', 'new.role.name': 'Auditor' }, 'ledger role'),
      samlMap('audience-resolve'),
      samlMap(
        'audience',
        { 'included.client.audience': 'urn:client', 'included.custom.audience': 'urn:ignored' },
        'client audience',
      ),
      samlMap('organization-group-membership', { addGroupRoleMappings: 'true' }),
    );
    const app = await admin.clients.create({ ...config, fullScopeAllowed: true });
    assert.deepEqual((await admin.clients.findOne(app)).defaultClientScopes.sort(), [
      'AuthnContextClassRef',
      'role_list',
      'saml_organization',
    ]);
    const path = '/clients/' + app.id + '/evaluate-scopes/generate-example-saml-response?userId=' + alice.id;
    const preview = async () => {
      const res = await request(path);
      assert.equal(res.status, 200);
      return res.json();
    };
    const xml = await preview();
    checkStaff(xml);
    const first = readAssertion(xml);
    assert.deepEqual(first.audiences, [clientId, audience, 'urn:app:reports', 'urn:client'].sort());
    assert.ok(first.values('Role').includes('Auditor'));
    assert.deepEqual(first.values('organization'), []);
    await admin.clients.update(app, { fullScopeAllowed: false });
    const limited = readAssertion(await preview());
    assert.ok(!limited.audiences.includes(audience));
    assert.ok(!limited.values('Role').includes('Auditor'));
    assert.ok(limited.values('Role').includes('Support & Research'));
    await admin.clients.update(app, { fullScopeAllowed: true });
    await admin.realms.update({ realm }, { organizationsEnabled: true });
    const { id: orgId } = await admin.organizations.create({ name: 'Northern', alias: 'north' });
    await admin.organizations.addMember({ orgId, userId: alice.id });
    const groups = admin.organizations.groups(orgId);
    const team = await groups.create({ name: 'Finance' });
    await groups.addMemberToOrgGroup({ groupId: team.id, userId: alice.id });
    await admin.roles.create({ name: 'approver' });
    const approver = await admin.roles.findOneByName({ name: 'approver' });
    const roles = '/organizations/' + orgId + '/groups/' + team.id + '/role-mappings/';
    assert.equal((await request(roles + 'realm', 'POST', [approver])).status, 204);
    assert.equal((await request(roles + 'clients/' + other.id, 'POST', [audit])).status, 204);
    const org = readAssertion(await preview());
    assert.deepEqual(org.values('organization'), ['north']);
    assert.deepEqual(org.values('organization.north.groups'), ['/Finance']);
    assert.deepEqual(org.values('organization.north.realm_access.roles'), ['approver']);
    assert.deepEqual(org.values('organization.north.resource_access.' + audience + '.roles'), ['audit']);
    assert.ok(!org.values('Role').includes('approver'));
    assert.equal((await admin.users.listSessions({ id: alice.id })).length, 0);
    await admin.realms.update({ realm }, { organizationsEnabled: false });
    assert.deepEqual(readAssertion(await preview()).values('organization'), []);
    const mapped = (await admin.clients.listProtocolMappers(app)).find(
      (m) => m.name === 'user-attribute-nameid',
    );
    await admin.clients.updateProtocolMapper(
      { ...app, mapperId: mapped.id },
      { ...mapped, config: { ...mapped.config, 'user.attribute': 'missing' } },
    );
    assert.equal((await request(path)).status, 404);
    const page = await fetch(issuer + '/protocol/saml/clients/portal');
    const resp = await submit(page, { username: 'alice', password: alice.password });
    const encoded = (await resp.text()).match(/name="SAMLResponse" value="([^"]+)"/)?.[1];
    assert.ok(encoded);
    const error = Buffer.from(encoded, 'base64').toString();
    assert.match(error, /status:InvalidNameIDPolicy/);
    assert.equal(readAssertion(error).subject, undefined);
    return 'SAML mapper catalog, custom NameID, group attributes, scoped roles, audiences and organization membership passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
