import { directoryId, idFilter, mappedValues } from '../dist/ldap/ldap-client.js';
import { groupDefinition, roleDefinition } from './ldap-contract.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import Admin from '@keycloak/keycloak-admin-client';
import { fixture, tenant } from './fixture.mjs';
import { storageType, mapperType } from './ldap-fixture.mjs';
import {
  attributeMapper,
  usernameAttribute,
  idAttribute,
  fullNameMapper,
  fixedAttributeMapper,
  endpoint,
  newMapper,
  provider,
} from '../dist/ldap/ldap-config.js';

const bad = (e) => e.response?.status === 400;
function definition() {
  return {
    name: 'Directory',
    providerId: 'ldap',
    providerType: storageType,
    config: {
      connectionUrl: ['ldaps://directory.example.org'],
      usersDn: ['ou=people,dc=example,dc=org'],
      bindDn: ['cn=reader,dc=example,dc=org'],
      bindCredential: [randomUUID()],
      editMode: ['READ_ONLY'],
      importEnabled: ['true'],
      usernameLDAPAttribute: ['uid'],
      startTls: ['false'],
    },
  };
}

test('LDAP endpoints, transport, filters, mapping identifiers and import options are validated', () => {
  assert.equal(endpoint('ldaps://DIRECTORY.example.org/'), 'ldaps://directory.example.org:636');
  assert.equal(endpoint('ldap://[::1]'), 'ldap://[::1]:389');
  for (const url of [
    'https://localhost',
    'ldap://u@localhost:389',
    'ldap://localhost:0',
    'ldap://localhost/ou=users',
    'ldap://localhost?x',
  ])
    assert.throws(() => endpoint(url), { status: 400 });
  const mapper = {
    name: 'region',
    providerId: attributeMapper,
    config: { 'ldap.attribute': ['description'], 'user.model.attribute': ['region'] },
  };
  for (const flag of ['true', 'false', 'sometimes']) {
    const create = () =>
      newMapper('directory', {
        ...mapper,
        config: { ...mapper.config, 'always.read.value.from.ldap': [flag] },
      });
    if (flag === 'sometimes') assert.throws(create, { status: 400 });
    else assert.equal(create().config['always.read.value.from.ldap'][0], flag);
  }
  const config = definition();
  for (const [k, v] of [
    ['connectionUrl', 'ldap://directory.example.org'],
    ['startTls', 'true'],
    ['customUserSearchFilter', '(cn='],
    ['readTimeout', '-1'],
    ['importEnabled', 'false'],
    ['removeInvalidUsersEnabled', 'yes'],
    ['usernameLDAPAttribute', 'userPassword'],
    ['uuidLDAPAttribute', '*'],
    ['editMode', 'WRITABLE'],
    ['searchScope', '4'],
  ]) {
    assert.throws(() => provider('r', { ...config, config: { ...config.config, [k]: [v] } }), {
      status: 400,
    });
  }
});

test('UNSYNCED defaults and per-field live settings survive masked export and restore', async (t) => {
  const { admin } = await fixture(t);
  const realm = 'unsynced';
  await tenant(admin, realm);
  const { id: parentId } = await admin.realms.findOne({ realm });
  const input = definition();
  input.config.editMode = ['UNSYNCED'];
  await assert.rejects(
    admin.components.create({ ...input, parentId, config: { ...input.config, importEnabled: ['false'] } }),
    bad,
  );
  await assert.rejects(
    admin.components.create({ ...input, parentId, config: { ...input.config, syncRegistrations: ['true'] } }),
    bad,
  );
  const ref = await admin.components.create({ ...input, parentId });
  const mappers = await admin.components.find({ parent: ref.id, type: mapperType });
  assert.equal(mappers.length, 6);
  assert.ok(mappers.every((m) => m.config['always.read.value.from.ldap'][0] === 'false'));
  const first = mappers.find((m) => m.name === 'first name');
  await admin.components.update(
    { id: first.id },
    { ...first, config: { ...first.config, 'always.read.value.from.ldap': ['true'] } },
  );
  const snapshot = await admin.realms.export({ realm });
  const components = { [storageType]: snapshot.components[storageType] };
  await admin.realms.create({ realm: 'local-copy', enabled: true, components });
  admin.setConfig({ realmName: 'local-copy' });
  const [restored] = await admin.components.find({ type: storageType });
  assert.equal(restored.config.editMode[0], 'UNSYNCED');
  assert.equal(restored.config.enabled[0], 'false');
  const current = await admin.components.find({ parent: restored.id, type: mapperType });
  assert.deepEqual(
    current.filter((m) => m.config['always.read.value.from.ldap'][0] === 'true').map((m) => m.name),
    ['first name'],
  );
});

test('directory naming defaults, full name and fixed attribute validation and masked realm transfer', async (t) => {
  const component = definition();
  const cn = (username) =>
    provider('r', {
      ...component,
      config: { ...component.config, usernameLDAPAttribute: [username], rdnLDAPAttribute: ['cn'] },
    });
  const first = (p) => p.mappers.find((m) => m.config['user.model.attribute']?.[0] === 'firstName');
  assert.equal(first(cn('cn')).config['ldap.attribute'][0], 'givenName');
  assert.equal(first(cn('uid')), undefined);
  assert.equal(
    cn('uid').mappers.find((m) => m.providerId === fullNameMapper).config['ldap.full.name.attribute'][0],
    'cn',
  );
  assert.equal(first(provider('r', component)).config['ldap.attribute'][0], 'cn');
  const { admin } = await fixture(t);
  const realm = 'full-name';
  await tenant(admin, realm);
  const { id: parentId } = await admin.realms.findOne({ realm });
  const ref = await admin.components.create({ ...component, parentId });
  const create = (providerId, name, config) =>
    admin.components.create({ parentId: ref.id, providerId, providerType: mapperType, name, config });
  const full = (config) => create(fullNameMapper, 'Full', config);
  const fixed = (name, value) =>
    create(fixedAttributeMapper, name, { 'user.model.attribute': [name], 'attribute.value': [value] });
  const attr = { 'ldap.full.name.attribute': ['displayName'] };
  for (const config of [
    {},
    { 'ldap.full.name.attribute': ['userPassword'] },
    { ...attr, 'write.only': ['true'] },
    { ...attr, 'read.only': ['sometimes'] },
  ])
    await assert.rejects(full(config), bad);
  for (const name of [
    'username',
    'EMAIL',
    'email',
    'LDAP_ID',
    'kc.email.pending',
    'credential',
    'federationLink',
    'enabled',
    'emailVerified',
  ])
    await assert.rejects(fixed(name, 'invalid'), bad);
  await assert.rejects(fixed('empty', ''), bad);
  await full(attr);
  await fixed('department', 'Ocean');
  await fixed('enabled', 'false');
  await fixed('emailVerified', 'true');
  await assert.rejects(
    create(fixedAttributeMapper, 'department again', {
      'user.model.attribute': ['department'],
      'attribute.value': ['Other'],
    }),
    (e) => e.response?.status === 409,
  );
  const snapshot = await admin.realms.export({ realm });
  const storage = snapshot.components[storageType];
  assert.ok(!JSON.stringify(storage).includes(component.config.bindCredential[0]));
  await admin.realms.create({ realm: 'names-copy', enabled: true, components: { [storageType]: storage } });
  admin.setConfig({ realmName: 'names-copy' });
  const [restored] = await admin.components.find({ type: storageType });
  assert.equal(restored.config.enabled[0], 'false');
  const mappers = await admin.components.find({ parent: restored.id, type: mapperType });
  assert.deepEqual(mappers.find((m) => m.providerId === fullNameMapper).config, attr);
  assert.deepEqual(
    Object.fromEntries(
      mappers
        .filter((m) => m.providerId === fixedAttributeMapper)
        .map((m) => [m.config['user.model.attribute'][0], m.config['attribute.value'][0]]),
    ),
    { department: 'Ocean', enabled: 'false', emailVerified: 'true' },
  );
});

test('masked components survive a round trip, imports need a fresh credential and an approved destination', async (t) => {
  const { admin } = await fixture(t);
  const realm = 'directory';
  await tenant(admin, realm);
  const { id: parentId } = await admin.realms.findOne({ realm });
  const component = definition();
  const ref = await admin.components.create({ ...component, parentId });
  const saved = await admin.components.findOne(ref);
  assert.ok(saved.config.bindCredential[0] === '**********');
  await admin.components.update(ref, { ...saved, name: 'Renamed' });
  assert.equal((await admin.userStorageProvider.name(ref)).name, 'Renamed');
  for (const k of ['connectionUrl', 'bindDn']) {
    const config = {
      ...saved.config,
      [k]: [k === 'connectionUrl' ? 'ldaps://other.example.org' : 'cn=other,dc=example,dc=org'],
    };
    await assert.rejects(admin.components.update(ref, { ...saved, config }), bad);
  }
  await assert.rejects(admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' }), bad);
  await assert.rejects(admin.userStorageProvider.sync({ ...ref, action: 'unsupported' }), bad);
  await assert.rejects(
    admin.realms.ldapServerCapabilities(
      { realm },
      {
        action: 'queryServerCapabilities',
        connectionUrl: component.config.connectionUrl[0],
        authType: 'none',
      },
    ),
    bad,
  );
  const snapshot = await admin.realms.export({ realm });
  assert.ok(
    !JSON.stringify([snapshot, await admin.components.find({ parent: parentId })]).includes(
      component.config.bindCredential[0],
    ),
  );
  await admin.realms.create({
    realm: 'copy',
    enabled: true,
    components: { [storageType]: snapshot.components[storageType] },
  });
  admin.setConfig({ realmName: 'copy' });
  const [restored] = await admin.components.find({ type: storageType });
  assert.equal(restored.config.enabled[0], 'false');
  assert.equal(restored.config.bindCredential, undefined);
  assert.ok(restored.id !== ref.id);
  assert.equal((await admin.components.find({ parent: restored.id, type: mapperType })).length, 6);
  await admin.components.del({ id: restored.id });
  assert.equal((await admin.components.find({ type: mapperType })).length, 0);
});

test('realm permissions separate provider management from user synchronization', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const realm = 'directory';
  const { password, id } = await tenant(admin, realm);
  const { id: parentId } = await admin.realms.findOne({ realm });
  const ref = await admin.components.create({ ...definition(), parentId });
  const manager = await admin.clients.find({ clientId: 'realm-management' }).then((list) => list[0]);
  const role = await admin.clients.findRole({ id: manager.id, roleName: 'query-users' });
  await admin.users.addClientRoleMappings({ id, clientUniqueId: manager.id, roles: [role] });
  const actor = new Admin({ baseUrl, realmName: realm });
  await actor.auth({ username: 'alice', password, clientId: 'admin-cli', grantType: 'password' });
  assert.equal((await actor.userStorageProvider.name(ref)).name, 'Directory');
  const denied = (e) => e.response?.status === 403;
  await assert.rejects(actor.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' }), denied);
  await assert.rejects(actor.userStorageProvider.unlinkUsers(ref), denied);
  await assert.rejects(actor.components.findOne(ref), denied);
  await assert.rejects(
    actor.realms.ldapServerCapabilities({ realm }, { action: 'queryServerCapabilities' }),
    denied,
  );
  await assert.rejects(actor.realms.testLDAPConnection({ realm }, { action: 'testConnection' }), denied);
});

test('LDAP group mapper validation, scope, permissions and configuration round trip', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const realm = 'mapping';
  const { password, id } = await tenant(admin, realm);
  const { id: parentId } = await admin.realms.findOne({ realm });
  const owner = await admin.components.create({ ...definition(), parentId });
  const create = (options = {}) => admin.components.create(groupDefinition(owner.id, 'READ_ONLY', options));
  await assert.rejects(create(), bad);
  await admin.groups.create({ name: 'Directory' });
  for (const [key, value] of [
    ['groups.dn', ''],
    ['mode', 'LDAP_ONLY'],
    ['membership.attribute.type', 'UID'],
    ['membership.attribute.type', 'invalid'],
    ['group.name.ldap.attribute', '*'],
    ['membership.ldap.attribute', 'userPassword'],
    ['mapped.group.attributes', 'cn,userPassword'],
    ['groups.path', '/Directory/unknown'],
    ['groups.ldap.filter', '(cn'],
    ['group.object.classes', ', '],
    ['user.roles.retrieve.strategy', 'unsupported'],
    ['drop.non.existing.groups.during.sync', 'invalid'],
  ])
    await assert.rejects(create({ [key]: [value] }), bad);
  const ref = await create();
  await assert.rejects(create(), (e) => e.response?.status === 409);
  const saved = await admin.components.findOne(ref);
  assert.equal(saved.parentId, owner.id);
  await assert.rejects(
    admin.components.update(ref, { ...saved, providerId: 'user-attribute-ldap-mapper' }),
    bad,
  );
  await admin.components.update(ref, {
    ...saved,
    config: { ...saved.config, 'groups.ldap.filter': ['(cn=research)'] },
  });
  const sync = { parentId: owner.id, id: ref.id, direction: 'fedToKeycloak' };
  await assert.rejects(admin.userStorageProvider.mappersSync(sync), bad);
  const other = await admin.components.create({ ...definition(), parentId, name: 'other' });
  await assert.rejects(
    admin.userStorageProvider.mappersSync({ ...sync, parentId: other.id }),
    (e) => e.response?.status === 404,
  );
  const [manager] = await admin.clients.find({ clientId: 'realm-management' });
  const role = await admin.clients.findRole({ id: manager.id, roleName: 'view-users' });
  await admin.users.addClientRoleMappings({ id, clientUniqueId: manager.id, roles: [role] });
  const actor = new Admin({ baseUrl, realmName: realm });
  await actor.auth({ username: 'alice', password, clientId: 'admin-cli', grantType: 'password' });
  await assert.rejects(actor.userStorageProvider.mappersSync(sync), (e) => e.response?.status === 403);
  const snapshot = await admin.realms.export({ realm });
  await admin.realms.create({
    realm: 'copy',
    enabled: true,
    groups: [{ name: 'Directory' }],
    components: { [storageType]: snapshot.components[storageType] },
  });
  admin.setConfig({ realmName: 'copy' });
  const restored = (await admin.components.find({ type: storageType })).find((p) => p.name === 'Directory');
  const group = (await admin.components.find({ parent: restored.id, type: mapperType })).find(
    (m) => m.providerId === 'group-ldap-mapper',
  );
  assert.notEqual(group.id, ref.id);
  assert.equal(group.parentId, restored.id);
  assert.deepEqual(group.config['groups.ldap.filter'], ['(cn=research)']);
  assert.equal(restored.config.enabled[0], 'false');
});

test('LDAP role mappers validate targets, filters, mode, ownership and masked realm transfer', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const realm = 'role-settings';
  const { id, password } = await tenant(admin, realm);
  const { id: parentId } = await admin.realms.findOne({ realm });
  const provider = await admin.components.create({ ...definition(), parentId });
  const create = (options) =>
    admin.components.create(roleDefinition(provider.id, 'App', '(cn=publish)', options));
  const client = { 'use.realm.roles.mapping': ['false'], 'client.id': ['reports'] };
  const options = await admin.components.listSubComponents({ ...provider, type: mapperType });
  for (const kind of ['role-ldap-mapper', 'group-ldap-mapper']) {
    const fields = options.find((t) => t.id === kind).properties;
    assert.equal(
      fields
        .find((f) => f.name === 'user.roles.retrieve.strategy')
        .options.some((name) => name.endsWith('_RECURSIVELY')),
      false,
    );
  }
  const role = options.find((t) => t.id === 'role-ldap-mapper');
  assert.ok(role.properties.some((p) => p.name === 'use.realm.roles.mapping' && p.defaultValue === 'true'));
  for (const [name, value] of [
    ['roles.dn', ''],
    ['role.object.classes', ','],
    ['role.name.ldap.attribute', '*'],
    ['membership.user.ldap.attribute', 'userPassword'],
    ['membership.attribute.type', 'unexpected'],
    ['membership.ldap.attribute', 'userPassword'],
    ['memberof.ldap.attribute', 'userPassword'],
    ['roles.ldap.filter', '(cn'],
    ['use.realm.roles.mapping', 'false'],
    ['use.realm.roles.mapping', 'maybe'],
    ['mode', 'LDAP_ONLY'],
    ['user.roles.retrieve.strategy', 'LOAD_GROUPS_BY_MEMBER_ATTRIBUTE'],
  ])
    await assert.rejects(create({ [name]: [value] }), bad);
  const mapper = await create(client);
  const sync = { id: mapper.id, parentId: provider.id, direction: 'fedToKeycloak' };
  assert.equal((await admin.userStorageProvider.mappersSync(sync)).added, 0);
  assert.ok(!(await admin.roles.findOneByName({ name: 'publish' })));
  await admin.clients.create({ clientId: 'reports' });
  await assert.rejects(admin.userStorageProvider.mappersSync(sync), bad);
  const second = await admin.components.create({ ...definition(), name: 'second', parentId });
  await assert.rejects(
    admin.userStorageProvider.mappersSync({ ...sync, parentId: second.id }),
    (e) => e.response?.status === 404,
  );
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const viewer = await admin.clients.findRole({ id: management.id, roleName: 'view-users' });
  await admin.users.addClientRoleMappings({ id, clientUniqueId: management.id, roles: [viewer] });
  const actor = new Admin({ baseUrl, realmName: realm });
  await actor.auth({ username: 'alice', password, clientId: 'admin-cli', grantType: 'password' });
  await assert.rejects(actor.userStorageProvider.mappersSync(sync), (e) => e.response?.status === 403);
  const record = await admin.components.findOne(mapper);
  await admin.components.update(mapper, { ...record, config: { ...record.config, mode: ['IMPORT'] } });
  const snapshot = await admin.realms.export({ realm });
  await admin.realms.create({
    realm: 'restored-roles',
    enabled: true,
    components: { [storageType]: snapshot.components[storageType] },
  });
  admin.setConfig({ realmName: 'restored-roles' });
  const restored = (await admin.components.find({ type: storageType })).find((p) => p.name === 'Directory');
  assert.equal(restored.config.enabled[0], 'false');
  const types = await admin.components.find({ parent: restored.id, type: mapperType });
  const copy = types.find((t) => t.providerId === 'role-ldap-mapper');
  assert.notEqual(copy.id, mapper.id);
  assert.equal(copy.parentId, restored.id);
  assert.deepEqual(copy.config, { ...record.config, mode: ['IMPORT'] });
});

test('GUID filters preserve the binary identifier and mapped values keep their original bytes', () => {
  const definitionFor = (vendor, attr) => {
    const input = definition();
    delete input.config.usernameLDAPAttribute;
    input.config.vendor = [vendor];
    if (attr) input.config.uuidLDAPAttribute = [attr];
    return provider('r', input);
  };
  const id = '00112233-4455-6677-8899-aabbccddeeff';
  const ad = definitionFor('ad');
  const ed = definitionFor('edirectory');
  const bytes = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  const entry = {
    dn: 'cn=Iris',
    OBJECTguid: bytes,
    guid: bytes,
    jpegPhoto: [Buffer.from([0, 255]), Buffer.from('hello')],
  };
  assert.equal(usernameAttribute(ad), 'cn');
  assert.equal(usernameAttribute(ed), 'uid');
  assert.equal(idAttribute(definitionFor('rhds')), 'nsuniqueid');
  assert.equal(idAttribute(definitionFor('tivoli')), 'uniqueidentifier');
  assert.equal(idAttribute(definitionFor('ad', 'entryUUID')), 'entryUUID');
  assert.equal(directoryId(ed, entry), id);
  assert.equal(directoryId(ad, entry), '33221100-5544-7766-8899-aabbccddeeff');
  for (const p of [ad, ed, definitionFor('other', 'OBJECTGUID')]) {
    assert.deepEqual(idFilter(p, directoryId(p, entry).toUpperCase()).value, bytes);
    for (const raw of [null, [], Buffer.alloc(15), Buffer.alloc(17), [bytes, bytes]]) {
      assert.throws(() => directoryId(p, { dn: entry.dn, [idAttribute(p)]: raw ?? [] }), { status: 400 });
    }
    for (const malformed of ['', 'abc', id.replaceAll('-', ''), id.slice(0, -1) + 'g'])
      assert.throws(() => idFilter(p, malformed), { status: 400 });
  }
  const mapper = (name, decoder, live = 'true') =>
    newMapper('r', {
      name,
      providerId: attributeMapper,
      config: {
        'ldap.attribute': [name],
        'user.model.attribute': ['avatar'],
        'always.read.value.from.ldap': [live],
        'is.binary.attribute': ['true'],
        'binary.attribute.decoder': [decoder],
      },
    });
  assert.throws(() => mapper('jpegPhoto', 'auto', 'false'), { status: 400 });
  assert.throws(() => mapper('jpegPhoto', 'unknown'), { status: 400 });
  assert.deepEqual(mappedValues(ad, entry, mapper('jpegPhoto', 'uuid')), ['AP8=', 'aGVsbG8=']);
  assert.deepEqual(mappedValues(ad, entry, mapper('guid', 'auto')), ['ABEiM0RVZneImaq7zN3u/w==']);
  assert.deepEqual(mappedValues(ad, entry, mapper('objectGUID', 'base64')), ['ABEiM0RVZneImaq7zN3u/w==']);
  assert.equal(bytes.toString('hex'), '00112233445566778899aabbccddeeff');
});
