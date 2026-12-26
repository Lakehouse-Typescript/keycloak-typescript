import { Client, Attribute, Change } from 'ldapts';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { setTimeout as delay } from 'node:timers/promises';
import { randomPKCECodeVerifier, calculatePKCECodeChallenge } from 'openid-client';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { fixture, masterAdmin, tenant, post } from './fixture.mjs';
import { storageType, mapperType } from './ldap-fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { readAssertion } from './saml-mapper-contract.mjs';

export async function ldapContract(base, username, password, fixture) {
  const admin = await masterAdmin(base, username, password);
  await syncContract(admin, fixture);
  await recursiveContract(admin, base, fixture);
  await binaryContract(admin, base, fixture);
  await unsyncedContract(admin, base, fixture);
  await nameContract(admin, base, fixture);
  await attributeContract(admin, base, fixture);
  await validationContract(admin, base, fixture);
  await searchContract(admin, fixture);
  await roleContract(admin, base, fixture);
  await groupContract(admin, base, fixture);
  const realm = 'directory-' + randomUUID();
  const { id: local } = await tenant(admin, realm);
  try {
    const { id: parentId } = await admin.realms.findOne({ realm });
    const info = await admin.serverInfo.find();
    assert.ok(info.componentTypes[storageType].some((c) => c.id === 'ldap' && c.metadata.synchronizable));
    const ref = await admin.components.create({ ...fixture.provider, parentId });
    const component = await admin.components.findOne(ref);
    assert.ok(component.config.bindCredential[0] === '**********');
    const store = admin.userStorageProvider;
    assert.deepEqual(await store.name(ref), { ...ref, name: 'Directory' });
    const mappers = await admin.components.find({ parent: ref.id, type: mapperType });
    const first = mappers.find((m) => m.name === 'first name');
    assert.equal(first.config['ldap.attribute'][0], 'cn');
    assert.ok(
      (await admin.components.listSubComponents({ ...ref, type: mapperType })).some(
        (t) => t.id === 'user-attribute-ldap-mapper',
      ),
    );
    await admin.components.update(ref, component);
    const { connectionUrl, bindDn, authType, startTls } = fixture.settings;
    const connection = {
      connectionUrl,
      bindDn,
      authType,
      startTls,
      componentId: ref.id,
      bindCredential: '**********',
    };
    for (const action of ['testConnection', 'testAuthentication'])
      await admin.realms.testLDAPConnection({ realm }, { ...connection, action });
    const capabilities = await admin.realms.ldapServerCapabilities(
      { realm },
      { ...connection, action: 'queryServerCapabilities' },
    );
    assert.ok(capabilities.some((c) => c.type === 'CONTROL' && c.oid === '1.2.840.113556.1.4.319'));
    assert.ok(
      capabilities.every(
        (c) => ['CONTROL', 'EXTENSION', 'FEATURE'].includes(c.type) && typeof c.oid === 'string',
      ),
    );
    assert.equal(new Set(capabilities.map((c) => c.type + ':' + c.oid)).size, capabilities.length);
    assert.deepEqual(await admin.realms.ldapServerCapabilities({ realm }, { action: 'other' }), []);
    const sync = (action = 'triggerFullSync') => store.sync({ ...ref, action });
    assert.deepEqual(await sync(), synced(2, 0));
    assert.deepEqual(await sync(), synced(0, 2));
    const [river] = await admin.users.find({ username: 'river', exact: true });
    const user = { id: river.id };
    assert.equal(river.federationLink, ref.id);
    assert.equal(river.email, 'river@example.org');
    assert.equal(river.firstName, 'river Example');
    assert.ok(river.attributes.LDAP_ID[0]);
    assert.ok(river.attributes.createTimestamp[0]);
    assert.deepEqual(await admin.users.getUserStorageCredentialTypes(user), ['password']);
    const creds = await admin.users.getCredentials(user);
    assert.deepEqual(
      creds.map((c) => c.type),
      ['password'],
    );
    assert.equal(creds[0].federationLink, ref.id);
    const redirect_uri = 'https://portal.example.org/callback',
      client_id = 'reports';
    await admin.clients.create({
      clientId: client_id,
      publicClient: true,
      directAccessGrantsEnabled: true,
      redirectUris: [redirect_uri],
    });
    const root = base + '/realms/' + realm + '/protocol/openid-connect/';
    const login = async (username = 'river', password = fixture.password) =>
      post(root + 'token', { grant_type: 'password', client_id, username, password, scope: 'openid' });
    assert.equal((await login()).status, 200);
    assert.equal((await login('river@example.org')).status, 200);
    const code_verifier = randomPKCECodeVerifier();
    const page = await fetch(
      root +
        'auth?' +
        new URLSearchParams({
          client_id,
          redirect_uri,
          response_type: 'code',
          scope: 'openid',
          code_challenge_method: 'S256',
          code_challenge: await calculatePKCECodeChallenge(code_verifier),
        }),
      { redirect: 'manual' },
    );
    const result = await submit(page, { username: 'river', password: fixture.password });
    assert.ok(result.headers.has('location'), 'Expected a browser redirect, got ' + result.status);
    const code = new URL(result.headers.get('location')).searchParams.get('code');
    assert.ok(code);
    const exchanged = await post(root + 'token', {
      client_id,
      redirect_uri,
      grant_type: 'authorization_code',
      code,
      code_verifier,
    });
    assert.equal(exchanged.status, 200);
    const { access_token } = await exchanged.json();
    const infoResponse = await fetch(root + 'userinfo', {
      headers: { authorization: 'Bearer ' + access_token },
    });
    assert.equal((await infoResponse.json()).sub, river.id);
    const bad = (e) => e.response?.status === 400;
    await assert.rejects(admin.users.update(user, { firstName: 'Changed' }), bad);
    await assert.rejects(
      admin.users.resetPassword({
        ...user,
        credential: { type: 'password', value: randomUUID(), temporary: false },
      }),
      bad,
    );
    const exported = await admin.realms.export({ realm });
    assert.ok(exported.components[storageType][0].config.bindCredential[0] === '**********');
    assert.ok(!JSON.stringify(exported).includes(fixture.settings.bindCredential));
    await store.removeImportedUsers(ref);
    assert.ok(!(await admin.users.findOne(user)));
    assert.equal((await admin.users.findOne({ id: local })).username, 'alice');
    assert.equal((await login()).status, 200);
    const [imported] = await admin.users.find({ username: 'river', exact: true });
    assert.ok(imported.id !== river.id && imported.federationLink === ref.id);
    await store.unlinkUsers(ref);
    assert.ok(!(await admin.users.findOne({ id: imported.id })).federationLink);
    assert.equal((await login()).status, 400);
    return 'Definition refresh on full and incremental sync, recursive directory membership and paged member discovery, binary LDAP fields, AD and eDirectory GUIDs, account controls, READ_ONLY and UNSYNCED LDAP, local edits and passwords, full names, fixed attributes, live profile and token attributes, missing user validation, admin search and on-demand imports, realm and client role sync, group sync, role inheritance, capabilities, connection tests, paged sync, browser and direct sign-in, removal, first login and unlink passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

const synced = (added, updated) => ({
  ignored: false,
  added,
  updated,
  removed: 0,
  failed: 0,
  status: added + ' imported users, ' + updated + ' updated users',
});

async function syncContract(admin, service) {
  const realm = 'sync-' + randomUUID();
  await tenant(admin, realm);
  try {
    const { id: parentId } = await admin.realms.findOne({ realm });
    // Iris has old AD timestamps and belongs to none of the mapped groups.
    const config = {
      ...service.provider.config,
      vendor: ['ad'],
      usersDn: ['ou=identities,dc=example,dc=org'],
      uuidLDAPAttribute: ['objectGUID'],
    };
    const ref = await admin.components.create({ ...service.provider, parentId, config });
    const full = () => admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
    const changed = () => admin.userStorageProvider.sync({ ...ref, action: 'triggerChangedUsersSync' });
    assert.deepEqual(await full(), synced(1, 0));
    const root = await admin.groups.create({ name: 'Directory' });
    const local = await admin.groups.createChildGroup(root, { name: 'local' });
    const clubs = await admin.groups.create({ name: 'Clubs' });
    const stale = await admin.groups.createChildGroup(clubs, { name: 'obsolete' });
    const clientId = 'notebook';
    const app = await admin.clients.create({ clientId });
    await admin.components.create(groupDefinition(ref.id));
    await admin.components.create(
      groupDefinition(ref.id, 'IMPORT', {
        'groups.path': ['/Clubs'],
        'drop.non.existing.groups.during.sync': ['true'],
      }),
    );
    await admin.components.create(roleDefinition(ref.id, 'Editors', '(cn=editor)'));
    await admin.components.create(
      roleDefinition(ref.id, 'Publishers', '(cn=publish)', {
        mode: ['IMPORT'],
        'use.realm.roles.mapping': ['false'],
        'client.id': [clientId],
      }),
    );
    assert.deepEqual(await changed(), synced(0, 0));
    const children = await admin.groups.listSubGroups({ parentId: root.id });
    assert.deepEqual(children.map((g) => g.name).sort(), ['local', 'research']);
    const research = children.find((g) => g.name === 'research');
    const [child] = await admin.groups.listSubGroups({ parentId: research.id });
    assert.equal(child.path, '/Directory/research/analysis');
    assert.equal(await admin.groups.findOne(stale), null);
    assert.deepEqual(
      (await admin.groups.listSubGroups({ parentId: clubs.id })).map((g) => g.name),
      ['outdoors'],
    );
    const editor = await admin.roles.findOneByName({ name: 'editor' });
    assert.ok(editor?.id);
    assert.ok((await admin.clients.findRole({ ...app, roleName: 'publish' }))?.id);
    assert.equal(await admin.users.count({}), 2);
    await admin.groups.update(
      { id: child.id },
      { name: child.name, attributes: { description: ['old'], local: ['keep'] } },
    );
    const provider = await admin.components.findOne(ref);
    await admin.components.update(ref, { ...provider, config: { ...provider.config, priority: ['3'] } });
    assert.deepEqual(await changed(), synced(0, 0));
    const refreshed = await admin.groups.findOne({ id: child.id });
    assert.deepEqual(refreshed.attributes.description, ['Data analysts']);
    assert.deepEqual(refreshed.attributes.local, ['keep']);
    await admin.components.create(roleDefinition(ref.id, 'Viewers', '(cn=viewer)'));
    await admin.userStorageProvider.removeImportedUsers(ref);
    assert.deepEqual(await changed(), synced(0, 0));
    assert.equal(await admin.users.count({}), 1);
    await admin.roles.delByName({ name: 'viewer' });
    assert.deepEqual(await full(), synced(1, 0));
    assert.ok((await admin.roles.findOneByName({ name: 'viewer' }))?.id);
    assert.equal((await admin.roles.findOneByName({ name: 'editor' })).id, editor.id);
    assert.equal((await admin.groups.findOne(local)).path, '/Directory/local');
  } finally {
    await admin.realms.del({ realm });
  }
}

async function validationContract(admin, base, service) {
  const realm = 'validation-' + randomUUID();
  const { id: local } = await tenant(admin, realm);
  const ldap = new Client({ url: service.url });
  const dn = 'uid=river,' + service.settings.usersDn;
  const away = 'uid=river,dc=example,dc=org';
  let moved = false;
  const move = async (outside) => {
    await ldap.modifyDN(outside ? dn : away, outside ? away : dn);
    moved = outside;
  };
  try {
    await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
    const { id: parentId } = await admin.realms.findOne({ realm });
    const ref = await admin.components.create({ ...service.provider, parentId });
    const provider = await admin.components.findOne(ref);
    const configure = (changes) =>
      admin.components.update(ref, { ...provider, config: { ...provider.config, ...changes } });
    const find = () => admin.users.find({ username: 'river', exact: true });
    const count = () => admin.users.count({ username: 'river' });
    const token = base + '/realms/' + realm + '/protocol/openid-connect/token';
    const login = async () => {
      const response = await post(token, {
        client_id: 'admin-cli',
        grant_type: 'password',
        username: 'river',
        password: service.password,
        scope: 'openid',
      });
      assert.equal(response.status, 200);
      const { refresh_token } = await response.json();
      assert.ok(refresh_token);
      return refresh_token;
    };
    const refresh = async (refresh_token, description) => {
      const response = await post(token, {
        client_id: 'admin-cli',
        grant_type: 'refresh_token',
        refresh_token,
      });
      assert.equal(response.status, 400);
      const failure = await response.json();
      assert.equal(failure.error, 'invalid_grant');
      assert.equal(failure.error_description, description);
    };
    const [initial] = await find();
    await move(true);
    assert.deepEqual(
      await admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' }),
      synced(1, 0),
    );
    assert.equal(await count(), 1);
    assert.ok(!(await admin.users.findOne({ id: initial.id })));
    assert.equal(await count(), 0);
    await move(false);
    const [restored] = await find();
    assert.notEqual(restored.id, initial.id);
    const original = { id: restored.id };
    await configure({ enabled: ['false'] });
    assert.equal((await admin.users.findOne(original)).enabled, false);
    await configure({ enabled: ['true'], removeInvalidUsersEnabled: ['false'] });
    assert.equal((await admin.users.findOne(original)).enabled, true);
    await configure({ enabled: ['true'] });
    assert.equal((await admin.components.findOne(ref)).config.removeInvalidUsersEnabled[0], 'false');
    const firstGrant = await login();
    await move(true);
    await refresh(firstGrant, 'User disabled');
    const [retained] = await find();
    assert.deepEqual([retained.id, retained.enabled, retained.federationLink], [original.id, false, ref.id]);
    assert.equal((await admin.users.findOne(original)).enabled, false);
    assert.equal(await count(), 1);
    await move(false);
    assert.equal((await admin.users.findOne(original)).enabled, true);
    await configure({ removeInvalidUsersEnabled: ['true'] });
    await move(true);
    assert.deepEqual(await find(), []);
    assert.equal(await count(), 0);
    await move(false);
    const grant = await login();
    await move(true);
    await refresh(grant, 'Session not active');
    assert.equal(await count(), 0);
    await move(false);
    assert.equal((await find()).length, 1);
    await move(true);
    const failed = await post(token, {
      client_id: 'admin-cli',
      grant_type: 'password',
      username: 'river',
      password: service.password,
    });
    assert.equal(failed.status, 400);
    assert.equal((await failed.json()).error, 'invalid_grant');
    assert.equal(await count(), 0);
    assert.equal((await admin.users.findOne({ id: local })).username, 'alice');
  } finally {
    try {
      if (moved) await move(false);
    } finally {
      await ldap.unbind();
      await admin.realms.del({ realm });
    }
  }
}

async function searchContract(admin, fixture) {
  const realm = 'search-' + randomUUID();
  const { id: local } = await tenant(admin, realm);
  try {
    const { id: parentId } = await admin.realms.findOne({ realm });
    const ref = await admin.components.create({ ...fixture.provider, parentId });
    const names = async (query) => (await admin.users.find(query)).map((user) => user.username);
    const clear = async () => {
      await admin.userStorageProvider.removeImportedUsers(ref);
      assert.equal(await admin.users.count({}), 1);
    };
    assert.equal(await admin.users.count({ username: 'river' }), 0);
    assert.deepEqual(await names({ max: 1 }), ['alice']);
    assert.deepEqual(await names({ max: 0 }), []);
    const created = (await admin.users.findOne({ id: local })).createdTimestamp;
    assert.deepEqual(await names({ createdBefore: String(created - 1) }), []);
    assert.deepEqual(await names({ createdAfter: String(created), createdBefore: String(created) }), [
      'alice',
    ]);
    assert.deepEqual(await names({ username: 'iv', exact: true }), []);
    assert.deepEqual(await names({ search: 'ive' }), []);
    assert.deepEqual(await names({ search: '"ri"' }), []);
    assert.deepEqual(await names({ q: 'unknown:river' }), []);
    assert.deepEqual(await names({ enabled: false }), []);
    assert.deepEqual(await names({ emailVerified: false }), []);
    assert.equal(await admin.users.count({}), 1);
    const [river] = await admin.users.find({ first: 1, max: 1 });
    assert.equal(river.username, 'river');
    assert.equal(river.federationLink, ref.id);
    assert.equal(await admin.users.count({}), 2);
    assert.equal(await admin.users.count({ search: 'ri ex' }), 1);
    assert.equal((await admin.users.find({ search: '*IVE*' }))[0].id, river.id);
    assert.deepEqual(await names({ search: '"river"' }), ['river']);
    assert.deepEqual(await names({ search: 'ive' }), []);
    assert.deepEqual(await names({ search: 'r*v*r' }), ['river']);
    assert.deepEqual(await names({ username: 'ive' }), ['river']);
    assert.deepEqual(await names({ search: 'sk', username: 'river' }), ['sky']);
    assert.deepEqual(await names({}), ['alice', 'river', 'sky']);
    await clear();
    assert.deepEqual(await names({ first: 2, max: 1 }), ['sky']);
    assert.equal(await admin.users.count({}), 3);
    await clear();
    assert.deepEqual(await names({ lastName: 'EXAMP', email: 'ky@' }), ['sky']);
    assert.deepEqual(await names({ search: '*ive ex' }), ['river']);
    assert.deepEqual(await names({ search: 'id:' + local }), ['alice']);
    await clear();
    assert.equal(await admin.users.count({ search: 'email:river@example.org' }), 1);
    assert.equal(await admin.users.count({}), 2);
    assert.deepEqual(await names({ search: 'username:sky alice river' }), ['sky', 'alice', 'river']);
    await clear();
    await admin.components.create({
      parentId: ref.id,
      providerType: mapperType,
      providerId: 'user-attribute-ldap-mapper',
      name: 'nickname',
      config: {
        'user.model.attribute': ['nickname'],
        'ldap.attribute': ['givenName'],
        'read.only': ['true'],
      },
    });
    assert.deepEqual(await names({ q: 'nickname:ri' }), []);
    assert.deepEqual(await names({ q: 'nickname:river' }), ['river']);
    assert.deepEqual(await names({ q: 'nickname:river' }), ['river']);
    assert.equal(await admin.users.count({ q: 'nickname:river' }), 1);
    assert.equal(await admin.users.count({}), 2);
    await clear();
    assert.deepEqual(await names({ q: 'firstName:"river Example"' }), ['river']);
    assert.deepEqual(await names({ search: '*' }), ['alice', 'river', 'sky']);
    const synced = await admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
    assert.deepEqual([synced.added, synced.updated, synced.failed], [0, 2, 0]);
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function competingDirectorySync(storage, bootstrapAdmin, service) {
  const opts = { storage, bootstrapAdmin, ldapOrigins: [service.url], ldapSyncIntervalMs: 0 };
  const first = await fixture(null, opts);
  const realm = 'scheduled-' + randomUUID();
  const { admin } = first;
  let second;
  try {
    second = await fixture(null, opts);
    await tenant(admin, realm);
    const { id: parentId } = await admin.realms.findOne({ realm });
    const ref = await admin.components.create({
      ...service.provider,
      parentId,
      config: { ...service.provider.config, fullSyncPeriod: ['1'] },
    });
    const race = () => Promise.all([first.server.runLdapSync(), second.server.runLdapSync()]);
    assert.deepEqual(await race(), [0, 0]);
    second.admin.setConfig({ realmName: realm });
    const concurrent = await Promise.all(
      [first, second].map((app) => app.admin.users.find({ username: 'river', exact: true })),
    );
    assert.equal(concurrent[0].length, 1);
    assert.equal(concurrent[1].length, 1);
    assert.equal(concurrent[0][0].id, concurrent[1][0].id);
    assert.equal(await admin.users.count({}), 2);
    await admin.userStorageProvider.removeImportedUsers(ref);
    const recursive = await admin.components.create(
      roleDefinition(ref.id, 'Nested members', '(cn=research)', {
        'roles.dn': ['ou=teams,dc=example,dc=org'],
        'user.roles.retrieve.strategy': ['LOAD_ROLES_BY_MEMBER_ATTRIBUTE_RECURSIVELY'],
      }),
    );
    await admin.userStorageProvider.mappersSync({
      parentId: ref.id,
      id: recursive.id,
      direction: 'fedToKeycloak',
    });
    const results = await Promise.all(
      [first, second].map((app) => app.admin.roles.findUsersWithRole({ name: 'research' })),
    );
    assert.deepEqual(
      results.map((users) => users.map((u) => u.username)),
      [['river'], ['river']],
    );
    assert.equal(results[0][0].id, results[1][0].id);
    assert.equal(await admin.users.count({}), 2);
    await admin.components.del(recursive);
    await admin.userStorageProvider.removeImportedUsers(ref);
    const scheduledRoot = await admin.groups.create({ name: 'Directory' });
    const groups = await admin.components.create(groupDefinition(ref.id));
    const grants = await admin.components.create(roleDefinition(ref.id, 'Scheduled roles', '(cn=editor)'));
    await delay(1100);
    assert.deepEqual((await race()).sort(), [0, 1]);
    assert.equal(await admin.users.count({}), 3);
    assert.deepEqual(
      (await second.admin.groups.listSubGroups({ parentId: scheduledRoot.id })).map((g) => g.name),
      ['research'],
    );
    assert.ok((await second.admin.roles.findOneByName({ name: 'editor' }))?.id);
    await admin.components.del(groups);
    await admin.components.del(grants);
    assert.equal((await admin.users.find({ username: 'river' }))[0].federationLink, ref.id);
    const shared = await admin.components.create(roleDefinition(ref.id, 'Shared', '(cn=collaborator)'));
    const client_id = 'directory-race';
    await admin.clients.create({ clientId: client_id, publicClient: true, directAccessGrantsEnabled: true });
    const login = async (app, username) => {
      const issuer = app.baseUrl + '/realms/' + realm;
      const response = await post(issuer + '/protocol/openid-connect/token', {
        client_id,
        grant_type: 'password',
        scope: 'openid',
        username,
        password: service.password,
      });
      assert.equal(response.status, 200);
      const keys = createRemoteJWKSet(new URL(issuer + '/protocol/openid-connect/certs'));
      const { payload } = await jwtVerify((await response.json()).access_token, keys, { issuer });
      assert.ok(payload.realm_access.roles.includes('collaborator'));
    };
    await Promise.all([login(first, 'river'), login(second, 'sky')]);
    const [role] = await admin.roles.find({ search: 'collaborator' });
    assert.ok(role?.id);
    for (const name of ['river', 'sky']) {
      const [user] = await admin.users.find({ username: name });
      const assigned = await admin.users.listRealmRoleMappings({ id: user.id });
      assert.deepEqual(
        assigned.filter((r) => r.name === 'collaborator').map((r) => r.id),
        [role.id],
      );
    }
    await admin.components.del(shared);
    const [river] = await admin.users.find({ username: 'river', exact: true });
    const ldap = new Client({ url: service.url });
    const dn = 'uid=river,' + service.settings.usersDn;
    const away = 'uid=river,dc=example,dc=org';
    try {
      await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
      await ldap.modifyDN(dn, away);
      try {
        const results = await Promise.allSettled(
          [first, second].map((app) => app.admin.users.findOne({ id: river.id })),
        );
        for (const result of results) {
          assert.equal(result.status, 'fulfilled');
          assert.ok(!result.value);
        }
        assert.equal(await admin.users.count({ username: 'river' }), 0);
      } finally {
        await ldap.modifyDN(away, dn);
      }
    } finally {
      await ldap.unbind();
    }
    const saved = await admin.components.findOne(ref);
    await admin.components.update(ref, { ...saved, config: { ...saved.config, enabled: ['false'] } });
    await delay(1100);
    assert.deepEqual(await race(), [0, 0]);
    await admin.realms.del({ realm });
    return 'Two servers returned the same user from concurrent searches and nested role member lists, ran one scheduled LDAP import, resolved a common role, confirmed the same missing user and respected provider disablement';
  } finally {
    await second?.server.close();
    await first.server.close();
  }
}

export function groupDefinition(parentId, mode = 'READ_ONLY', overrides = {}) {
  const unit = mode === 'READ_ONLY' ? 'teams' : 'clubs';
  return {
    name: unit,
    providerId: 'group-ldap-mapper',
    parentId,
    providerType: mapperType,
    config: {
      mode: [mode],
      'groups.dn': ['ou=' + unit + ',dc=example,dc=org'],
      'group.name.ldap.attribute': ['cn'],
      'group.object.classes': ['groupOfNames'],
      'membership.ldap.attribute': ['member'],
      'membership.attribute.type': ['DN'],
      'preserve.group.inheritance': [String(mode === 'READ_ONLY')],
      'mapped.group.attributes': ['description'],
      'groups.path': ['/Directory'],
      'user.roles.retrieve.strategy': ['LOAD_GROUPS_BY_MEMBER_ATTRIBUTE'],
      'drop.non.existing.groups.during.sync': ['false'],
      ...overrides,
    },
  };
}

async function groupContract(admin, base, service) {
  const realm = 'membership-' + randomUUID();
  await tenant(admin, realm);
  const ldap = new Client({ url: service.url });
  try {
    const { id: parentId } = await admin.realms.findOne({ realm });
    const root = await admin.groups.create({ name: 'Directory' });
    const local = await admin.groups.create({ name: 'Local' });
    const provider = await admin.components.create({ ...service.provider, parentId });
    const types = await admin.components.listSubComponents({ ...provider, type: mapperType });
    assert.equal(types.find((t) => t.id === 'group-ldap-mapper').metadata.fedToKeycloakSyncSupported, true);
    const live = await admin.components.create(groupDefinition(provider.id));
    const once = await admin.components.create(groupDefinition(provider.id, 'IMPORT'));
    const sync = (ref, direction = 'fedToKeycloak') =>
      admin.userStorageProvider.mappersSync({ parentId: provider.id, id: ref.id, direction });
    const counts = (added, updated) => ({
      added,
      updated,
      removed: 0,
      failed: 0,
      ignored: false,
      status: added + ' imported groups, ' + updated + ' updated groups, 0 removed groups',
    });
    assert.deepEqual(await sync(live), counts(2, 0));
    assert.deepEqual(await sync(live), counts(0, 2));
    assert.deepEqual(await sync(once), counts(1, 0));
    assert.deepEqual(await sync(live, 'keycloakToFed'), {
      ...counts(0, 0),
      status: '0 groups imported to LDAP, 0 groups updated to LDAP, 0 groups removed from LDAP',
    });
    await assert.rejects(sync(live, 'invalid'), (e) => e.response?.status === 400);
    const children = await admin.groups.listSubGroups({ parentId: root.id });
    assert.deepEqual(children.map((x) => x.name).sort(), ['outdoors', 'research']);
    const research = children.find((g) => g.name === 'research');
    const [analysis] = await admin.groups.listSubGroups({ parentId: research.id });
    assert.equal(analysis.path, '/Directory/research/analysis');
    assert.deepEqual((await admin.groups.findOne({ id: analysis.id })).attributes.description, [
      'Data analysts',
    ]);
    await admin.roles.create({ name: 'scientist' });
    const role = await admin.roles.findOneByName({ name: 'scientist' });
    await admin.groups.addRealmRoleMappings({ id: research.id, roles: [role] });
    const users = () => admin.userStorageProvider.sync({ ...provider, action: 'triggerFullSync' });
    assert.equal((await users()).added, 2);
    const [river] = await admin.users.find({ username: 'river', exact: true });
    const membership = async (user) =>
      (await admin.users.listGroups({ id: user.id })).map((g) => g.path).sort();
    const science = async (user) =>
      (await admin.users.listCompositeRealmRoleMappings({ id: user.id })).some((r) => r.name === 'scientist');
    await admin.users.addToGroup({ id: river.id, groupId: local.id });
    assert.deepEqual(await membership(river), ['/Directory/outdoors', analysis.path, '/Local']);
    assert.equal(await science(river), true);
    await assert.rejects(
      admin.users.delFromGroup({ id: river.id, groupId: analysis.id }),
      (e) => e.response?.status === 400,
    );
    const members = async () => (await admin.groups.listMembers({ id: analysis.id })).map((u) => u.username);
    assert.deepEqual(await members(), ['river']);
    await admin.clients.create({
      clientId: 'group-check',
      publicClient: true,
      directAccessGrantsEnabled: true,
    });
    const issuer = base + '/realms/' + realm;
    const keys = createRemoteJWKSet(new URL(issuer + '/protocol/openid-connect/certs'));
    let refresh;
    const checkToken = async (username) => {
      const response = await post(base + '/realms/' + realm + '/protocol/openid-connect/token', {
        client_id: 'group-check',
        ...(username
          ? { grant_type: 'password', username, password: service.password, scope: 'openid' }
          : { grant_type: 'refresh_token', refresh_token: refresh }),
      });
      assert.equal(response.status, 200);
      const body = await response.json();
      refresh = body.refresh_token;
      const { payload } = await jwtVerify(body.access_token, keys, { issuer });
      return payload.realm_access?.roles.includes('scientist') ?? false;
    };
    assert.equal(await checkToken('river'), true);
    await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
    const replace = async (name) => {
      for (const group of ['cn=analysis,ou=teams', 'cn=outdoors,ou=clubs'])
        await ldap.modify(
          group + ',dc=example,dc=org',
          new Change({
            operation: 'replace',
            modification: new Attribute({
              type: 'member',
              values: ['uid=' + name + ',' + service.settings.usersDn],
            }),
          }),
        );
    };
    try {
      await replace('sky');
      const [sky] = await admin.users.find({ username: 'sky', exact: true });
      assert.deepEqual(await membership(river), ['/Directory/outdoors', '/Local']);
      assert.deepEqual(await membership(sky), [analysis.path]);
      assert.equal(await science(river), false);
      assert.equal(await checkToken(), false);
      assert.equal(await checkToken('river'), false);
      assert.equal(await checkToken('sky'), true);
      assert.deepEqual(await members(), ['sky']);
      assert.equal((await users()).updated, 2);
      assert.deepEqual(await membership(sky), [analysis.path]);
      assert.deepEqual(await membership(river), ['/Directory/outdoors', '/Local']);
      await admin.components.del(live);
      assert.deepEqual(await membership(sky), []);
      assert.deepEqual(await membership(river), ['/Directory/outdoors', '/Local']);
      const mirror = await admin.groups.create({ name: 'Mirror' });
      const obsolete = await admin.groups.createChildGroup(mirror, { name: 'obsolete' });
      const prune = await admin.components.create({
        ...groupDefinition(provider.id, 'READ_ONLY', {
          'groups.path': ['/Mirror'],
          'drop.non.existing.groups.during.sync': ['true'],
        }),
        name: 'Mirror teams',
      });
      assert.deepEqual(await sync(prune), {
        ...counts(2, 0),
        removed: 1,
        status: '2 imported groups, 0 updated groups, 1 removed groups',
      });
      assert.equal(await admin.groups.findOne(obsolete), null);
      assert.equal((await admin.groups.findOne(local)).name, 'Local');
      assert.equal((await admin.groups.findOne({ id: analysis.id })).path, analysis.path);
    } finally {
      await replace('river');
    }
  } finally {
    await ldap.unbind();
    await admin.realms.del({ realm });
  }
}

export function roleDefinition(parentId, name, filter, options = {}) {
  return {
    parentId,
    name,
    providerType: mapperType,
    providerId: 'role-ldap-mapper',
    config: {
      'roles.dn': ['ou=grants,dc=example,dc=org'],
      'role.name.ldap.attribute': ['cn'],
      'role.object.classes': ['groupOfNames'],
      'membership.ldap.attribute': ['member'],
      'membership.attribute.type': ['DN'],
      'user.roles.retrieve.strategy': ['LOAD_ROLES_BY_MEMBER_ATTRIBUTE'],
      'use.realm.roles.mapping': ['true'],
      'roles.ldap.filter': [filter],
      mode: ['READ_ONLY'],
      ...options,
    },
  };
}

async function roleContract(admin, base, service) {
  const realm = 'roles-' + randomUUID();
  await tenant(admin, realm);
  const ldap = new Client({ url: service.url });
  try {
    const { id: parentId } = await admin.realms.findOne({ realm });
    const provider = await admin.components.create({ ...service.provider, parentId });
    const types = await admin.components.listSubComponents({ ...provider, type: mapperType });
    assert.equal(
      types.find((t) => t.id === 'role-ldap-mapper').metadata.fedToKeycloakSyncMessage,
      'sync-ldap-roles-to-keycloak',
    );
    const clientId = 'notebook';
    const app = await admin.clients.create({ clientId, publicClient: true, directAccessGrantsEnabled: true });
    const create = (name, filter, config) =>
      admin.components.create(roleDefinition(provider.id, name, filter, config));
    for (const options of [
      { 'use.realm.roles.mapping': ['false'] },
      { 'use.realm.roles.mapping': [] },
      { 'roles.dn': [] },
      { mode: [] },
    ]) {
      await assert.rejects(
        create('Invalid role mapper', '(cn=publish)', options),
        (e) => e.response?.status === 400,
      );
    }
    const realmRoles = await create('Realm grants', '(|(cn=editor)(cn=viewer))');
    const clientRoles = await create('App grants', '(cn=publish)', {
      'use.realm.roles.mapping': ['false'],
      'client.id': [clientId],
    });
    const once = await create('Onboarding', '(cn=orientation)', { mode: ['IMPORT'] });
    const sync = (ref, direction = 'fedToKeycloak') =>
      admin.userStorageProvider.mappersSync({ ...ref, parentId: provider.id, direction });
    const counts = (added, updated) => ({
      added,
      updated,
      ignored: false,
      removed: 0,
      failed: 0,
      status: added + ' imported roles, ' + updated + ' roles already exists in Keycloak',
    });
    await admin.roles.create({ name: 'editor', description: 'Local composite' });
    const role = (name) => admin.roles.findOneByName({ name });
    const editor = await role('editor');
    await admin.roles.create({ name: 'annotate' });
    const annotate = await role('annotate');
    await admin.roles.createComposite({ roleId: editor.id }, [annotate]);
    assert.deepEqual(await sync(realmRoles), counts(1, 1));
    assert.deepEqual(await sync(realmRoles), counts(0, 2));
    assert.equal((await role('editor')).description, 'Local composite');
    assert.deepEqual(await sync(clientRoles), counts(1, 0));
    assert.deepEqual(await sync(once), counts(1, 0));
    assert.deepEqual(await sync(realmRoles, 'keycloakToFed'), {
      ...counts(0, 0),
      status: '0 roles imported to LDAP, 0 roles already existed in LDAP',
    });
    await assert.rejects(sync(clientRoles, 'unknown'), (e) => e.response?.status === 400);
    assert.ok(!(await role('publish')));
    const publish = await admin.clients.findRole({ ...app, roleName: 'publish' });
    const syncUsers = () => admin.userStorageProvider.sync({ ...provider, action: 'triggerFullSync' });
    assert.equal((await syncUsers()).added, 2);
    const find = async (username) => ({ id: (await admin.users.find({ username, exact: true }))[0].id });
    const river = await find('river'),
      sky = await find('sky');
    const named = async (req) => (await req).map((r) => r.name).sort();
    const direct = async (user) =>
      (await named(admin.users.listRealmRoleMappings(user))).filter((n) => !n.startsWith('default-roles-'));
    const perApp = (user) => named(admin.users.listClientRoleMappings({ ...user, clientUniqueId: app.id }));
    assert.deepEqual(await direct(river), ['editor', 'orientation']);
    assert.deepEqual(await direct(sky), ['viewer']);
    assert.deepEqual(await perApp(river), ['publish']);
    assert.deepEqual(await perApp(sky), []);
    assert.ok((await named(admin.users.listCompositeRealmRoleMappings(river))).includes('annotate'));
    assert.ok(!(await named(admin.users.listAvailableRealmRoleMappings(river))).includes('editor'));
    const all = await admin.users.listRoleMappings(river);
    assert.ok(all.realmMappings.some((r) => r.name === 'editor'));
    assert.deepEqual(
      all.clientMappings[clientId].mappings.map((r) => r.name),
      ['publish'],
    );
    const realmMembers = async () =>
      (await admin.roles.findUsersWithRole({ name: 'editor' })).map((u) => u.username).sort();
    const appMembers = async () =>
      (await admin.clients.findUsersWithRole({ ...app, roleName: 'publish' })).map((u) => u.username).sort();
    assert.deepEqual(await realmMembers(), ['river']);
    assert.deepEqual(await appMembers(), ['river']);
    await assert.rejects(
      admin.users.delRealmRoleMappings({ ...river, roles: [editor] }),
      (e) => e.response?.status === 400,
    );
    await assert.rejects(
      admin.users.delClientRoleMappings({ ...river, clientUniqueId: app.id, roles: [publish] }),
      (e) => e.response?.status === 400,
    );
    await admin.roles.create({ name: 'local' });
    const local = await role('local');
    await admin.users.addRealmRoleMappings({ ...river, roles: [local] });
    const issuer = base + '/realms/' + realm,
      root = issuer + '/protocol/openid-connect/';
    const keys = createRemoteJWKSet(new URL(root + 'certs'));
    let refresh;
    const grants = async (username, requester = clientId) => {
      const response = await post(root + 'token', {
        client_id: requester,
        ...(username
          ? { grant_type: 'password', username, password: service.password, scope: 'openid' }
          : { grant_type: 'refresh_token', refresh_token: refresh }),
      });
      assert.equal(response.status, 200);
      const body = await response.json();
      refresh = body.refresh_token;
      const { payload } = await jwtVerify(body.access_token, keys, { issuer });
      return {
        realm: payload.realm_access.roles
          .filter((n) => ['annotate', 'editor', 'viewer', 'orientation', 'local', 'publish'].includes(n))
          .sort(),
        client: payload.resource_access?.[clientId]?.roles ?? [],
      };
    };
    const limited = await admin.clients.create({
      clientId: 'limited',
      publicClient: true,
      directAccessGrantsEnabled: true,
      fullScopeAllowed: false,
    });
    await admin.clients.addRealmScopeMappings(limited, [annotate]);
    assert.deepEqual(await grants('river', 'limited'), { realm: ['annotate'], client: [] });
    await admin.clients.addClientScopeMappings({ ...limited, client: app.id }, [publish]);
    assert.deepEqual(await grants('river', 'limited'), { realm: ['annotate'], client: ['publish'] });
    assert.deepEqual(await grants('river'), {
      realm: ['annotate', 'editor', 'local', 'orientation'],
      client: ['publish'],
    });
    await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
    const move = async (name) => {
      for (const cn of ['editor', 'publish', 'orientation'])
        await ldap.modify(
          'cn=' + cn + ',ou=grants,dc=example,dc=org',
          new Change({
            operation: 'replace',
            modification: new Attribute({
              type: 'member',
              values: ['uid=' + name + ',' + service.settings.usersDn],
            }),
          }),
        );
    };
    try {
      await move('sky');
      assert.deepEqual(await grants(), { realm: ['local', 'orientation'], client: [] });
      assert.deepEqual(await grants('sky'), { realm: ['annotate', 'editor', 'viewer'], client: ['publish'] });
      assert.deepEqual(await realmMembers(), ['sky']);
      assert.deepEqual(await appMembers(), ['sky']);
      assert.equal((await syncUsers()).updated, 2);
      assert.deepEqual(await direct(river), ['local', 'orientation']);
      assert.deepEqual(await direct(sky), ['editor', 'viewer']);
      await admin.users.delRealmRoleMappings({ ...river, roles: [await role('orientation')] });
      assert.deepEqual(await direct(river), ['local']);
      await admin.components.del(realmRoles);
      assert.deepEqual(await direct(sky), []);
      assert.deepEqual(await perApp(sky), ['publish']);
      const fixed = (kind, name, target) =>
        admin.components.create({
          providerType: mapperType,
          parentId: provider.id,
          providerId: 'hardcoded-ldap-' + kind + '-mapper',
          name,
          config: { [kind]: [target] },
        });
      const rejected = (e) => e.response?.status === 400;
      await assert.rejects(fixed('role', 'missing role', 'unknown'), rejected);
      await assert.rejects(fixed('group', 'missing group', '/absent'), rejected);
      await admin.roles.create({ name: 'staff' });
      const staff = await role('staff');
      const team = await admin.groups.create({ name: 'Employees' });
      const branch = await admin.groups.createChildGroup(team, { name: 'Office' });
      await admin.groups.addRealmRoleMappings({ ...team, roles: [annotate] });
      await admin.clients.createRole({ ...app, name: 'common' });
      const common = await admin.clients.findRole({ ...app, roleName: 'common' });
      const fixedRealm = await fixed('role', 'All staff', 'staff');
      const fixedClient = await fixed('role', 'All writers', clientId + '.common');
      const fixedGroup = await fixed('group', 'Office assignment', '/Employees/Office');
      assert.deepEqual(await direct(sky), ['staff']);
      assert.deepEqual(await perApp(sky), ['common', 'publish']);
      assert.deepEqual(
        (await admin.users.listGroups(sky)).map((g) => g.path),
        ['/Employees/Office'],
      );
      assert.ok((await named(admin.users.listCompositeRealmRoleMappings(sky))).includes('annotate'));
      const [localUser] = await admin.users.find({ username: 'alice', exact: true });
      assert.ok(!(await direct({ id: localUser.id })).includes('staff'));
      await assert.rejects(admin.users.delRealmRoleMappings({ ...sky, roles: [staff] }), rejected);
      await assert.rejects(
        admin.users.delClientRoleMappings({ ...sky, clientUniqueId: app.id, roles: [common] }),
        rejected,
      );
      await assert.rejects(admin.users.delFromGroup({ ...sky, groupId: branch.id }), rejected);
      for (const m of [fixedRealm, fixedGroup, fixedClient]) await admin.components.del(m);
      assert.deepEqual(await direct(sky), []);
      assert.deepEqual(await perApp(sky), ['publish']);
      assert.deepEqual(await admin.users.listGroups(sky), []);
      await admin.clients.del(app);
      assert.deepEqual(await sync(clientRoles), counts(0, 0));
      assert.deepEqual(await direct(sky), []);
    } finally {
      await move('river');
    }
  } finally {
    await ldap.unbind();
    await admin.realms.del({ realm });
  }
}

async function attributeContract(admin, base, service) {
  const realm = 'attributes-' + randomUUID();
  await tenant(admin, realm);
  const ldap = new Client({ url: service.url });
  let dn = 'uid=fern,' + service.settings.usersDn;
  let added = false;
  try {
    await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
    await ldap.add(dn, {
      objectClass: 'inetOrgPerson',
      uid: 'fern',
      cn: 'Fern',
      sn: 'Hill',
      mail: 'fern@example.org',
      description: ['Green'],
      userPassword: service.password,
    });
    added = true;
    const change = (type, ...values) =>
      ldap.modify(dn, new Change({ operation: 'replace', modification: new Attribute({ type, values }) }));
    const { id: parentId } = await admin.realms.findOne({ realm });
    const ref = await admin.components.create({ ...service.provider, parentId });
    await admin.users.updateProfile({
      ...(await admin.users.getProfile()),
      unmanagedAttributePolicy: 'ENABLED',
    });
    await admin.components.create({
      parentId: ref.id,
      providerType: mapperType,
      providerId: 'user-attribute-ldap-mapper',
      name: 'colors',
      config: {
        'user.model.attribute': ['colors'],
        'ldap.attribute': ['description'],
        'read.only': ['true'],
        'always.read.value.from.ldap': ['true'],
        'attribute.default.value': ['Fallback'],
      },
    });
    const setLive = async (key, live) => {
      const all = await admin.components.find({ parent: ref.id, type: mapperType });
      const mapper = all.find((m) => m.config['user.model.attribute']?.[0] === key);
      await admin.components.update(
        { id: mapper.id },
        { ...mapper, config: { ...mapper.config, 'always.read.value.from.ldap': [String(live)] } },
      );
    };
    const client_id = 'live-profile';
    const app = await admin.clients.create({
      clientId: client_id,
      publicClient: true,
      directAccessGrantsEnabled: true,
      protocolMappers: [
        {
          name: 'colors',
          protocol: 'openid-connect',
          protocolMapper: 'oidc-usermodel-attribute-mapper',
          config: {
            'user.attribute': 'colors',
            'claim.name': 'colors',
            'jsonType.label': 'String',
            multivalued: 'true',
            'access.token.claim': 'true',
            'id.token.claim': 'true',
            'userinfo.token.claim': 'true',
          },
        },
      ],
    });
    const issuer = base + '/realms/' + realm;
    const root = issuer + '/protocol/openid-connect/';
    const keys = createRemoteJWKSet(new URL(root + 'certs'));
    const claims = async (token) => (await jwtVerify(token, keys, { issuer })).payload;
    const grant = async (refresh_token) => {
      const response = await post(root + 'token', {
        client_id,
        ...(refresh_token
          ? { grant_type: 'refresh_token', refresh_token }
          : {
              grant_type: 'password',
              username: 'fern',
              password: service.password,
              scope: 'openid profile email',
            }),
      });
      assert.equal(response.status, 200);
      return response.json();
    };
    const first = await grant();
    const { sub: id } = await claims(first.access_token);
    const get = () => admin.users.findOne({ id });
    const fields = (user) => [user.firstName, user.lastName, user.email];
    const original = ['Fern', 'Hill', 'fern@example.org'];
    const fresh = ['Fern West', 'West', 'fern@example.org'];
    assert.deepEqual(fields(await get()), original);
    await change('cn', 'Fern West');
    await change('sn', 'West');
    await change('mail', 'fern-west@example.org');
    await change('description', 'Amber', 'Blue');
    const current = await get();
    assert.deepEqual(fields(current), fresh);
    assert.deepEqual(current.attributes.colors.slice().sort(), ['Amber', 'Blue']);
    await admin.users.update({ id }, current);
    await assert.rejects(
      admin.users.update({ id }, { lastName: 'Local edit' }),
      (e) => e.response?.status === 400,
    );
    const updateProfile = await fetch(issuer + '/account/', {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + first.access_token,
        accept: 'application/json',
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        username: 'fern',
        firstName: current.firstName,
        lastName: current.lastName,
        email: current.email,
        attributes: { colors: current.attributes.colors, city: ['South'] },
      }),
    });
    assert.equal(updateProfile.status, 204);
    assert.deepEqual((await get()).attributes.city, ['South']);
    assert.deepEqual(fields((await admin.users.find({ username: 'fern', exact: true }))[0]), fresh);
    const read = async (url, token = first.access_token) => {
      const res = await fetch(url, {
        headers: { accept: 'application/json', authorization: 'Bearer ' + token },
      });
      assert.equal(res.status, 200);
      return res.json();
    };
    const checkClaims = (payload) => {
      assert.deepEqual([payload.given_name, payload.family_name, payload.email], fresh);
      assert.deepEqual(payload.colors.slice().sort(), ['Amber', 'Blue']);
    };
    assert.deepEqual(fields(await read(issuer + '/account/')), fresh);
    checkClaims(await read(root + 'userinfo'));
    checkClaims(
      await read(
        base +
          '/admin/realms/' +
          realm +
          '/clients/' +
          app.id +
          '/evaluate-scopes/generate-example-access-token?userId=' +
          id,
        await admin.getAccessToken(),
      ),
    );
    const refreshed = await grant(first.refresh_token);
    checkClaims(await claims(refreshed.access_token));
    checkClaims(await claims(refreshed.id_token));
    checkClaims(await claims((await grant()).access_token));
    assert.equal((await claims(first.access_token)).given_name, 'Fern');
    await setLive('email', true);
    assert.equal((await get()).email, 'fern-west@example.org');
    assert.equal((await read(root + 'userinfo')).email, 'fern-west@example.org');
    await setLive('email', false);
    await setLive('firstName', false);
    await setLive('colors', false);
    assert.deepEqual(fields(await get()), ['Fern', 'West', 'fern@example.org']);
    assert.deepEqual((await get()).attributes.colors, ['Green']);
    assert.equal((await claims((await grant()).access_token)).given_name, 'Fern');
    await setLive('colors', true);
    await change('description');
    assert.equal((await get()).attributes.colors, undefined);
    assert.equal((await read(root + 'userinfo')).colors, undefined);
    await setLive('colors', false);
    assert.deepEqual((await get()).attributes.colors, ['Green']);
    await admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
    assert.equal((await get()).firstName, 'Fern West');
    assert.equal((await get()).email, 'fern-west@example.org');
    assert.equal((await get()).attributes.colors, undefined);
    const nextDn = 'uid=grove,' + service.settings.usersDn;
    await ldap.modifyDN(dn, nextDn);
    dn = nextDn;
    const moved = await get();
    assert.equal(moved.attributes.LDAP_ENTRY_DN[0], dn);
    assert.equal(moved.username, 'fern');
    await setLive('username', true);
    assert.equal((await get()).username, 'grove');
  } finally {
    try {
      if (added) await ldap.del(dn);
    } finally {
      await ldap.unbind();
      await admin.realms.del({ realm });
    }
  }
}

async function nameContract(admin, base, service) {
  const realm = 'names-' + randomUUID();
  await tenant(admin, realm);
  const ldap = new Client({ url: service.url });
  const full = 'full-name-ldap-mapper';
  const fixed = 'hardcoded-attribute-mapper';
  const dn = (uid) => 'uid=' + uid + ',' + service.settings.usersDn;
  const change = (uid, ...values) =>
    ldap.modify(
      dn(uid),
      new Change({ operation: 'replace', modification: new Attribute({ type: 'displayName', values }) }),
    );
  try {
    await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
    const { id: parentId } = await admin.realms.findOne({ realm });
    await admin.users.updateProfile({
      ...(await admin.users.getProfile()),
      unmanagedAttributePolicy: 'ENABLED',
    });
    const ref = await admin.components.create({
      ...service.provider,
      parentId,
      config: { ...service.provider.config, rdnLDAPAttribute: ['cn'] },
    });
    const types = await admin.components.listSubComponents({ ...ref, type: mapperType });
    assert.deepEqual(
      types.find((t) => t.id === full).properties.map((f) => [f.name, f.defaultValue]),
      [
        ['ldap.full.name.attribute', 'cn'],
        ['read.only', 'true'],
        ['write.only', 'false'],
      ],
    );
    assert.deepEqual(
      types.find((t) => t.id === fixed).properties.map((f) => [f.name, f.type, f.required]),
      [
        ['user.model.attribute', 'UserProfileAttributeList', true],
        ['attribute.value', 'String', true],
      ],
    );
    const mappers = await admin.components.find({ parent: ref.id, type: mapperType });
    const composite = mappers.find((m) => m.providerId === full);
    assert.deepEqual(composite.config['ldap.full.name.attribute'], ['cn']);
    const names = (user) => [user.firstName, user.lastName];
    const [original] = await admin.users.find({ username: 'river', exact: true });
    assert.deepEqual(names(original), ['river', 'Example']);
    await admin.userStorageProvider.removeImportedUsers(ref);
    await admin.components.del({ id: mappers.find((m) => m.name === 'last name').id });
    await admin.components.update(
      { id: composite.id },
      { ...composite, config: { ...composite.config, 'ldap.full.name.attribute': ['displayName'] } },
    );
    const constant = (name, value) =>
      admin.components.create({
        parentId: ref.id,
        name,
        providerId: fixed,
        providerType: mapperType,
        config: { 'user.model.attribute': [name], 'attribute.value': [value] },
      });
    const set = async (target, v) => {
      const m = await admin.components.findOne(target);
      await admin.components.update(target, { ...m, config: { ...m.config, 'attribute.value': [v] } });
    };
    const department = await constant('department', 'Ocean');
    const verified = await constant('emailVerified', 'true');
    const state = await constant('enabled', 'false');
    await change('river', 'River Middle Hill');
    await change('sky', 'Mononym');
    assert.deepEqual(await admin.users.find({ q: 'department:Ocean' }), []);
    assert.deepEqual(await admin.users.find({ lastName: 'Hill', exact: true }), []);
    await assert.rejects(admin.users.find({ firstName: 'Middle' }), (e) => e.response?.status === 400);
    const [river] = await admin.users.find({ firstName: 'River Middle', lastName: 'Hill', exact: true });
    assert.equal(river.username, 'river');
    const [sky] = await admin.users.find({ lastName: 'Mononym', exact: true });
    assert.deepEqual(names(sky), [undefined, 'Mononym']);
    const id = river.id;
    const get = () => admin.users.findOne({ id });
    const sync = () => admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
    const current = await get();
    assert.deepEqual(names(current), ['River Middle', 'Hill']);
    assert.deepEqual(current.attributes.department, ['Ocean']);
    assert.equal(current.emailVerified, true);
    assert.equal(current.enabled, false);
    const client_id = 'names';
    await admin.clients.create({
      clientId: client_id,
      redirectUris: ['https://portal.example.org/callback'],
      publicClient: true,
      directAccessGrantsEnabled: true,
      protocolMappers: [
        {
          name: 'department',
          protocol: 'openid-connect',
          protocolMapper: 'oidc-usermodel-attribute-mapper',
          config: {
            'user.attribute': 'department',
            'claim.name': 'department',
            'jsonType.label': 'String',
            'id.token.claim': 'true',
            'access.token.claim': 'true',
            'userinfo.token.claim': 'true',
          },
        },
      ],
    });
    const saml = await admin.clients.create({
      clientId: 'urn:directory:attributes',
      protocol: 'saml',
      redirectUris: ['https://portal.example.org/acs'],
      attributes: { 'saml.client.signature': 'false' },
      protocolMappers: [
        {
          name: 'Department',
          protocol: 'saml',
          protocolMapper: 'saml-user-attribute-mapper',
          config: { 'user.attribute': 'department', 'attribute.name': 'department' },
        },
      ],
    });
    const assertDepartment = async (expected) => {
      const preview = await fetch(
        base +
          '/admin/realms/' +
          realm +
          '/clients/' +
          saml.id +
          '/evaluate-scopes/generate-example-saml-response?userId=' +
          id,
        { headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
      );
      assert.equal(preview.status, 200);
      assert.deepEqual(readAssertion(await preview.json()).values('department'), [expected]);
    };
    const issuer = base + '/realms/' + realm;
    const root = issuer + '/protocol/openid-connect/';
    const keys = createRemoteJWKSet(new URL(root + 'certs'));
    const claims = async (token) => (await jwtVerify(token, keys, { issuer })).payload;
    const grant = (refresh_token) =>
      post(root + 'token', {
        client_id,
        ...(refresh_token
          ? { grant_type: 'refresh_token', refresh_token }
          : {
              grant_type: 'password',
              username: 'river',
              password: service.password,
              scope: 'openid profile email',
            }),
      });
    assert.equal((await grant()).status, 400);
    await set(state, 'true');
    assert.equal((await get()).enabled, true);
    const response = await grant();
    assert.equal(response.status, 200);
    const first = await response.json();
    assert.equal((await claims(first.access_token)).department, 'Ocean');
    await assertDepartment('Ocean');
    await set(department, 'Plains');
    await set(verified, 'false');
    await change('river', 'River North West');
    const changed = await get();
    assert.deepEqual(names(changed), ['River Middle', 'Hill']);
    assert.equal(changed.emailVerified, false);
    assert.deepEqual(changed.attributes.department, ['Ocean']);
    await assertDepartment('Plains');
    await admin.users.update({ id }, { attributes: { department: ['Local'] } });
    assert.deepEqual((await get()).attributes.department, ['Ocean']);
    await assert.rejects(
      admin.users.update({ id }, { lastName: 'Other' }),
      (e) => e.response?.status === 400,
    );
    const check = (data) =>
      assert.deepEqual(
        [data.given_name, data.family_name, data.department, data.email_verified],
        ['River Middle', 'Hill', 'Plains', false],
      );
    const redirect_uri = 'https://portal.example.org/callback';
    const code_verifier = randomPKCECodeVerifier();
    const page = await fetch(
      root +
        'auth?' +
        new URLSearchParams({
          client_id,
          redirect_uri,
          response_type: 'code',
          scope: 'openid profile email',
          code_challenge_method: 'S256',
          code_challenge: await calculatePKCECodeChallenge(code_verifier),
        }),
      { redirect: 'manual' },
    );
    const result = await submit(page, { username: 'river', password: service.password });
    assert.ok(result.headers.has('location'), 'Expected a browser redirect, got ' + result.status);
    const code = new URL(result.headers.get('location')).searchParams.get('code');
    assert.ok(code);
    const exchange = await post(root + 'token', {
      client_id,
      redirect_uri,
      code_verifier,
      code,
      grant_type: 'authorization_code',
    });
    assert.equal(exchange.status, 200);
    check(await claims((await exchange.json()).id_token));
    const info = await fetch(root + 'userinfo', {
      headers: { authorization: 'Bearer ' + first.access_token },
    });
    assert.equal(info.status, 200);
    check(await info.json());
    const refresh = await grant(first.refresh_token);
    assert.equal(refresh.status, 200);
    const second = await refresh.json();
    check(await claims(second.access_token));
    check(await claims(second.id_token));
    assert.equal((await sync()).failed, 0);
    const imported = await get();
    assert.deepEqual(names(imported), ['River North', 'West']);
    assert.deepEqual(imported.attributes.department, ['Plains']);
    await assertDepartment('Plains');
    await change('river', 'One');
    await sync();
    assert.deepEqual(names(await get()), ['River North', 'One']);
    await change('river');
    await sync();
    assert.deepEqual(names(await get()), ['River North', 'One']);
    await set(state, 'false');
    assert.equal((await grant(second.refresh_token)).status, 400);
    await admin.components.del(state);
    assert.equal((await get()).enabled, true);
    await admin.components.del(department);
    assert.deepEqual((await get()).attributes.department, ['Plains']);
  } finally {
    try {
      await change('river');
      await change('sky');
    } finally {
      await ldap.unbind();
      await admin.realms.del({ realm });
    }
  }
}

async function unsyncedContract(admin, base, service) {
  const realm = 'unsynced-' + randomUUID();
  await tenant(admin, realm);
  const ldap = new Client({ url: service.url });
  const dn = 'uid=sage,' + service.settings.usersDn;
  let added = false;
  try {
    await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
    await ldap.add(dn, {
      objectClass: 'inetOrgPerson',
      uid: 'sage',
      cn: 'Sage',
      sn: 'Hill',
      mail: 'sage@example.org',
      description: 'Research',
      userPassword: service.password,
    });
    added = true;
    await admin.realms.update({ realm }, { editUsernameAllowed: true });
    await admin.users.updateProfile({
      ...(await admin.users.getProfile()),
      unmanagedAttributePolicy: 'ENABLED',
    });
    const { id: parentId } = await admin.realms.findOne({ realm });
    const ref = await admin.components.create({
      ...service.provider,
      parentId,
      config: { ...service.provider.config, editMode: ['UNSYNCED'] },
    });
    const provider = await admin.components.findOne(ref);
    assert.deepEqual(provider.config.editMode, ['UNSYNCED']);
    const mappers = (await admin.components.find({ parent: ref.id, type: mapperType })).filter(
      (m) => m.providerId === 'user-attribute-ldap-mapper',
    );
    assert.equal(mappers.length, 6);
    for (const mapper of mappers) {
      assert.deepEqual(mapper.config['always.read.value.from.ldap'], ['false']);
      assert.deepEqual(mapper.config['read.only'], ['true']);
    }
    await admin.components.create({
      parentId: ref.id,
      providerType: mapperType,
      providerId: 'user-attribute-ldap-mapper',
      name: 'department',
      config: {
        'user.model.attribute': ['department'],
        'ldap.attribute': ['description'],
        'read.only': ['true'],
        'always.read.value.from.ldap': ['false'],
      },
    });
    const client_id = 'local-changes';
    const redirect_uri = 'https://portal.example.org/local';
    await admin.clients.create({
      clientId: client_id,
      publicClient: true,
      directAccessGrantsEnabled: true,
      redirectUris: [redirect_uri],
    });
    const issuer = base + '/realms/' + realm;
    const root = issuer + '/protocol/openid-connect/';
    const keys = createRemoteJWKSet(new URL(root + 'certs'));
    const claims = async (raw) => (await jwtVerify(raw, keys, { issuer })).payload;
    const login = (username = 'sage', password = service.password) =>
      post(root + 'token', {
        grant_type: 'password',
        client_id,
        username,
        password,
        scope: 'openid profile email',
      });
    const signIn = async (...args) => {
      const response = await login(...args);
      assert.equal(response.status, 200);
      return response.json();
    };
    const first = await signIn();
    const { sub: id } = await claims(first.access_token);
    const get = () => admin.users.findOne({ id });
    const update = (body) => admin.users.update({ id }, body);
    const reset = (value) =>
      admin.users.resetPassword({ id, credential: { type: 'password', value, temporary: false } });
    const credentials = () => admin.users.getCredentials({ id });
    const sync = async () => {
      const result = await admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
      assert.equal(result.failed, 0);
      assert.equal((await get()).id, id);
    };
    const account = async (token, path = '', body) => {
      const res = await fetch(issuer + '/account/' + path, {
        headers: {
          authorization: 'Bearer ' + token,
          accept: 'application/json',
          'content-type': 'application/json',
        },
        ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}),
      });
      assert.equal(res.status, body ? 204 : 200);
      if (!body) return res.json();
    };
    const passwordInfo = async (token, count) => {
      const password = (await account(token, 'credentials')).find((c) => c.type === 'password');
      assert.equal(password.updateAction, 'UPDATE_PASSWORD');
      assert.equal(password.userCredentialMetadatas.length, count);
      for (const { credential } of password.userCredentialMetadatas)
        assert.equal(credential.federationLink, undefined);
    };
    await passwordInfo(first.access_token, 1);
    assert.equal((await credentials())[0].federationLink, ref.id);
    const initial = await get();
    const profile = (u) => [
      u.username,
      u.firstName,
      u.lastName,
      u.email,
      u.attributes?.department?.[0],
      u.attributes?.city?.[0],
    ];
    assert.deepEqual(profile(initial), ['sage', 'Sage', 'Hill', 'sage@example.org', 'Research', undefined]);
    await update({
      username: 'sage-local',
      firstName: 'Local',
      lastName: 'West',
      email: 'sage-local@example.org',
      attributes: { department: ['Operations'], city: ['South'] },
    });
    const edited = ['sage-local', 'Local', 'West', 'sage-local@example.org', 'Operations', 'South'];
    assert.deepEqual(profile(await get()), edited);
    const byEmail = await signIn('sage-local@example.org');
    const localClaims = await claims(byEmail.id_token);
    assert.deepEqual(
      [localClaims.preferred_username, localClaims.given_name, localClaims.family_name, localClaims.email],
      edited.slice(0, 4),
    );
    const byName = await signIn('sage-local');
    assert.equal((await account(byName.access_token)).attributes?.department, undefined);
    await account(byName.access_token, '', {
      username: 'sage-local',
      firstName: 'Personal',
      lastName: 'West',
      email: 'sage-local@example.org',
      attributes: { department: ['Support'], city: ['South'] },
    });
    assert.deepEqual(profile(await get()), [
      'sage-local',
      'Personal',
      'West',
      'sage-local@example.org',
      'Operations',
      'South',
    ]);
    const profileConfig = await admin.users.getProfile();
    await admin.users.updateProfile({
      ...profileConfig,
      attributes: [
        ...profileConfig.attributes,
        { name: 'department', permissions: { view: ['user', 'admin'], edit: ['user', 'admin'] } },
      ],
    });
    const visible = await account(byName.access_token);
    assert.deepEqual(visible.attributes.department, ['Operations']);
    await account(byName.access_token, '', {
      username: visible.username,
      firstName: visible.firstName,
      lastName: visible.lastName,
      email: visible.email,
      attributes: { department: ['Support'], city: ['South'] },
    });
    assert.deepEqual((await get()).attributes.department, ['Support']);
    const directory = async () => {
      const {
        searchEntries: [row],
      } = await ldap.search(dn, { scope: 'base', attributes: ['uid', 'cn', 'sn', 'mail', 'description'] });
      return [row.uid, row.cn, row.sn, row.mail, row.description];
    };
    assert.deepEqual(await directory(), ['sage', 'Sage', 'Hill', 'sage@example.org', 'Research']);
    await ldap.modify(
      dn,
      new Change({
        operation: 'replace',
        modification: new Attribute({ type: 'cn', values: ['Sage North'] }),
      }),
    );
    assert.equal((await get()).firstName, 'Personal');
    await sync();
    const synchronized = ['sage', 'Sage North', 'Hill', 'sage@example.org', 'Research', 'South'];
    assert.deepEqual(profile(await get()), synchronized);
    await update({ email: 'sage-2@example.org', firstName: 'Other' });
    assert.equal((await claims((await signIn('sage-2@example.org')).access_token)).sub, id);
    assert.equal((await claims((await signIn('sage@example.org')).access_token)).sub, id);
    assert.deepEqual(profile(await get()), synchronized);
    const local = randomUUID();
    await reset(local);
    const records = await credentials();
    assert.deepEqual(
      records.map((c) => [c.type, !!c.id, c.federationLink]),
      [
        ['password', true, undefined],
        ['password', false, ref.id],
      ],
    );
    assert.deepEqual(await admin.users.getUserStorageCredentialTypes({ id }), ['password']);
    await passwordInfo((await signIn('sage', local)).access_token, 2);
    assert.equal((await login()).status, 400);
    await sync();
    assert.equal((await claims((await signIn('sage', local)).access_token)).sub, id);
    const mode = (editMode) =>
      admin.components.update(ref, { ...provider, config: { ...provider.config, editMode: [editMode] } });
    await mode('READ_ONLY');
    await assert.rejects(reset(randomUUID()), (e) => e.response?.status === 400);
    await signIn('sage', local);
    await mode('UNSYNCED');
    await admin.users.deleteCredential({ id, credentialId: records[0].id });
    assert.equal((await credentials()).length, 1);
    await signIn();
    const code_verifier = randomPKCECodeVerifier();
    const page = await fetch(
      root +
        'auth?' +
        new URLSearchParams({
          client_id,
          redirect_uri,
          response_type: 'code',
          scope: 'openid',
          kc_action: 'UPDATE_PASSWORD',
          code_challenge_method: 'S256',
          code_challenge: await calculatePKCECodeChallenge(code_verifier),
        }),
      { redirect: 'manual' },
    );
    const result = await submit(page, { username: 'sage', password: service.password });
    let form = result;
    let prior = cookie(page);
    if (result.status === 302) {
      const next = new URL(result.headers.get('location'));
      assert.equal(next.origin + next.pathname, issuer + '/login-actions/required-action');
      prior = [cookie(result), prior].filter(Boolean).join('; ');
      form = await fetch(next, { headers: { cookie: prior }, redirect: 'manual' });
    }
    assert.equal(form.status, 200);
    assert.ok((await form.clone().text()).includes('password-new'));
    const replacement = randomUUID();
    const finish = await submit(
      form,
      { 'password-new': replacement, 'password-confirm': replacement },
      prior,
    );
    assert.ok(
      finish.headers.has('location'),
      'Expected redirect after updating a local password, got ' + finish.status,
    );
    const code = new URL(finish.headers.get('location')).searchParams.get('code');
    assert.ok(code);
    const exchanged = await post(root + 'token', {
      grant_type: 'authorization_code',
      client_id,
      redirect_uri,
      code,
      code_verifier,
    });
    assert.equal(exchanged.status, 200);
    assert.equal((await claims((await exchanged.json()).id_token)).sub, id);
    await signIn('sage', replacement);
    await admin.userStorageProvider.unlinkUsers(ref);
    assert.equal((await get()).federationLink, undefined);
    assert.deepEqual(await admin.users.getUserStorageCredentialTypes({ id }), []);
    assert.deepEqual(
      (await credentials()).map((c) => [c.type, !!c.id]),
      [['password', true]],
    );
    assert.equal((await claims((await signIn('sage', replacement)).access_token)).sub, id);
    assert.deepEqual(await directory(), ['sage', 'Sage North', 'Hill', 'sage@example.org', 'Research']);
  } finally {
    try {
      if (added) await ldap.del(dn);
    } finally {
      await ldap.unbind();
      await admin.realms.del({ realm });
    }
  }
}

async function binaryContract(admin, base, service) {
  const usersDn = 'ou=identities,dc=example,dc=org';
  const ldap = new Client({ url: service.url });
  const change = (type, ...values) =>
    ldap.modify(
      'uid=iris,' + usersDn,
      new Change({ operation: 'replace', modification: new Attribute({ type, values }) }),
    );
  const raw = 'ABEiM0RVZneImaq7zN3u/w==';
  try {
    await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
    for (const [vendor, identifier, expected] of [
      ['ad', 'objectGUID', '33221100-5544-7766-8899-aabbccddeeff'],
      ['edirectory', 'guid', '00112233-4455-6677-8899-aabbccddeeff'],
      ['other', 'objectGUID', raw],
    ]) {
      const realm = 'binary-' + randomUUID();
      await tenant(admin, realm);
      try {
        const { id: parentId } = await admin.realms.findOne({ realm });
        const config = { ...service.provider.config, usersDn: [usersDn], vendor: [vendor] };
        delete config.uuidLDAPAttribute;
        const ref = await admin.components.create({ ...service.provider, parentId, config });
        const mappers = await admin.components.find({ parent: ref.id, type: mapperType });
        if (vendor === 'ad') {
          assert.equal(
            mappers.find((m) => m.name === 'creation date').config['ldap.attribute'][0],
            'whenCreated',
          );
          assert.equal(
            mappers.find((m) => m.name === 'modify date').config['ldap.attribute'][0],
            'whenChanged',
          );
          assert.deepEqual(
            mappers.find((m) => m.providerId === 'msad-user-account-control-mapper').config[
              'always.read.enabled.value.from.ldap'
            ],
            ['true'],
          );
        }
        const providerId = 'user-attribute-ldap-mapper';
        const types = await admin.components.listSubComponents({ ...ref, type: mapperType });
        const props = types.find((t) => t.id === providerId).properties;
        assert.deepEqual(props.find((f) => f.name === 'binary.attribute.decoder').options, [
          'auto',
          'base64',
          'uuid',
        ]);
        await admin.users.updateProfile({
          ...(await admin.users.getProfile()),
          unmanagedAttributePolicy: 'ENABLED',
        });
        const add = (name, attribute, decoder, live = true) =>
          admin.components.create({
            parentId: ref.id,
            providerId,
            providerType: mapperType,
            name,
            config: {
              'user.model.attribute': [name],
              'ldap.attribute': [attribute],
              'is.binary.attribute': ['true'],
              'always.read.value.from.ldap': [String(live)],
              'read.only': ['true'],
              ...(decoder ? { 'binary.attribute.decoder': [decoder] } : {}),
            },
          });
        await assert.rejects(add('offline', 'jpegPhoto', 'auto', false), (e) => e.response?.status === 400);
        await add('external', identifier);
        await add('raw', 'objectGUID', 'base64');
        await add('secondary', vendor === 'edirectory' ? 'objectGUID' : 'guid', 'uuid');
        await add('portrait', 'jpegPhoto', 'uuid');
        const client_id = 'binary-profile';
        await admin.clients.create({
          clientId: client_id,
          publicClient: true,
          directAccessGrantsEnabled: true,
          protocolMappers: ['external', 'portrait'].map((name) => ({
            name,
            protocol: 'openid-connect',
            protocolMapper: 'oidc-usermodel-attribute-mapper',
            config: {
              'user.attribute': name,
              'claim.name': name,
              'jsonType.label': 'String',
              multivalued: String(name === 'portrait'),
              'access.token.claim': 'true',
              'id.token.claim': 'true',
              'userinfo.token.claim': 'true',
            },
          })),
        });
        const issuer = base + '/realms/' + realm;
        const root = issuer + '/protocol/openid-connect/';
        const keys = createRemoteJWKSet(new URL(root + 'certs'));
        const claims = async (token) => (await jwtVerify(token, keys, { issuer })).payload;
        const login = (refresh_token) =>
          post(root + 'token', {
            client_id,
            ...(refresh_token
              ? { grant_type: 'refresh_token', refresh_token }
              : { grant_type: 'password', username: 'iris', password: service.password, scope: 'openid' }),
          });
        const sync = () => admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
        assert.equal((await sync()).added, 1);
        const [user] = await admin.users.find({ username: 'iris', exact: true });
        const get = () => admin.users.findOne({ id: user.id });
        const { attributes } = await get();
        if (vendor !== 'other') assert.deepEqual(attributes.LDAP_ID, [expected]);
        assert.deepEqual(attributes.external, [expected]);
        assert.deepEqual(attributes.secondary, [expected]);
        assert.deepEqual(attributes.raw, [raw]);
        assert.deepEqual(attributes.portrait, ['AP8QgA==']);
        const first = await login();
        assert.equal(first.status, 200);
        const initial = await first.json();
        const token = await claims(initial.access_token);
        assert.equal(token.sub, user.id);
        assert.equal(token.external, expected);
        assert.deepEqual(token.portrait, ['AP8QgA==']);
        if (vendor === 'ad') {
          const changes = () => admin.userStorageProvider.sync({ ...ref, action: 'triggerChangedUsersSync' });
          assert.equal((await changes()).updated, 0);
          await change('whenChanged', '20990101000000.0Z');
          assert.equal((await changes()).updated, 1);
          assert.deepEqual((await get()).attributes.modifyTimestamp, ['20990101000000.0Z']);
          await change('jpegPhoto', Buffer.from('abc'), Buffer.from([0, 128, 255]));
          const changed = ['AID/', 'YWJj'];
          assert.deepEqual((await get()).attributes.portrait.sort(), changed);
          const refreshed = await login(initial.refresh_token);
          assert.equal(refreshed.status, 200);
          const next = await refreshed.json();
          assert.deepEqual((await claims(next.access_token)).portrait.sort(), changed);
          assert.deepEqual((await claims(next.id_token)).portrait.sort(), changed);
          const info = await fetch(root + 'userinfo', {
            headers: { authorization: 'Bearer ' + next.access_token },
          });
          assert.deepEqual((await info.json()).portrait.sort(), changed);
          await change('jpegPhoto');
          assert.equal((await get()).attributes.portrait, undefined);
          await change('jpegPhoto', Buffer.from('AP8QgA==', 'base64'));
          await change('userAccountControl', '514');
          assert.equal((await get()).enabled, false);
          assert.equal((await login()).status, 400);
          assert.equal((await login(next.refresh_token)).status, 400);
          await change('userAccountControl', '512');
          assert.equal((await get()).enabled, true);
          assert.equal((await login()).status, 200);
        }
        assert.equal((await sync()).updated, 1);
        assert.equal((await get()).id, user.id);
      } finally {
        await admin.realms.del({ realm });
      }
    }
  } finally {
    await ldap.unbind();
  }
}

async function recursiveContract(admin, base, service) {
  const realm = 'chains-' + randomUUID();
  const alice = await tenant(admin, realm);
  const ldap = new Client({ url: service.url });
  const office = 'cn=faculty,ou=grants,dc=example,dc=org';
  const change = (...names) =>
    ldap.modify(
      'cn=analysis,ou=teams,dc=example,dc=org',
      new Change({
        operation: 'replace',
        modification: new Attribute({
          type: 'member',
          values: names.map((n) => 'uid=' + n + ',' + service.settings.usersDn),
        }),
      }),
    );
  let added = false;
  try {
    await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
    await ldap.add(office, {
      objectClass: 'groupOfNames',
      cn: 'faculty',
      member: 'cn=research,ou=teams,dc=example,dc=org',
    });
    added = true;
    await change('river', 'sky');
    const { id: parentId } = await admin.realms.findOne({ realm });
    const ref = await admin.components.create({
      ...service.provider,
      parentId,
      config: { ...service.provider.config, vendor: ['ad'] },
    });
    const types = await admin.components.listSubComponents({ ...ref, type: mapperType });
    const groupMode = 'LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY';
    const roleMode = 'LOAD_ROLES_BY_MEMBER_ATTRIBUTE_RECURSIVELY';
    for (const [kind, mode] of [
      ['group', groupMode],
      ['role', roleMode],
    ]) {
      const props = types.find((t) => t.id === kind + '-ldap-mapper').properties;
      const property = (name) => props.find((f) => f.name === name);
      const field = property('user.roles.retrieve.strategy');
      assert.ok(field.options.includes(mode));
      assert.equal(field.defaultValue, mode.replace('_RECURSIVELY', ''));
      assert.equal(property(kind + '.object.classes').defaultValue, 'group');
    }
    const root = await admin.groups.create({ name: 'Directory' });
    const group = await admin.components.create(
      groupDefinition(ref.id, 'READ_ONLY', {
        'user.roles.retrieve.strategy': [groupMode],
        'preserve.group.inheritance': ['false'],
      }),
    );
    const role = await admin.components.create(
      roleDefinition(ref.id, 'Realm chain', '(cn=research)', {
        'roles.dn': ['ou=teams,dc=example,dc=org'],
        'user.roles.retrieve.strategy': [roleMode],
      }),
    );
    const client_id = 'chain-client';
    const app = await admin.clients.create({
      clientId: client_id,
      publicClient: true,
      directAccessGrantsEnabled: true,
    });
    const clientRole = await admin.components.create(
      roleDefinition(ref.id, 'Application chain', '(cn=faculty)', {
        'use.realm.roles.mapping': ['false'],
        'client.id': [client_id],
        'user.roles.retrieve.strategy': [roleMode],
      }),
    );
    const sync = ({ id }) =>
      admin.userStorageProvider.mappersSync({ parentId: ref.id, id, direction: 'fedToKeycloak' });
    assert.equal((await sync(group)).added, 2);
    assert.equal((await sync(role)).added, 1);
    assert.equal((await sync(clientRole)).added, 1);
    const children = await admin.groups.listSubGroups({ parentId: root.id });
    const research = children.find((g) => g.name === 'research');
    await admin.users.addToGroup({ id: alice.id, groupId: research.id });
    const names = async (result) => (await result).map((u) => u.username);
    const members = (first = 0, max = 100) =>
      names(admin.groups.listMembers({ id: research.id, first, max }));
    const realmMembers = () => names(admin.roles.findUsersWithRole({ name: 'research' }));
    const clientMembers = () => names(admin.clients.findUsersWithRole({ ...app, roleName: 'faculty' }));
    const count = () => admin.users.count({});
    assert.deepEqual(await members(0, 0), []);
    assert.deepEqual(await members(0, 1), ['alice']);
    assert.equal(await count(), 1);
    assert.deepEqual(await members(1, 1), ['river']);
    assert.equal(await count(), 2);
    assert.deepEqual(await members(2, 1), ['sky']);
    assert.equal(await count(), 3);
    assert.deepEqual(await members(), ['alice', 'river', 'sky']);
    assert.deepEqual(await realmMembers(), ['river', 'sky']);
    assert.deepEqual(await clientMembers(), ['river', 'sky']);
    await admin.userStorageProvider.removeImportedUsers(ref);
    assert.equal(await count(), 1);
    assert.deepEqual(await clientMembers(), ['river', 'sky']);
    assert.equal(await count(), 3);
    const [river] = await admin.users.find({ username: 'river', exact: true });
    const paths = async () => (await admin.users.listGroups({ id: river.id })).map((g) => g.path).sort();
    assert.deepEqual(await paths(), ['/Directory/analysis', '/Directory/research']);
    const issuer = base + '/realms/' + realm;
    const endpoint = issuer + '/protocol/openid-connect/';
    const keys = createRemoteJWKSet(new URL(endpoint + 'certs'));
    let refresh_token;
    const grants = async (username) => {
      const response = await post(endpoint + 'token', {
        client_id,
        ...(username
          ? { grant_type: 'password', username, password: service.password, scope: 'openid' }
          : { grant_type: 'refresh_token', refresh_token }),
      });
      assert.equal(response.status, 200);
      const body = await response.json();
      refresh_token = body.refresh_token;
      const { payload } = await jwtVerify(body.access_token, keys, { issuer });
      return [
        payload.realm_access.roles.filter((name) => ['analysis', 'research', 'editor'].includes(name)),
        payload.resource_access?.[client_id]?.roles ?? [],
      ];
    };
    const granted = [['research'], ['faculty']];
    assert.deepEqual(await grants('river'), granted);
    await change('sky');
    assert.deepEqual(await grants(), [[], []]);
    assert.deepEqual(await paths(), []);
    assert.deepEqual(await members(), ['alice', 'sky']);
    assert.deepEqual(await realmMembers(), ['sky']);
    assert.deepEqual(await clientMembers(), ['sky']);
    assert.deepEqual(await grants('sky'), granted);
  } finally {
    if (added) {
      await change('river');
      await ldap.del(office);
    }
    await ldap.unbind();
    await admin.realms.del({ realm });
  }
}
