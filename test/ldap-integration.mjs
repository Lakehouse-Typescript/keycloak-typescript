import { usernameFirst } from './username-first-flow.mjs';
import { competingDirectorySync, groupDefinition, roleDefinition } from './ldap-contract.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { Client, Attribute, Change } from 'ldapts';
import { join } from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { fixture, tenant, post } from './fixture.mjs';
import { submit } from './forms.mjs';
import { directoryFixture, mapperType } from './ldap-fixture.mjs';
import { certificates, tlsRequest } from './mtls-fixture.mjs';
import { createKeycloakServer } from '../dist/index.js';
import { execution } from './post-broker-contract.mjs';
import { decodeJwt } from 'jose';

async function setup(t, service, options = {}) {
  const app = await fixture(t, { ldapOrigins: [service.url], ...options });
  const { baseUrl, admin } = app;
  const realm = 'test';
  await tenant(admin, realm);
  const { id: parentId } = await admin.realms.findOne({ realm });
  const ref = await admin.components.create({ ...service.provider, parentId });
  const sync = (action = 'triggerFullSync') => admin.userStorageProvider.sync({ ...ref, action });
  const root = baseUrl + '/realms/test/protocol/openid-connect/';
  const login = (username, password = service.password) =>
    post(root + 'token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      scope: 'openid',
      username,
      password,
    });
  return { ...app, root, login, sync, ref };
}
test('LDAPS and StartTLS bind only with a trusted directory certificate', async (t) => {
  const certs = await certificates();
  t.after(certs.cleanup);
  for (const tls of ['ldaps', 'starttls']) {
    const service = await directoryFixture(tls, certs.folder);
    t.after(service.close);
    const trusted = await setup(t, service, { ldapTlsCa: [certs.ca] });
    const unknown = await setup(t, service, { ldapTlsCa: [certs.second] });
    await assert.rejects(unknown.sync(), (e) => e.response?.status === 400);
    assert.equal((await trusted.sync()).added, 2);
    assert.equal((await trusted.login('river')).status, 200);
  }
});

test('X.509 direct grants discover a directory account and revalidate it across servers', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const certs = await certificates();
  t.after(certs.cleanup);
  const folder = await mkdtemp(join(tmpdir(), 'cert-directory-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'shared.db') };
  const { admin, ref, bootstrapAdmin } = await setup(t, service, { storage });
  const tls = await createKeycloakServer({
    port: 0,
    storage,
    bootstrapAdmin,
    ldapOrigins: [service.url],
    https: { ...certs.server, ca: certs.ca },
  });
  t.after(() => tls.close());
  const token = (await tls.listen()) + '/realms/test/protocol/openid-connect/token';
  const ldap = new Client({ url: service.url });
  t.after(() => ldap.unbind());
  await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
  const dn = 'uid=worker,' + service.settings.usersDn;
  await ldap.add(dn, {
    objectClass: 'inetOrgPerson',
    uid: 'worker',
    cn: 'Worker',
    sn: 'Example',
    mail: 'worker@example.org',
    userPassword: service.password,
  });
  const flow = 'Employee certificate';
  const { id } = await admin.authenticationManagement.createFlow({
    alias: flow,
    topLevel: true,
    builtIn: false,
    providerId: 'basic-flow',
  });
  await execution(admin, flow, 'direct-grant-auth-x509-username', 'REQUIRED', {
    'x509-cert-auth.mapping-source-selection': "Subject's Common Name",
    'x509-cert-auth.mapper-selection': 'Username or Email',
    'x509-cert-auth.casubjectdn': 'CN=Test CA,O=Example',
  });
  const client_id = 'directory-login';
  await admin.clients.create({
    clientId: client_id,
    publicClient: true,
    directAccessGrantsEnabled: true,
    authenticationFlowBindingOverrides: { direct_grant: id },
  });
  const grant = (extra = {}) =>
    tlsRequest(certs.ca, token, certs.client, {
      client_id,
      grant_type: 'password',
      scope: 'openid',
      ...extra,
    });
  assert.equal(await admin.users.count({}), 1);
  const first = await grant();
  assert.equal(first.status, 200);
  assert.equal(await admin.users.count({}), 2);
  const user = await admin.users.findOne({ id: decodeJwt(first.json().id_token).sub });
  assert.equal(user.username, 'worker');
  assert.equal(user.federationLink, ref.id);
  await execution(admin, flow, 'direct-grant-validate-password');
  assert.equal((await grant()).status, 400);
  assert.equal((await grant({ password: service.password })).status, 200);
  await ldap.del(dn);
  assert.equal((await grant({ password: service.password })).status, 400);
  assert.equal(await admin.users.count({}), 1);
  assert.equal(
    (await grant({ grant_type: 'refresh_token', refresh_token: first.json().refresh_token })).status,
    400,
  );
});

test('changed entries, password changes and renamed users follow a stable external ID', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const { sync, login, admin, ref } = await setup(t, service);
  const { url, settings } = service;
  const ldap = new Client({ url });
  t.after(() => ldap.unbind());
  await ldap.bind(settings.bindDn, settings.bindCredential);
  const replace = (type, value) =>
    ldap.modify(
      'uid=river,' + settings.usersDn,
      new Change({ operation: 'replace', modification: new Attribute({ type, values: [value] }) }),
    );
  assert.equal((await sync()).added, 2);
  const [entry] = await admin.users.find({ username: 'river' });
  await replace('sn', 'Updated');
  const changes = await sync('triggerChangedUsersSync');
  assert.equal(changes.updated, 1);
  assert.equal((await admin.users.findOne({ id: entry.id })).lastName, 'Updated');
  const replacement = randomUUID();
  await replace('userPassword', replacement);
  assert.equal((await login('river')).status, 400);
  assert.equal((await login('river', replacement)).status, 200);
  await ldap.modifyDN('uid=river,' + settings.usersDn, 'uid=brook,' + settings.usersDn);
  assert.equal((await sync()).updated, 2);
  const renamed = await admin.users.findOne({ id: entry.id });
  assert.equal(renamed.username, 'brook');
  assert.equal((await login('brook', replacement)).status, 200);
  const mappers = await admin.components.find({ parent: ref.id, type: mapperType });
  const first = mappers.find((m) => m.name === 'first name');
  await admin.components.update(
    { id: first.id },
    { ...first, config: { ...first.config, 'ldap.attribute': ['givenName'] } },
  );
  await sync();
  assert.equal((await admin.users.findOne({ id: entry.id })).firstName, 'river');
  await admin.components.del(ref);
  assert.ok(!(await admin.users.findOne({ id: entry.id })));
});

test('live attributes stay separate from the imported profile across sign-in and restart', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const path = await mkdtemp(join(tmpdir(), 'live-attributes-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(path, 'users.sqlite') };
  const { settings, url } = service;
  const ldap = new Client({ url });
  t.after(() => ldap.unbind());
  await ldap.bind(settings.bindDn, settings.bindCredential);
  const { admin, sync, login, ref, server, bootstrapAdmin } = await setup(null, service, { storage });
  let id;
  const moved = 'uid=brook,' + settings.usersDn;
  try {
    await sync();
    const [imported] = await admin.users.find({ username: 'river' });
    id = imported.id;
    assert.equal(imported.firstName, 'river Example');
    await ldap.modify(
      'uid=river,' + settings.usersDn,
      new Change({
        operation: 'replace',
        modification: new Attribute({ type: 'cn', values: ['Live Name'] }),
      }),
    );
    const current = await admin.users.findOne({ id });
    assert.equal(current.firstName, 'Live Name');
    await admin.users.update({ id }, current);
    assert.equal((await login('river')).status, 200);
    await ldap.modifyDN('uid=river,' + settings.usersDn, moved);
    const renamed = await admin.users.findOne({ id });
    assert.equal(renamed.username, 'river');
    assert.deepEqual(renamed.attributes.LDAP_ENTRY_DN, [moved]);
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename, { readonly: true });
  try {
    const row = db.prepare('select data from entities where id = ?').get(id);
    const saved = JSON.parse(row.data);
    assert.equal(saved.firstName, 'river Example');
    assert.equal(saved.username, 'river');
    assert.deepEqual(saved.attributes.LDAP_ENTRY_DN, [moved]);
  } finally {
    db.close();
  }
  const next = await fixture(t, { storage, bootstrapAdmin, ldapOrigins: [url] });
  next.admin.setConfig({ realmName: 'test' });
  const get = () => next.admin.users.findOne({ id });
  assert.equal((await get()).firstName, 'Live Name');
  const mappers = await next.admin.components.find({ parent: ref.id, type: mapperType });
  const first = mappers.find((m) => m.name === 'first name');
  await next.admin.components.update(
    { id: first.id },
    { ...first, config: { ...first.config, 'always.read.value.from.ldap': ['false'] } },
  );
  assert.equal((await get()).firstName, 'river Example');
  await next.admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
  const synced = await get();
  assert.equal(synced.firstName, 'Live Name');
  assert.equal(synced.username, 'brook');
});

test('a changed live email uses directory trust and preserves verification on the imported address', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const { admin, sync, ref } = await setup(t, service);
  const ldap = new Client({ url: service.url });
  t.after(() => ldap.unbind());
  const { settings } = service;
  await ldap.bind(settings.bindDn, settings.bindCredential);
  await sync();
  const [river] = await admin.users.find({ username: 'river' });
  const id = river.id;
  await admin.users.update({ id }, { emailVerified: true });
  const read = async () => {
    const user = await admin.users.findOne({ id });
    return [user.email, user.emailVerified];
  };
  assert.deepEqual(await read(), ['river@example.org', true]);
  const mappers = await admin.components.find({ parent: ref.id, type: mapperType });
  const email = mappers.find((m) => m.name === 'email');
  const live = (enabled) =>
    admin.components.update(
      { id: email.id },
      { ...email, config: { ...email.config, 'always.read.value.from.ldap': [String(enabled)] } },
    );
  await live(true);
  await ldap.modify(
    'uid=river,' + settings.usersDn,
    new Change({
      operation: 'replace',
      modification: new Attribute({ type: 'mail', values: ['River.West@example.org'] }),
    }),
  );
  assert.deepEqual(await read(), ['river.west@example.org', false]);
  await admin.users.update({ id }, await admin.users.findOne({ id }));
  const provider = await admin.components.findOne(ref);
  await admin.components.update(ref, { ...provider, config: { ...provider.config, trustEmail: ['true'] } });
  assert.deepEqual(await read(), ['river.west@example.org', true]);
  await admin.components.update(ref, provider);
  assert.deepEqual(await read(), ['river.west@example.org', false]);
  await live(false);
  assert.deepEqual(await read(), ['river@example.org', true]);
});

test('fixed account flags apply only to a validated link and leave local account state intact', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const { admin, login, ref, sync } = await setup(t, service);
  await sync();
  const [river] = await admin.users.find({ username: 'river' });
  const user = { id: river.id };
  await admin.users.update(user, { enabled: false });
  const get = () => admin.users.findOne(user);
  assert.equal((await login('river')).status, 400);
  const state = await admin.components.create({
    name: 'Account status',
    providerType: mapperType,
    providerId: 'hardcoded-attribute-mapper',
    parentId: ref.id,
    config: { 'user.model.attribute': ['enabled'], 'attribute.value': ['true'] },
  });
  assert.equal((await get()).enabled, true);
  assert.equal((await login('river')).status, 200);
  await admin.users.update(user, await get());
  const provider = await admin.components.findOne(ref);
  const update = (config) =>
    admin.components.update(ref, { ...provider, config: { ...provider.config, ...config } });
  await update({ enabled: ['false'] });
  assert.equal((await get()).enabled, false);
  assert.equal((await login('river')).status, 400);
  await update({
    enabled: ['true'],
    removeInvalidUsersEnabled: ['false'],
    customUserSearchFilter: ['(uid=sky)'],
  });
  assert.equal((await get()).enabled, false);
  assert.equal((await login('river')).status, 400);
  await update({ enabled: ['true'] });
  assert.equal((await login('river')).status, 200);
  await admin.components.del(state);
  assert.equal((await get()).enabled, false);
  assert.equal((await login('river')).status, 400);
  assert.equal((await login('sky')).status, 200);
});

test('UNSYNCED password policy, local profile and link survive rotation, restart and provider changes', async (t) => {
  const service = await directoryFixture();
  let running = true;
  t.after(async () => {
    if (running) await service.close();
  });
  service.provider.config.editMode = ['UNSYNCED'];
  const path = await mkdtemp(join(tmpdir(), 'unsynced-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(path, 'account.sqlite') };
  const { admin, ref, sync, login, server, bootstrapAdmin } = await setup(null, service, { storage });
  const first = randomUUID(),
    next = randomUUID();
  let id, publicId;
  try {
    await admin.realms.update({ realm: 'test' }, { passwordPolicy: 'length(12) and passwordHistory(2)' });
    await sync();
    [{ id }] = await admin.users.find({ username: 'river' });
    const get = () => admin.users.findOne({ id });
    const reset = (value) =>
      admin.users.resetPassword({ id, credential: { type: 'password', value, temporary: false } });
    const rejected = (error) => error.response?.status === 400;
    await assert.rejects(reset('short'), rejected);
    assert.equal((await login('river')).status, 200);
    await admin.users.update(
      { id },
      { firstName: 'Personal', credentials: [{ type: 'password', value: first, temporary: false }] },
    );
    assert.equal((await login('river', first)).status, 200);
    publicId = (await admin.users.getCredentials({ id }))[0].id;
    assert.ok(publicId);
    await reset(next);
    await assert.rejects(
      admin.users.update(
        { id },
        { firstName: 'Rejected', credentials: [{ type: 'password', value: first }] },
      ),
      rejected,
    );
    assert.equal((await get()).firstName, 'Personal');
    const records = await admin.users.getCredentials({ id });
    assert.deepEqual(
      records.map((c) => c.type),
      ['password', 'password-history', 'password'],
    );
    assert.equal(records[0].id, publicId);
    assert.equal(records[2].federationLink, ref.id);
    assert.ok(!JSON.stringify(records).includes('$argon2'));
    const provider = await admin.components.findOne(ref);
    const enable = (enabled) =>
      admin.components.update(ref, {
        ...provider,
        config: { ...provider.config, enabled: [String(enabled)] },
      });
    await enable(false);
    assert.equal((await login('river', next)).status, 400);
    await assert.rejects(reset(randomUUID()), rejected);
    await enable(true);
    assert.equal((await login('river', next)).status, 200);
    assert.equal((await admin.users.getCredentials({ id }))[0].id, publicId);
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename, { readonly: true });
  try {
    const rows = db.prepare('select type,secret from credentials where user_id=?').all(id);
    assert.equal(rows.length, 3);
    assert.equal(rows.find((r) => r.type === 'ldap-password').secret, '');
    assert.ok(rows.filter((r) => r.type !== 'ldap-password').every((r) => r.secret.startsWith('$argon2id$')));
    for (const plain of [service.password, first, next]) assert.ok(!JSON.stringify(rows).includes(plain));
  } finally {
    db.close();
  }
  const restarted = await fixture(t, { storage, bootstrapAdmin, ldapOrigins: [service.url] });
  restarted.admin.setConfig({ realmName: 'test' });
  assert.equal((await restarted.admin.users.findOne({ id })).firstName, 'Personal');
  assert.equal((await restarted.admin.users.getCredentials({ id }))[0].id, publicId);
  const root = restarted.baseUrl + '/realms/test/protocol/openid-connect/';
  const grant = () =>
    post(root + 'token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      username: 'river',
      password: next,
      scope: 'openid',
    });
  const response = await grant();
  assert.equal(response.status, 200);
  const { refresh_token } = await response.json();
  await service.close();
  running = false;
  assert.equal((await grant()).status, 400);
  assert.equal(
    (await post(root + 'token', { client_id: 'admin-cli', grant_type: 'refresh_token', refresh_token }))
      .status,
    400,
  );
  assert.equal((await restarted.admin.users.findOne({ id })).enabled, false);
  assert.equal(await restarted.admin.users.count({ username: 'river' }), 1);
});

test('UNSYNCED stays linked to the imported directory ID across local names and explicit live fields', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  service.provider.config.editMode = ['UNSYNCED'];
  const { admin, ref, sync, login } = await setup(t, service);
  await admin.realms.update({ realm: 'test' }, { editUsernameAllowed: true });
  await sync();
  const [river] = await admin.users.find({ username: 'river' });
  const id = river.id;
  const get = () => admin.users.findOne({ id });
  const original = await get();
  const mappers = await admin.components.find({ parent: ref.id, type: mapperType });
  const first = mappers.find((m) => m.name === 'first name');
  const live = (enabled) =>
    admin.components.update(
      { id: first.id },
      { ...first, config: { ...first.config, 'always.read.value.from.ldap': [String(enabled)] } },
    );
  await live(true);
  await admin.users.update(
    { id },
    {
      firstName: 'Local',
      lastName: 'West',
      email: 'other@example.org',
      attributes: { LDAP_ID: ['other'], LDAP_ENTRY_DN: ['other'], modifyTimestamp: ['changed'] },
    },
  );
  const fresh = await get();
  assert.equal(fresh.firstName, 'river Example');
  for (const key of ['LDAP_ID', 'LDAP_ENTRY_DN', 'modifyTimestamp'])
    assert.deepEqual(fresh.attributes[key], original.attributes[key]);
  await live(false);
  assert.equal((await get()).firstName, 'Local');
  const password = randomUUID();
  await admin.users.resetPassword({
    id,
    credential: { type: 'password', value: password, temporary: false },
  });
  assert.equal((await login('other@example.org', password)).status, 200);
  assert.equal((await get()).firstName, 'Local');
  assert.equal((await login('river@example.org', password)).status, 200);
  const refreshed = await get();
  assert.equal(refreshed.firstName, 'river Example');
  assert.deepEqual(refreshed.attributes.LDAP_ID, original.attributes.LDAP_ID);
  assert.equal(refreshed.email, 'river@example.org');
  await admin.userStorageProvider.removeImportedUsers(ref);
  assert.equal(await admin.users.count({ username: 'river' }), 0);
  assert.equal((await login('river')).status, 200);
  const [reimported] = await admin.users.find({ username: 'river' });
  assert.notEqual(reimported.id, id);
  assert.equal((await admin.users.getCredentials({ id: reimported.id })).length, 1);
});

test('directory binding protects local ownership, stores no user password and survives a restart', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const path = await mkdtemp(join(tmpdir(), 'directory-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(path, 'users.sqlite') };
  const { admin, sync, login, ref, server, bootstrapAdmin } = await setup(null, service, { storage });
  try {
    const { id } = await admin.users.create({ username: 'sky', enabled: true, email: 'local@example.org' });
    assert.equal((await login('sky')).status, 400);
    assert.equal((await login('river', '')).status, 400);
    assert.equal(await admin.users.count({ username: 'river' }), 0);
    const result = await sync();
    assert.deepEqual([result.added, result.updated, result.failed], [1, 0, 1]);
    assert.equal((await admin.users.findOne({ id })).federationLink, undefined);
    assert.equal((await login('river')).status, 200);
    const p = await admin.components.findOne(ref);
    const enable = (enabled) =>
      admin.components.update(ref, { ...p, config: { ...p.config, enabled: [String(enabled)] } });
    await enable(false);
    assert.equal((await login('river')).status, 400);
    await enable(true);
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename, { readonly: true });
  try {
    const row = db.prepare("select * from credentials where type='ldap-password'").get();
    assert.ok(row.secret === '');
    assert.ok(!JSON.stringify(db.prepare('select * from entities').all()).includes(service.password));
  } finally {
    db.close();
  }
  const next = await fixture(t, { storage, bootstrapAdmin, ldapOrigins: [service.url] });
  const token = next.baseUrl + '/realms/test/protocol/openid-connect/token';
  assert.equal(
    (
      await post(token, {
        client_id: 'admin-cli',
        grant_type: 'password',
        username: 'river',
        password: service.password,
      })
    ).status,
    200,
  );
});

test('a failed mapper rolls back the whole definition refresh and preserves the incremental cutoff', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const folder = await mkdtemp(join(tmpdir(), 'mapper-refresh-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'directory.db') };
  const failures = [];
  const { server, admin, ref, sync } = await setup(t, service, {
    storage,
    ldapSyncIntervalMs: 0,
    onError: (e) => failures.push(e.message),
  });
  const db = new Database(storage.filename);
  t.after(() => db.close());
  const stamp = () => db.prepare('select last_sync from ldap_providers where id=?').get(ref.id).last_sync;
  const due = () => db.prepare('update ldap_providers set next_due=1, next_full=1 where id=?').run(ref.id);
  assert.equal((await sync()).added, 2);
  const before = stamp();
  assert.ok(before);
  await admin.userStorageProvider.removeImportedUsers(ref);
  const root = await admin.groups.create({ name: 'Directory' });
  const local = await admin.groups.createChildGroup(root, { name: 'local' });
  await admin.components.create(roleDefinition(ref.id, 'Editors', '(cn=editor)'));
  await admin.components.create(
    groupDefinition(ref.id, 'IMPORT', { 'drop.non.existing.groups.during.sync': ['true'] }),
  );
  const other = await admin.groups.create({ name: 'Other' });
  const missing = await admin.components.create(
    groupDefinition(ref.id, 'READ_ONLY', { 'groups.path': ['/Other'] }),
  );
  await admin.groups.del(other);
  const intact = async () => {
    assert.equal(stamp(), before);
    assert.equal(await admin.users.count({}), 1);
    assert.equal((await admin.roles.find({ search: 'editor' })).length, 0);
    assert.deepEqual(
      (await admin.groups.listSubGroups({ parentId: root.id })).map((g) => g.id),
      [local.id],
    );
  };
  await assert.rejects(sync(), (e) => e.response?.status === 400);
  await intact();
  due();
  assert.equal(await server.runLdapSync(), 0);
  assert.deepEqual(failures, ['Scheduled LDAP synchronization failed for provider ' + ref.id]);
  await intact();
  await admin.components.del(missing);
  due();
  assert.equal(await server.runLdapSync(), 1);
  assert.ok(stamp() > before);
  assert.equal(await admin.users.count({}), 3);
  assert.ok((await admin.roles.findOneByName({ name: 'editor' }))?.id);
  assert.deepEqual(
    (await admin.groups.listSubGroups({ parentId: root.id })).map((g) => g.name),
    ['outdoors'],
  );
  await admin.userStorageProvider.removeImportedUsers(ref);
  const provider = await admin.components.findOne(ref);
  await admin.components.update(ref, {
    ...provider,
    config: { ...provider.config, usersDn: ['ou=identities,dc=example,dc=org'] },
  });
  assert.equal(stamp(), null);
  assert.equal((await sync('triggerChangedUsersSync')).added, 1);
});

test('servers sharing storage coordinate scheduled LDAP synchronization', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const path = await mkdtemp(join(tmpdir(), 'scheduled-ldap-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  await competingDirectorySync(
    { type: 'sqlite', filename: join(path, 'directory.db') },
    { username: 'admin', password: randomUUID() },
    service,
  );
});

async function groupSetup(t) {
  const service = await directoryFixture();
  t.after(service.close);
  const ldap = new Client({ url: service.url });
  t.after(() => ldap.unbind());
  await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
  const app = await setup(t, service);
  const root = await app.admin.groups.create({ name: 'Directory' });
  const create = (mode, overrides) =>
    app.admin.components.create(groupDefinition(app.ref.id, mode, overrides));
  const sync = ({ id }) =>
    app.admin.userStorageProvider.mappersSync({ parentId: app.ref.id, id, direction: 'fedToKeycloak' });
  const change = (dn, type, values) =>
    ldap.modify(
      dn + ',dc=example,dc=org',
      new Change({ operation: 'replace', modification: new Attribute({ type, values }) }),
    );
  const paths = async (username) => {
    const [user] = await app.admin.users.find({ username, exact: true });
    return (await app.admin.users.listGroups({ id: user.id })).map((g) => g.path).sort();
  };
  return { ...app, root, ldap, create, syncGroups: sync, change, paths };
}

test('LDAP group trees reject cycles, multiple parents and missing children atomically', async (t) => {
  const { admin, ldap, root, create, syncGroups, change } = await groupSetup(t);
  const mapper = await create('READ_ONLY');
  const invalid = async () => {
    await assert.rejects(syncGroups(mapper), (e) => e.response?.status === 400);
    assert.deepEqual(await admin.groups.listSubGroups({ parentId: root.id }), []);
  };
  const child = 'cn=analysis,ou=teams,dc=example,dc=org';
  const parent = 'cn=research,ou=teams,dc=example,dc=org';
  const user = 'uid=river,ou=people,dc=example,dc=org';
  await change('cn=analysis,ou=teams', 'member', [parent]);
  await invalid();
  await change('cn=analysis,ou=teams', 'member', [user]);
  const duplicate = 'cn=other,ou=teams,dc=example,dc=org';
  await ldap.add(duplicate, { objectClass: 'groupOfNames', cn: 'other', member: child });
  await invalid();
  await ldap.del(duplicate);
  await change('cn=research,ou=teams', 'member', [child, 'cn=missing,ou=teams,dc=example,dc=org']);
  await invalid();
  const saved = await admin.components.findOne(mapper);
  await admin.components.update(mapper, {
    ...saved,
    config: { ...saved.config, 'ignore.missing.groups': ['true'] },
  });
  assert.equal((await syncGroups(mapper)).added, 2);
  const [research] = await admin.groups.listSubGroups({ parentId: root.id });
  assert.equal(research.name, 'research');
  await admin.groups.update(
    { id: research.id },
    { name: research.name, attributes: { local: ['keep'], description: ['old'] } },
  );
  await change('cn=research,ou=teams', 'description', ['Revised']);
  assert.equal((await syncGroups(mapper)).updated, 2);
  const updated = await admin.groups.findOne({ id: research.id });
  assert.deepEqual(updated.attributes, { local: ['keep'], description: ['Revised'] });
});

test('first password sign-in resolves nested LDAP groups and persists only IMPORT memberships', async (t) => {
  const { admin, login, create, paths, ref } = await groupSetup(t);
  await create('IMPORT');
  const live = await create('READ_ONLY');
  assert.equal((await login('river')).status, 200);
  assert.deepEqual(await paths('river'), ['/Directory/outdoors', '/Directory/research/analysis']);
  const [river] = await admin.users.find({ username: 'river' });
  const groups = await admin.users.listGroups({ id: river.id });
  const imported = groups.find((g) => g.name === 'outdoors');
  await admin.users.delFromGroup({ id: river.id, groupId: imported.id });
  assert.equal((await login('river')).status, 200);
  assert.deepEqual(await paths('river'), ['/Directory/research/analysis']);
  await admin.components.del(live);
  assert.deepEqual(await paths('river'), []);
  await create('READ_ONLY');
  assert.deepEqual(await paths('river'), ['/Directory/research/analysis']);
  await admin.userStorageProvider.unlinkUsers(ref);
  assert.deepEqual(await paths('river'), []);
});

test('UID, user-side membership attributes and group search filters apply to direct and reverse lookup', async (t) => {
  const { admin, root, create, paths, sync, change } = await groupSetup(t);
  await change('cn=analysis,ou=teams', 'description', ['sky']);
  const flat = {
    'preserve.group.inheritance': ['false'],
    'groups.ldap.filter': ['(cn=analysis)'],
    'mapped.group.attributes': [],
  };
  const uid = await create('READ_ONLY', {
    ...flat,
    'membership.attribute.type': ['UID'],
    'membership.ldap.attribute': ['description'],
    'membership.user.ldap.attribute': ['uid'],
  });
  assert.equal((await sync()).added, 2);
  assert.deepEqual(await paths('sky'), ['/Directory/analysis']);
  assert.deepEqual(await paths('river'), []);
  const [analysis] = await admin.groups.listSubGroups({ parentId: root.id });
  const users = async () => (await admin.groups.listMembers({ id: analysis.id })).map((u) => u.username);
  assert.deepEqual(await users(), ['sky']);
  await admin.components.del(uid);
  await change('uid=river,ou=people', 'seeAlso', [
    'cn=analysis,ou=teams,dc=example,dc=org',
    'cn=research,ou=teams,dc=example,dc=org',
  ]);
  await create('READ_ONLY', {
    ...flat,
    'user.roles.retrieve.strategy': ['GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE'],
    'memberof.ldap.attribute': ['seeAlso'],
  });
  assert.deepEqual(await paths('river'), ['/Directory/analysis']);
  assert.deepEqual(await paths('sky'), []);
  assert.deepEqual(await users(), ['river']);
});

test('LDAP roles resolve on first login alongside groups, with local edits for imported grants', async (t) => {
  const { admin, login, create, paths, ref, sync } = await groupSetup(t);
  await create('READ_ONLY');
  const app = await admin.clients.create({ clientId: 'app' });
  const second = await admin.clients.create({ clientId: 'second-app' });
  await admin.clients.createRole({ ...second, name: 'editor' });
  const scope = { 'use.realm.roles.mapping': ['false'], 'client.id': ['app'] };
  const role = async (name, filter, settings) =>
    admin.components.create(roleDefinition(ref.id, name, filter, settings));
  await role('client import', '(cn=publish)', { ...scope, mode: ['IMPORT'] });
  await role('realm live', '(cn=editor)');
  const other = await role('client live', '(cn=editor)', scope);
  assert.equal((await login('river')).status, 200);
  const [river] = await admin.users.find({ username: 'river' });
  const realm = await admin.roles.findOneByName({ name: 'editor' });
  const client = await admin.clients.findRole({ ...app, roleName: 'editor' });
  const separate = await admin.clients.findRole({ ...second, roleName: 'editor' });
  assert.equal(new Set([realm.id, client.id, separate.id]).size, 3);
  assert.deepEqual(await admin.users.listClientRoleMappings({ id: river.id, clientUniqueId: second.id }), []);
  assert.deepEqual(await admin.clients.findUsersWithRole({ ...second, roleName: 'editor' }), []);
  assert.ok(realm?.id && client?.id && realm.id !== client.id);
  assert.deepEqual(await paths('river'), ['/Directory/research/analysis']);
  const local = await admin.clients.findRole({ ...app, roleName: 'publish' });
  const query = { id: river.id, clientUniqueId: app.id };
  const roles = async () => (await admin.users.listClientRoleMappings(query)).map((r) => r.name).sort();
  assert.deepEqual(await roles(), ['editor', 'publish']);
  await admin.users.delClientRoleMappings({ ...query, roles: [local] });
  assert.equal((await sync()).updated, 1);
  assert.deepEqual(await roles(), ['editor']);
  await admin.components.del(other);
  assert.deepEqual(await roles(), []);
  assert.deepEqual(
    (await admin.clients.findUsersWithRole({ ...app, roleName: 'editor' })).map((u) => u.username),
    [],
  );
  assert.deepEqual(
    (await admin.roles.findUsersWithRole({ name: 'editor' })).map((u) => u.username),
    ['river'],
  );
  await admin.userStorageProvider.unlinkUsers(ref);
  assert.ok(!(await admin.users.listRealmRoleMappings({ id: river.id })).some((r) => r.id === realm.id));
});

test('LDAP UID and user-side role membership follow filtered entries and protect local grants', async (t) => {
  const { admin, ref, change, sync } = await groupSetup(t);
  const create = (name, filter, settings) =>
    admin.components.create(roleDefinition(ref.id, name, filter, settings));
  const uid = await create('UID grants', '(cn=editor)', {
    'membership.attribute.type': ['UID'],
    'membership.user.ldap.attribute': ['uid'],
    'membership.ldap.attribute': ['description'],
  });
  const memberOf = await create('User grants', '(cn=viewer)', {
    'user.roles.retrieve.strategy': ['GET_ROLES_FROM_USER_MEMBEROF_ATTRIBUTE'],
    'memberof.ldap.attribute': ['seeAlso'],
  });
  await change('uid=river,ou=people', 'seeAlso', [
    'cn=viewer,ou=grants,dc=example,dc=org',
    'cn=publish,ou=grants,dc=example,dc=org',
  ]);
  await sync();
  const [river] = await admin.users.find({ username: 'river' });
  const names = async () =>
    (await admin.users.listRealmRoleMappings({ id: river.id }))
      .map((r) => r.name)
      .filter((n) => !n.startsWith('default-roles-'))
      .sort();
  assert.deepEqual(await names(), ['editor', 'viewer']);
  const users = async (name) => (await admin.roles.findUsersWithRole({ name })).map((u) => u.username).sort();
  assert.deepEqual(await users('viewer'), ['river']);
  assert.deepEqual(await users('editor'), ['river']);
  await change('cn=editor,ou=grants', 'description', ['sky']);
  assert.deepEqual(await names(), ['viewer']);
  assert.deepEqual(await users('editor'), ['sky']);
  const editor = await admin.roles.findOneByName({ name: 'editor' });
  await admin.users.addRealmRoleMappings({ id: river.id, roles: [editor] });
  assert.deepEqual(await users('editor'), ['river', 'sky']);
  await change('cn=editor,ou=grants', 'description', ['river']);
  assert.deepEqual(await users('editor'), ['river']);
  await admin.components.del(uid);
  await admin.components.del(memberOf);
  assert.deepEqual(await names(), ['editor']);
});

test('LDAP role sync batches more than 100 entries and preserves the scope of each target', async (t) => {
  const { admin, ldap, ref } = await groupSetup(t);
  for (let i = 0; i < 105; i++) {
    const cn = 'batch-' + String(i).padStart(3, '0');
    await ldap.add('cn=' + cn + ',ou=grants,dc=example,dc=org', {
      objectClass: 'groupOfNames',
      cn,
      member: 'uid=river,ou=people,dc=example,dc=org',
    });
  }
  const provider = await admin.components.findOne(ref);
  await admin.components.update(ref, {
    ...provider,
    config: { ...provider.config, batchSizeForSync: ['17'] },
  });
  const mapper = await admin.components.create(roleDefinition(ref.id, 'Bulk', '(cn=batch-*)'));
  const sync = () =>
    admin.userStorageProvider.mappersSync({ ...mapper, parentId: ref.id, direction: 'fedToKeycloak' });
  assert.equal((await sync()).added, 105);
  assert.equal((await sync()).updated, 105);
  assert.equal((await admin.roles.find({ search: 'batch-', max: 200 })).length, 105);
  assert.ok(!(await admin.roles.findOneByName({ name: 'viewer' })));
});

test('unavailable directories cannot issue refreshed tokens with prior live role grants', async (t) => {
  const service = await directoryFixture();
  let open = true;
  t.after(async () => {
    if (open) await service.close();
  });
  const { admin, ref, root, login } = await setup(t, service);
  await admin.components.create(roleDefinition(ref.id, 'Live', '(cn=editor)'));
  const response = await login('river');
  assert.equal(response.status, 200);
  const { refresh_token } = await response.json();
  assert.ok(refresh_token);
  const [user] = await admin.users.find({ username: 'river' });
  const assigned = () => admin.users.listRealmRoleMappings({ id: user.id });
  assert.ok((await assigned()).some((r) => r.name === 'editor'));
  await service.close();
  open = false;
  await assert.rejects(assigned(), (e) => e.response?.status === 503);
  const refreshed = await post(root + 'token', {
    client_id: 'admin-cli',
    grant_type: 'refresh_token',
    refresh_token,
  });
  assert.equal(refreshed.status, 400);
  const failure = await refreshed.json();
  assert.equal(failure.error, 'invalid_grant');
  assert.equal(failure.error_description, 'User disabled');
  assert.equal(failure.access_token, undefined);
  assert.ok(!JSON.stringify(failure).includes(service.settings.bindCredential));
  const [local] = await admin.users.find({ username: 'alice' });
  assert.ok(!(await admin.users.listRealmRoleMappings({ id: local.id })).some((r) => r.name === 'editor'));
});

test('admin discovery preserves local ownership, honors filters and leaves renames for sync', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const { admin, ref, sync, login } = await setup(t, service);
  const ldap = new Client({ url: service.url });
  t.after(() => ldap.unbind());
  await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
  const names = async (query) => (await admin.users.find(query)).map((user) => user.username);
  const original = await admin.components.findOne(ref);
  const update = (settings) =>
    admin.components.update(ref, { ...original, config: { ...original.config, ...settings } });
  await update({ enabled: ['false'] });
  assert.deepEqual(await names({}), ['alice']);
  await update({ enabled: ['true'], customUserSearchFilter: ['(uid=river)'] });
  assert.deepEqual(await names({ search: 'username:sky' }), []);
  assert.deepEqual(await names({ username: '*' }), []);
  assert.deepEqual(await names({ search: '"*"' }), []);
  assert.equal(await admin.users.count({}), 1);
  const [river] = await admin.users.find({ email: 'river@example.org', exact: true });
  assert.equal(river.federationLink, ref.id);
  assert.equal((await login('river')).status, 200);
  await ldap.modifyDN('uid=river,' + service.settings.usersDn, 'uid=brook,' + service.settings.usersDn);
  await update({ enabled: ['true'] });
  assert.deepEqual(await names({ username: 'brook' }), []);
  assert.equal((await admin.users.findOne({ id: river.id })).username, 'river');
  const { id } = await admin.users.create({ username: 'sky', email: 'local@example.org', enabled: true });
  assert.deepEqual(await names({ email: 'sky@example.org' }), []);
  assert.deepEqual(await names({ search: '*' }), ['alice', 'river', 'sky']);
  assert.equal((await admin.users.findOne({ id })).federationLink, undefined);
  const result = await sync();
  assert.deepEqual([result.updated, result.failed], [1, 1]);
  assert.equal((await admin.users.findOne({ id: river.id })).username, 'brook');
});

test('admin search continues past an email conflict and skips duplicate directory providers', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const { admin, ref } = await setup(t, service);
  const { id: parentId } = await admin.realms.findOne({ realm: 'test' });
  await admin.components.create({
    ...service.provider,
    parentId,
    name: 'Second',
    config: { ...service.provider.config, priority: ['1'] },
  });
  const { id } = await admin.users.create({ username: 'owner', email: 'river@example.org', enabled: true });
  const result = await admin.users.find({ lastName: 'Example' });
  assert.deepEqual(
    result.map((u) => [u.username, u.federationLink]),
    [['sky', ref.id]],
  );
  assert.equal(await admin.users.count({}), 3);
  assert.equal((await admin.users.findOne({ id })).federationLink, undefined);
  assert.equal(await admin.users.count({ username: 'river' }), 0);
});

test('directory validation preserves existing imports during failed binds, recovery and outages', async (t) => {
  const service = await directoryFixture();
  let running = true;
  t.after(async () => {
    if (running) await service.close();
  });
  const { admin, ref, login, root, sync } = await setup(t, service);
  assert.equal((await sync()).added, 2);
  const [river] = await admin.users.find({ username: 'river' });
  const saved = await admin.components.findOne(ref);
  const setCredential = (bindCredential) =>
    admin.components.update(ref, { ...saved, config: { ...saved.config, bindCredential: [bindCredential] } });
  await setCredential(randomUUID());
  assert.equal((await admin.users.findOne({ id: river.id })).enabled, false);
  assert.equal(await admin.users.count({}), 3);
  assert.deepEqual(
    (await admin.users.find({})).map((user) => [user.username, user.enabled]),
    [
      ['alice', true],
      ['river', false],
      ['sky', false],
    ],
  );
  await setCredential(service.settings.bindCredential);
  assert.equal((await admin.users.findOne({ id: river.id })).enabled, true);
  const { refresh_token } = await (await login('river')).json();
  assert.ok(refresh_token);
  await service.close();
  running = false;
  const response = await post(root + 'token', {
    client_id: 'admin-cli',
    grant_type: 'refresh_token',
    refresh_token,
  });
  assert.equal(response.status, 400);
  const failure = await response.json();
  assert.equal(failure.error, 'invalid_grant');
  assert.equal(failure.error_description, 'User disabled');
  assert.ok(!JSON.stringify(failure).includes(service.settings.bindCredential));
  assert.equal((await admin.users.findOne({ id: river.id })).enabled, false);
  assert.equal(await admin.users.count({}), 3);
});

test('a replacement LDAP identity gets a new local ID and independent role assignments', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const { admin, root, login, ref } = await setup(t, service);
  const ldap = new Client({ url: service.url });
  t.after(() => ldap.unbind());
  await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
  const { access_token, refresh_token } = await (await login('river')).json();
  assert.ok(access_token && refresh_token);
  const [previous] = await admin.users.find({ username: 'river' });
  await admin.roles.create({ name: 'reviewer' });
  const role = await admin.roles.findOneByName({ name: 'reviewer' });
  await admin.users.addRealmRoleMappings({ id: previous.id, roles: [role] });
  const dn = 'uid=river,' + service.settings.usersDn;
  await ldap.del(dn);
  await ldap.add(dn, {
    objectClass: 'inetOrgPerson',
    uid: 'river',
    cn: 'River Two',
    sn: 'Two',
    mail: 'river@example.org',
    userPassword: service.password,
  });
  const info = await fetch(root + 'userinfo', { headers: { Authorization: 'Bearer ' + access_token } });
  assert.equal(info.status, 401);
  assert.equal(await admin.users.count({ username: 'river' }), 0);
  assert.ok(!(await admin.users.findOne({ id: previous.id })));
  const [next] = await admin.users.find({ username: 'river' });
  assert.notEqual(previous.id, next.id);
  assert.notEqual(previous.attributes.LDAP_ID[0], next.attributes.LDAP_ID[0]);
  assert.equal(next.federationLink, ref.id);
  assert.ok(!(await admin.users.listRealmRoleMappings({ id: next.id })).some((r) => r.id === role.id));
  assert.equal(
    (await post(root + 'token', { client_id: 'admin-cli', grant_type: 'refresh_token', refresh_token }))
      .status,
    400,
  );
  assert.equal((await login('river')).status, 200);
});

test('LDAP validation respects page boundaries, batched lookups, configured scope and unlinking', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  service.provider.config.batchSizeForSync = ['50'];
  const { admin, sync, ref } = await setup(t, service);
  assert.equal((await sync()).added, 2);
  const [alice, river, sky] = await admin.users.find({});
  assert.deepEqual([alice.username, river.username, sky.username], ['alice', 'river', 'sky']);
  const provider = await admin.components.findOne(ref);
  await admin.components.update(ref, {
    ...provider,
    config: { ...provider.config, customUserSearchFilter: ['(uid=sky)'] },
  });
  assert.deepEqual(
    (await admin.users.find({ first: 2, max: 1 })).map((u) => u.id),
    [sky.id],
  );
  assert.equal(await admin.users.count({}), 3);
  assert.deepEqual(
    (await admin.users.find({})).map((u) => u.id),
    [alice.id, sky.id],
  );
  assert.equal(await admin.users.count({}), 2);
  await admin.userStorageProvider.unlinkUsers(ref);
  await admin.components.update(ref, {
    ...provider,
    config: { ...provider.config, customUserSearchFilter: ['(uid=other)'] },
  });
  const unlinked = await admin.users.findOne({ id: sky.id });
  assert.equal(unlinked.federationLink, undefined);
  assert.equal(unlinked.enabled, true);
  assert.equal(await admin.users.count({}), 2);
});

function binaryDirectory(service, mode = 'READ_ONLY') {
  const config = service.provider.config;
  config.usersDn = ['ou=identities,dc=example,dc=org'];
  config.vendor = ['ad'];
  config.editMode = [mode];
  delete config.uuidLDAPAttribute;
}
async function portraitMapper(admin, ref) {
  await admin.users.updateProfile({
    ...(await admin.users.getProfile()),
    unmanagedAttributePolicy: 'ENABLED',
  });
  return admin.components.create({
    name: 'portrait',
    providerId: 'user-attribute-ldap-mapper',
    providerType: mapperType,
    parentId: ref.id,
    config: {
      'ldap.attribute': ['jpegPhoto'],
      'user.model.attribute': ['portrait'],
      'is.binary.attribute': ['true'],
      'always.read.value.from.ldap': ['true'],
      'read.only': ['true'],
    },
  });
}

test('binary GUID discovery, forward and reverse groups and rename keep one identity', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  binaryDirectory(service);
  const { admin, login, ref, sync } = await setup(t, service);
  const ldap = new Client({ url: service.url });
  t.after(() => ldap.unbind());
  await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
  const original = 'uid=iris,ou=identities,dc=example,dc=org';
  const change = (dn, type, ...values) =>
    ldap.modify(dn, new Change({ operation: 'replace', modification: new Attribute({ type, values }) }));
  await change('cn=analysis,ou=teams,dc=example,dc=org', 'member', original);
  await admin.groups.create({ name: 'Directory' });
  await admin.components.create(groupDefinition(ref.id));
  await portraitMapper(admin, ref);
  const [discovered] = await admin.users.find({ q: 'LDAP_ID:33221100-5544-7766-8899-aabbccddeeff' });
  assert.deepEqual(discovered.attributes.portrait, ['AP8QgA==']);
  const { id } = discovered;
  const [group] = await admin.users.listGroups({ id });
  assert.equal(group.name, 'analysis');
  assert.deepEqual(
    (await admin.groups.listMembers({ id: group.id })).map((u) => u.id),
    [id],
  );
  const provider = await admin.components.findOne(ref);
  await assert.rejects(
    admin.components.update(ref, { ...provider, config: { ...provider.config, vendor: ['edirectory'] } }),
    (e) => e.response?.status === 400,
  );
  await change(original, 'userAccountControl', '514');
  assert.equal((await sync()).updated, 1);
  assert.equal((await login('iris')).status, 400);
  await change(original, 'userAccountControl', '512');
  assert.equal((await login('iris')).status, 200);
  await ldap.modifyDN(original, 'uid=lily,ou=identities,dc=example,dc=org');
  assert.equal((await sync()).updated, 1);
  assert.equal((await admin.users.findOne({ id })).username, 'lily');
  assert.equal((await login('lily')).status, 200);
  assert.deepEqual(await admin.users.listGroups({ id }), []);
  assert.deepEqual(await admin.groups.listMembers({ id: group.id }), []);
});

test('UNSYNCED stores only the stable ID for binary mappings and updates AD status at synchronization', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  binaryDirectory(service, 'UNSYNCED');
  const path = await mkdtemp(join(tmpdir(), 'binary-ldap-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(path, 'users.sqlite') };
  const { admin, login, ref, server, bootstrapAdmin } = await setup(null, service, { storage });
  const ldap = new Client({ url: service.url });
  t.after(() => ldap.unbind());
  const change = (type, ...values) =>
    ldap.modify(
      'uid=iris,ou=identities,dc=example,dc=org',
      new Change({ operation: 'replace', modification: new Attribute({ type, values }) }),
    );
  let id;
  try {
    await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
    await portraitMapper(admin, ref);
    assert.equal((await login('iris')).status, 200);
    const [user] = await admin.users.find({ username: 'iris', exact: true });
    id = user.id;
    assert.deepEqual(user.attributes.portrait, ['AP8QgA==']);
    await admin.users.update({ id }, { ...user, firstName: 'Local' });
    await change('jpegPhoto', Buffer.from('abcdef'));
    assert.deepEqual((await admin.users.findOne({ id })).attributes.portrait, ['YWJjZGVm']);
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename, { readonly: true });
  try {
    const row = db.prepare('select data from entities where id = ?').get(id);
    const saved = JSON.parse(row.data);
    assert.equal(saved.firstName, 'Local');
    assert.deepEqual(saved.attributes.LDAP_ID, ['33221100-5544-7766-8899-aabbccddeeff']);
    assert.equal(saved.attributes.portrait, undefined);
    assert.ok(!row.data.includes('AP8QgA=='));
  } finally {
    db.close();
  }
  const next = await fixture(t, { storage, bootstrapAdmin, ldapOrigins: [service.url] });
  next.admin.setConfig({ realmName: 'test' });
  const get = () => next.admin.users.findOne({ id });
  assert.deepEqual((await get()).attributes.portrait, ['YWJjZGVm']);
  await change('userAccountControl', '514');
  assert.equal((await get()).enabled, true);
  const update = () => next.admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
  assert.equal((await update()).updated, 1);
  assert.equal((await get()).enabled, false);
  await change('userAccountControl', '512');
  assert.equal((await get()).enabled, false);
  assert.equal((await update()).updated, 1);
  assert.equal((await get()).enabled, true);
  await change('objectGUID', Buffer.from([1, 2, 3]));
  assert.equal((await update()).failed, 1);
  assert.equal(await next.admin.users.count({ username: 'iris' }), 1);
});

test('paged binary reads preserve every GUID byte across attribute casing and large photos', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  binaryDirectory(service);
  Object.assign(service.provider.config, {
    uuidLDAPAttribute: ['OBJECTGUID'],
    batchSizeForSync: ['4'],
    customUserSearchFilter: ['(uid=sample*)'],
  });
  const ldap = new Client({ url: service.url });
  t.after(() => ldap.unbind());
  await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
  const photo = Buffer.alloc(256 * 1024, 0xfe);
  const expected = new Map();
  for (let i = 0; i < 12; i++) {
    // These bytes are valid UTF-8. A text decoder would consume the first three as a BOM.
    const uid = 'sample' + i;
    const bytes = Buffer.from('efbbbf41302a5c282900414243444546', 'hex');
    bytes.writeUInt8(65 + i, 15);
    expected.set(uid, '41bfbbef-2a30-285c-2900-4142434445' + (65 + i).toString(16));
    await ldap.add('uid=' + uid + ',' + service.provider.config.usersDn[0], {
      objectClass: ['inetOrgPerson', 'directoryIdentity'],
      cn: uid,
      uid,
      sn: 'Test',
      objectGUID: bytes,
      userAccountControl: i % 2 ? '514' : '512',
      ...(i === 0 ? { jpegPhoto: photo } : {}),
    });
  }
  const { admin, ref, sync } = await setup(t, service);
  await portraitMapper(admin, ref);
  assert.equal((await sync()).added, expected.size);
  const all = await admin.users.find({ search: 'sample', max: 100 });
  assert.equal(all.length, expected.size);
  for (const user of all) {
    assert.deepEqual(user.attributes.LDAP_ID, [expected.get(user.username)]);
    assert.equal(user.enabled, Number(user.username.slice(6)) % 2 === 0);
  }
  const large = all.find((user) => user.username === 'sample0');
  assert.ok(large.attributes.portrait[0] === photo.toString('base64'));
  assert.equal((await sync()).updated, expected.size);
});

test('recursive IMPORT grants survive directory changes, sync and unlink while live hierarchy tracks moves', async (t) => {
  const { admin, ref, login, sync, create, change, paths } = await groupSetup(t);
  const groups = { 'user.roles.retrieve.strategy': ['LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY'] };
  const roles = {
    'user.roles.retrieve.strategy': ['LOAD_ROLES_BY_MEMBER_ATTRIBUTE_RECURSIVELY'],
    'roles.dn': ['ou=teams,dc=example,dc=org'],
  };
  await create('READ_ONLY', groups);
  await admin.components.create(
    roleDefinition(ref.id, 'Initial grant', '(cn=research)', { ...roles, mode: ['IMPORT'] }),
  );
  assert.equal((await login('river')).status, 200);
  const [river] = await admin.users.find({ username: 'river' });
  assert.deepEqual(await paths('sky'), []);
  const members = async () => (await admin.roles.findUsersWithRole({ name: 'research' })).map((u) => u.id);
  assert.deepEqual(await members(), [river.id]);
  assert.deepEqual(await paths('river'), ['/Directory/research', '/Directory/research/analysis']);
  await change('cn=analysis,ou=teams', 'member', ['uid=sky,ou=people,dc=example,dc=org']);
  assert.deepEqual(await paths('river'), []);
  assert.deepEqual(await members(), [river.id]);
  assert.equal((await sync()).updated, 2);
  assert.deepEqual(await paths('sky'), ['/Directory/research', '/Directory/research/analysis']);
  assert.deepEqual(await members(), [river.id]);
  await admin.userStorageProvider.unlinkUsers(ref);
  assert.deepEqual(await paths('sky'), []);
  assert.deepEqual(await members(), [river.id]);
});

test('recursive member lookup respects local ownership, filters, duplicate paths and missing server support', async (t) => {
  const { admin, root, ref, create, syncGroups, change } = await groupSetup(t);
  const group = await create('READ_ONLY', {
    'user.roles.retrieve.strategy': ['LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY'],
    'preserve.group.inheritance': ['false'],
  });
  await syncGroups(group);
  const target = (await admin.groups.listSubGroups({ parentId: root.id })).find((g) => g.name === 'research');
  const names = async () => (await admin.groups.listMembers({ id: target.id })).map((u) => u.username);
  const local = await admin.users.create({ username: 'river', enabled: true });
  const sky = 'uid=sky,ou=people,dc=example,dc=org';
  await change('cn=research,ou=teams', 'member', ['cn=analysis,ou=teams,dc=example,dc=org', sky]);
  await change('cn=analysis,ou=teams', 'member', [
    'uid=river,ou=people,dc=example,dc=org',
    sky,
    'cn=research,ou=teams,dc=example,dc=org',
  ]);
  const owner = await admin.components.findOne(ref);
  await admin.components.update(ref, {
    ...owner,
    config: { ...owner.config, customUserSearchFilter: ['(uid=river)'] },
  });
  assert.deepEqual(await names(), []);
  assert.equal(await admin.users.count({}), 2);
  await admin.components.update(ref, owner);
  assert.deepEqual(await names(), ['sky']);
  assert.deepEqual(await admin.users.listGroups(local), []);
  assert.equal((await admin.users.findOne(local)).federationLink, undefined);
  const [user] = await admin.users.find({ username: 'sky' });
  assert.deepEqual((await admin.users.listGroups({ id: user.id })).map((g) => g.name).sort(), [
    'analysis',
    'research',
  ]);
  const saved = await admin.components.findOne(group);
  await admin.components.update(group, {
    ...saved,
    config: { ...saved.config, 'memberof.ldap.attribute': ['unsupportedLink'] },
  });
  await assert.rejects(names, (e) => e.response?.status === 503);
  assert.equal(await admin.users.count({}), 3);
});

test('direct group and UID role pages can discover members before sync and honor an explicit LDAP base', async (t) => {
  const { admin, ref, root, create, change, syncGroups, ldap } = await groupSetup(t);
  const group = await create('READ_ONLY', { 'preserve.group.inheritance': ['false'] });
  await syncGroups(group);
  const child = (await admin.groups.listSubGroups({ parentId: root.id })).find((g) => g.name === 'analysis');
  const names = async () => (await admin.groups.listMembers({ id: child.id })).map((u) => u.username);
  await ldap.add('ou=sub,ou=people,dc=example,dc=org', { objectClass: 'organizationalUnit', ou: 'sub' });
  await ldap.add('uid=river,ou=sub,ou=people,dc=example,dc=org', {
    objectClass: 'inetOrgPerson',
    uid: 'river',
    cn: 'Other',
    sn: 'Branch',
  });
  assert.deepEqual(await names(), ['river']);
  assert.equal((await admin.users.find({ username: 'river' }))[0].firstName, 'river Example');
  await change('cn=analysis,ou=teams', 'member', ['uid=iris,ou=identities,dc=example,dc=org']);
  assert.deepEqual(await names(), []);
  const role = await admin.components.create(
    roleDefinition(ref.id, 'UID members', '(cn=viewer)', {
      'membership.ldap.attribute': ['description'],
      'membership.attribute.type': ['UID'],
      'membership.user.ldap.attribute': ['uid'],
    }),
  );
  await syncGroups(role);
  assert.deepEqual(
    (await admin.roles.findUsersWithRole({ name: 'viewer' })).map((u) => u.username),
    ['sky'],
  );
  assert.equal(await admin.users.count({}), 3);
});

test('Active Directory defaults match group entries across organizational units with binary user IDs', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  binaryDirectory(service);
  const ldap = new Client({ url: service.url });
  t.after(() => ldap.unbind());
  await ldap.bind(service.settings.bindDn, service.settings.bindCredential);
  const base = 'ou=teams,dc=example,dc=org';
  const leaf = 'cn=west,' + base;
  const parent = 'cn=staff,' + base;
  await ldap.add(leaf, {
    objectClass: 'group',
    cn: 'west',
    member: 'uid=iris,ou=identities,dc=example,dc=org',
  });
  await ldap.add(parent, { objectClass: 'group', cn: 'staff', member: leaf });
  const { admin, ref, login } = await setup(t, service);
  const root = await admin.groups.create({ name: 'Directory' });
  const group = groupDefinition(ref.id, 'READ_ONLY', {
    'user.roles.retrieve.strategy': ['LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY'],
  });
  delete group.config['group.object.classes'];
  const mapper = await admin.components.create(group);
  const role = roleDefinition(ref.id, 'Default class', '(cn=staff)', {
    'roles.dn': [base],
    'user.roles.retrieve.strategy': ['LOAD_ROLES_BY_MEMBER_ATTRIBUTE_RECURSIVELY'],
  });
  delete role.config['role.object.classes'];
  await admin.components.create(role);
  const result = await admin.userStorageProvider.mappersSync({
    id: mapper.id,
    parentId: ref.id,
    direction: 'fedToKeycloak',
  });
  assert.equal(result.added, 2);
  const [staff] = await admin.groups.listSubGroups({ parentId: root.id });
  assert.equal(staff.name, 'staff');
  const [iris] = await admin.groups.listMembers({ id: staff.id });
  assert.equal(iris.username, 'iris');
  assert.deepEqual(iris.attributes.LDAP_ID, ['33221100-5544-7766-8899-aabbccddeeff']);
  assert.equal((await login('iris')).status, 200);
  assert.deepEqual(
    (await admin.roles.findUsersWithRole({ name: 'staff' })).map((u) => u.id),
    [iris.id],
  );
  assert.deepEqual((await admin.users.listGroups({ id: iris.id })).map((g) => g.path).sort(), [
    '/Directory/staff',
    '/Directory/staff/west',
  ]);
});

test('Self-service deletion removes the imported account and its role while keeping the directory entry', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const { admin, root, login, sync } = await setup(t, service);
  assert.equal((await sync()).added, 2);
  const [user] = await admin.users.find({ username: 'river' });
  const [account] = await admin.clients.find({ clientId: 'account' });
  const role = await admin.clients.findRole({ id: account.id, roleName: 'delete-account' });
  await admin.users.addClientRoleMappings({ id: user.id, clientUniqueId: account.id, roles: [role] });
  const api = admin.authenticationManagement,
    alias = 'delete_account';
  await api.updateRequiredAction(
    { alias },
    { ...(await api.getRequiredActionForAlias({ alias })), enabled: true },
  );
  const client_id = 'portal',
    redirect_uri = 'https://portal.example.org/done';
  await admin.clients.create({ clientId: client_id, redirectUris: [redirect_uri] });
  const begin = async () =>
    submit(
      await fetch(
        root +
          'auth?' +
          new URLSearchParams({
            client_id,
            redirect_uri,
            response_type: 'code',
            scope: 'openid',
            kc_action: alias,
          }),
      ),
      { username: 'river', password: service.password },
    );
  const form = await begin();
  assert.match(await form.clone().text(), /id="kc-deleteaccount-form"/);
  assert.match(await form.clone().text(), /Your directory entry will remain/);
  assert.equal((await submit(form, { confirm: 'true' })).status, 200);
  assert.equal(await admin.users.findOne({ id: user.id }), null);
  const fresh = await login('river');
  assert.equal(fresh.status, 200);
  const id = decodeJwt((await fresh.json()).id_token).sub;
  assert.notEqual(id, user.id);
  assert.equal((await admin.users.findOne({ id })).federationLink, user.federationLink);
  assert.equal((await begin()).status, 403);
});

test('Username first discovers a directory user and rechecks the link before password verification', async (t) => {
  const service = await directoryFixture();
  t.after(service.close);
  const { admin, root, ref } = await setup(t, service);
  const { alias } = await usernameFirst(admin);
  await admin.realms.update({ realm: 'test' }, { browserFlow: alias });
  const client_id = 'portal',
    redirect_uri = 'https://app.example.org/callback';
  await admin.clients.create({ clientId: client_id, redirectUris: [redirect_uri] });
  const start = () =>
    fetch(
      root +
        'auth?' +
        new URLSearchParams({ client_id, redirect_uri, response_type: 'code', scope: 'openid' }),
    );
  const form = await submit(await start(), { username: 'river' });
  assert.match(await form.clone().text(), /id="password"/);
  const [user] = await admin.users.find({ username: 'river' });
  assert.equal(user.federationLink, ref.id);
  assert.deepEqual(await admin.users.listSessions({ id: user.id }), []);
  assert.equal((await submit(form, { password: service.password })).status, 302);
  const next = await submit(await start(), { username: user.email });
  assert.match(await next.clone().text(), /id="password"/);
  await admin.userStorageProvider.unlinkUsers(ref);
  assert.equal((await submit(next, { password: service.password })).status, 400);
});
