import { test } from 'node:test';
import assert from 'node:assert/strict';
import Database from 'better-sqlite3';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { decodeJwt } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';
import { microprofile } from './microprofile-contract.mjs';

const mp = 'microprofile-jwt',
  service = 'service_account';
async function store(t) {
  const dir = await mkdtemp(join(tmpdir(), 'mp-scopes-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(dir, 'db.sqlite') };
}
test('MicroProfile JWT, service account claims and built-in templates match Java', async (t) => {
  const { admin } = await fixture(t);
  await microprofile(admin);
});
test('A scope upgrade preserves custom definitions and client assignments', async (t) => {
  const storage = await store(t);
  const { admin, server, bootstrapAdmin } = await fixture(null, { storage });
  const secret = randomUUID();
  let app;
  try {
    await tenant(admin);
    app = await admin.clients.create({ clientId: 'older', serviceAccountsEnabled: true, secret });
    await admin.realms.create({ realm: 'custom', enabled: true });
    admin.setConfig({ realmName: 'custom' });
    for (const s of (await admin.clientScopes.find()).filter((c) => [mp, service].includes(c.name))) {
      await admin.clientScopes.update({ id: s.id }, { ...s, description: 'custom', protocolMappers: [] });
    }
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename);
  try {
    const { id } = db.prepare("SELECT id FROM realms WHERE name='teams'").get();
    db.prepare("DELETE FROM entities WHERE realm=? AND kind='scope' AND name IN (?,?)").run(id, mp, service);
    db.prepare("DELETE FROM knex_migrations WHERE name='068-application-scopes'").run();
    const write = db.prepare('UPDATE entities SET data=? WHERE id=?');
    for (const row of db.prepare("SELECT id,data FROM entities WHERE kind='client' AND realm=?").all(id)) {
      const client = JSON.parse(row.data);
      client.defaultClientScopes = client.defaultClientScopes.filter((s) => s !== service);
      client.optionalClientScopes = client.optionalClientScopes.filter((s) => s !== mp);
      write.run(JSON.stringify(client), row.id);
    }
  } finally {
    db.close();
  }
  const next = await fixture(t, { storage, bootstrapAdmin });
  next.admin.setConfig({ realmName: 'teams' });
  const clients = next.admin.clients;
  const old = await clients.findOne(app);
  assert.ok(!old.defaultClientScopes.includes(service));
  assert.ok(!old.optionalClientScopes.includes(mp));
  await clients.update(app, { ...old, description: 'updated' });
  assert.ok(!(await clients.findOne(app)).defaultClientScopes.includes(service));
  const endpoint = next.baseUrl + '/realms/teams/protocol/openid-connect/token';
  const issue = (scope) =>
    post(endpoint, { client_id: 'older', client_secret: secret, grant_type: 'client_credentials', scope });
  assert.equal((await (await issue(mp)).json()).error, 'invalid_scope');
  assert.equal(decodeJwt((await (await issue('openid')).json()).access_token).clientAddress, undefined);
  const recent = await clients.findOne(
    await clients.create({ clientId: 'recent', serviceAccountsEnabled: true }),
  );
  assert.ok(recent.defaultClientScopes.includes(service));
  assert.ok(recent.optionalClientScopes.includes(mp));
  next.admin.setConfig({ realmName: 'custom' });
  const entries = (await next.admin.clientScopes.find()).filter((c) => [mp, service].includes(c.name));
  assert.equal(entries.length, 2);
  for (const s of entries) {
    assert.equal(s.description, 'custom');
    assert.deepEqual(s.protocolMappers, []);
  }
});
test('Refreshing a service session after restart retains the original connection notes', async (t) => {
  const storage = await store(t);
  const { admin, server, bootstrapAdmin, baseUrl } = await fixture(null, { storage });
  const client_id = 'durable',
    client_secret = randomUUID();
  const token = async (url, data) => {
    const r = await post(url + '/realms/teams/protocol/openid-connect/token', {
      client_id,
      client_secret,
      ...data,
    });
    assert.equal(r.status, 200);
    return r.json();
  };
  let grant;
  try {
    await tenant(admin);
    await admin.clients.create({
      clientId: client_id,
      secret: client_secret,
      serviceAccountsEnabled: true,
      attributes: { 'client_credentials.use_refresh_token': 'true' },
    });
    grant = await token(baseUrl, { grant_type: 'client_credentials', scope: 'openid ' + mp });
  } finally {
    await server.close();
  }
  const next = await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) });
  const renewed = await token(next.baseUrl, {
    grant_type: 'refresh_token',
    refresh_token: grant.refresh_token,
  });
  for (const jwt of [renewed.access_token, renewed.id_token]) {
    const claims = decodeJwt(jwt);
    assert.equal(claims.client_id, client_id);
    assert.equal(claims.clientHost, '127.0.0.1');
    assert.equal(claims.clientAddress, '127.0.0.1');
    assert.equal(claims.upn, 'service-account-durable');
    assert.equal(claims.sid, grant.session_state);
  }
});

test('Realm transfer preserves explicitly removed service account and MicroProfile assignments', async (t) => {
  const { admin } = await fixture(t);
  await tenant(admin);
  const app = await admin.clients.create({ clientId: 'private', serviceAccountsEnabled: true });
  const scopes = await admin.clientScopes.find();
  const scopeId = (name) => scopes.find((s) => s.name === name).id;
  await admin.clients.delDefaultClientScope({ ...app, clientScopeId: scopeId(service) });
  await admin.clients.delOptionalClientScope({ ...app, clientScopeId: scopeId(mp) });
  const snapshot = await admin.realms.export({
    realm: 'teams',
    exportClients: true,
    exportGroupsAndRoles: true,
  });
  await admin.realms.create({ ...snapshot, realm: 'transfer' });
  admin.setConfig({ realmName: 'transfer' });
  const [saved] = await admin.clients.find({ clientId: 'private' });
  assert.ok(saved.serviceAccountsEnabled);
  assert.ok(!saved.defaultClientScopes.includes(service));
  assert.ok(!saved.optionalClientScopes.includes(mp));
  await admin.clients.update({ id: saved.id }, { serviceAccountsEnabled: false });
  await admin.clients.update({ id: saved.id }, { serviceAccountsEnabled: true });
  assert.ok((await admin.clients.findOne({ id: saved.id })).defaultClientScopes.includes(service));
});
