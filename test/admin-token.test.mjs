import { test } from 'node:test';
import assert from 'node:assert/strict';
import Database from 'better-sqlite3';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { decodeJwt } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';
import { adminTokens } from './admin-token-contract.mjs';

const setting = 'client.use.lightweight.access.token.enabled';
test('Admin API audiences, lightweight grants, refresh, scope assignments and live role changes match Java', async (t) => {
  const { admin } = await fixture(t);
  await adminTokens(admin);
});
test('Upgrading old built-in clients retains an explicit format, scope assignments and custom settings', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'admin-api-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'directory.sqlite') };
  const first = await fixture(null, { storage });
  const { bootstrapAdmin } = first;
  let user;
  try {
    user = await tenant(first.admin);
    const [cli] = await first.admin.clients.find({ clientId: 'admin-cli' });
    await first.admin.clients.update(
      { id: cli.id },
      { name: 'Operators', attributes: { [setting]: 'false', 'operator.setting': 'yes' } },
    );
    await first.admin.clientScopes.create({ name: 'company', protocol: 'openid-connect' });
    const company = (await first.admin.clientScopes.find()).find((c) => c.name === 'company');
    await first.admin.clients.addOptionalClientScope({ id: cli.id, clientScopeId: company.id });
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      "DELETE FROM knex_migrations WHERE name='067-admin-api-audience'; DELETE FROM entities WHERE kind='scope' AND name='kc-admin-api';",
    );
    const save = db.prepare('UPDATE entities SET data=? WHERE id=?');
    for (const row of db
      .prepare(
        "SELECT id,data FROM entities WHERE kind='client' AND name IN ('admin-cli','security-admin-console')",
      )
      .all()) {
      const c = JSON.parse(row.data);
      c.defaultClientScopes = c.defaultClientScopes.filter((s) => s !== 'kc-admin-api');
      if (c.name !== 'Operators') delete c.attributes[setting];
      delete c.attributes['pkce.code.challenge.method'];
      save.run(JSON.stringify(c), row.id);
    }
  } finally {
    db.close();
  }
  const { admin, baseUrl } = await fixture(t, { storage, bootstrapAdmin });
  const p = decodeJwt(await admin.getAccessToken());
  assert.equal(p.sub, undefined);
  assert.equal(p.aud, baseUrl + '/admin/realms/master');
  assert.equal((await admin.realms.findOne({ realm: 'teams' })).realm, 'teams');
  admin.setConfig({ realmName: 'teams' });
  const [cli] = await admin.clients.find({ clientId: 'admin-cli' });
  assert.equal(cli.attributes[setting], 'false');
  assert.equal(cli.attributes['operator.setting'], 'yes');
  assert.equal(cli.name, 'Operators');
  assert.ok(cli.optionalClientScopes.includes('company'));
  assert.equal(cli.defaultClientScopes.filter((n) => n === 'kc-admin-api').length, 1);
  const result = await post(baseUrl + '/realms/teams/protocol/openid-connect/token', {
    username: 'alice',
    password: user.password,
    client_id: 'admin-cli',
    grant_type: 'password',
  });
  assert.equal(result.status, 200);
  const payload = decodeJwt((await result.json()).access_token);
  assert.equal(payload.sub, user.id);
  assert.ok(payload.aud.includes(baseUrl + '/admin/realms/teams'));
  const [consoleClient] = await admin.clients.find({ clientId: 'security-admin-console' });
  assert.equal(consoleClient.attributes[setting], 'true');
  assert.equal(consoleClient.attributes['pkce.code.challenge.method'], 'S256');
});
test('Older realm exports gain the admin audience while existing optional assignments survive import', async (t) => {
  const { admin } = await fixture(t);
  await tenant(admin);
  const snapshot = await admin.realms.export({
    realm: 'teams',
    exportClients: true,
    exportGroupsAndRoles: true,
  });
  const original = snapshot.clients.find((c) => c.clientId === 'admin-cli');
  original.defaultClientScopes = original.defaultClientScopes.filter((s) => s !== 'kc-admin-api');
  original.optionalClientScopes.push('kc-admin-api');
  original.attributes[setting] = 'false';
  for (const legacy of [false, true]) {
    const realm = legacy ? 'older' : 'custom';
    const copy = structuredClone(snapshot);
    if (legacy) {
      copy.clientScopes = copy.clientScopes.filter((s) => s.name !== 'kc-admin-api');
      for (const c of copy.clients) {
        for (const field of ['defaultClientScopes', 'optionalClientScopes'])
          if (c[field]) c[field] = c[field].filter((s) => s !== 'kc-admin-api');
      }
    }
    await admin.realms.create({ ...copy, realm });
    admin.setConfig({ realmName: realm });
    const [cli] = await admin.clients.find({ clientId: 'admin-cli' });
    assert.equal(cli.defaultClientScopes.includes('kc-admin-api'), legacy);
    assert.equal(cli.optionalClientScopes.includes('kc-admin-api'), !legacy);
    assert.equal(cli.attributes[setting], 'false');
  }
});
test('A signed audience and visible admin scope are both required', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { id, password } = await tenant(admin);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  await admin.users.addClientRoleMappings({
    id,
    clientUniqueId: management.id,
    roles: [await admin.clients.findRole({ id: management.id, roleName: 'view-users' })],
  });
  const issuer = baseUrl + '/realms/teams',
    api = baseUrl + '/admin/realms/teams';
  const scope = (await admin.clientScopes.find()).find((s) => s.name === 'kc-admin-api');
  const login = async () => {
    const r = await post(issuer + '/protocol/openid-connect/token', {
      username: 'alice',
      password,
      client_id: 'admin-cli',
      grant_type: 'password',
    });
    assert.equal(r.status, 200);
    const { access_token } = await r.json();
    const res = await fetch(api + '/users', { headers: { authorization: 'Bearer ' + access_token } });
    assert.equal(res.status, 401);
    return decodeJwt(access_token);
  };
  await admin.clientScopes.update(
    { id: scope.id },
    { ...scope, attributes: { ...scope.attributes, 'include.in.token.scope': 'false' } },
  );
  const hidden = await login();
  assert.equal(hidden.aud, api);
  assert.ok(!hidden.scope.split(' ').includes('kc-admin-api'));
  await admin.clientScopes.update({ id: scope.id }, { ...scope, protocolMappers: [] });
  const missing = await login();
  assert.equal(missing.aud, undefined);
  assert.ok(missing.scope.split(' ').includes('kc-admin-api'));
});
