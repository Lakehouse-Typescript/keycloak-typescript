import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { decodeJwt, decodeProtectedHeader, jwtVerify, createLocalJWKSet } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';
import { dockerContract } from './docker-contract.mjs';
import { parse } from 'yaml';

const realm = 'teams',
  protocol = 'docker-v2',
  service = 'localhost:5000',
  scope = 'repository:tools/api:pull';
const options = { features: ['docker'] },
  client = { protocol, clientId: service };
const mapper = { protocol, protocolMapper: 'docker-v2-allow-all-mapper', name: 'Allow All', config: {} };
const invalid = (e) => e.response?.status === 400;
const request = (base, password, params = { service, scope }) =>
  fetch(base + '/realms/teams/protocol/docker-v2/auth?' + new URLSearchParams(params), {
    headers: { authorization: 'Basic ' + Buffer.from('alice:' + password).toString('base64') },
  });
async function token(base, password) {
  const r = await request(base, password);
  assert.equal(r.status, 200);
  assert.ok(r.headers.get('cache-control').includes('no-store'));
  return (await r.json()).token;
}
async function storageFor(t) {
  const dir = await mkdtemp(join(tmpdir(), 'docker-flow-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(dir, 'realm.db') };
}

test('Docker Registry v2 signs transient grants and provides matching registry installation files', async (t) => {
  const { admin } = await fixture(t, { ...options, dockerDefaultAllowAll: true });
  await dockerContract(admin);
});
test('Docker endpoints, clients, scopes and metadata are opt-in per server', async (t) => {
  const enabled = await fixture(t, options),
    disabled = await fixture(t);
  const { admin, baseUrl } = disabled;
  const { password } = await tenant(admin);
  assert.equal((await request(baseUrl, password)).status, 404);
  const info = await admin.serverInfo.find();
  assert.equal(info.features.find((f) => f.name === 'DOCKER').enabled, false);
  assert.equal(info.clientInstallations[protocol], undefined);
  await assert.rejects(admin.clients.create(client), invalid);
  await assert.rejects(admin.clientScopes.create({ name: 'registry', protocol }), invalid);
  assert.ok((await enabled.admin.clients.create(client)).id);
});
test('Registry grants require an explicit mapper on the client or an assigned default scope', async (t) => {
  const { admin, baseUrl } = await fixture(t, { features: ['docker:v1'] });
  const { password, id } = await tenant(admin);
  const app = await admin.clients.create(client);
  const access = async () => decodeJwt(await token(baseUrl, password)).access;
  assert.deepEqual(await access(), []);
  const s = await admin.clientScopes.create({ name: 'registry', protocol, protocolMappers: [mapper] });
  const bind = { id: app.id, clientScopeId: s.id };
  await admin.clients.addDefaultClientScope(bind);
  assert.deepEqual(await access(), [{ type: 'repository', name: 'tools/api', actions: ['pull'] }]);
  await admin.clients.delDefaultClientScope(bind);
  assert.deepEqual(await access(), []);
  await assert.rejects(
    admin.clients.addProtocolMapper(app, { ...mapper, protocolMapper: 'oidc-usermodel-property-mapper' }),
    invalid,
  );
  await assert.rejects(
    admin.clients.create({
      clientId: 'unused',
      protocolMappers: [{ ...mapper, protocol: 'openid-connect' }],
    }),
    invalid,
  );
  await assert.rejects(admin.clients.update(app, { serviceAccountsEnabled: true }), invalid);
  assert.equal((await request(baseUrl, password, { service: 'admin-cli' })).status, 400);
  assert.equal(
    (
      await post(baseUrl + '/realms/teams/protocol/openid-connect/token', {
        grant_type: 'password',
        client_id: service,
        username: 'alice',
        password,
      })
    ).status,
    401,
  );
  await admin.clients.update(app, { enabled: false });
  assert.equal((await request(baseUrl, password)).status, 400);
  await admin.clients.update(app, { enabled: true });
  await admin.users.update({ id }, { enabled: false });
  assert.equal((await request(baseUrl, password)).status, 401);
  await admin.users.update({ id }, { enabled: true, emailVerified: false });
  await admin.realms.update({ realm }, { verifyEmail: true });
  assert.equal((await request(baseUrl, password)).status, 401);
  assert.deepEqual(await admin.users.listSessions({ id }), []);
});
test('Registry tokens follow active RS256 key, realm lifetime and authentication binding', async (t) => {
  const { admin, baseUrl } = await fixture(t, options);
  const { password } = await tenant(admin);
  const { id: parentId } = await admin.realms.findOne({ realm });
  await admin.clients.create(client);
  await admin.authenticationManagement.copyFlow({ flow: 'docker auth', newName: 'Registry' });
  await admin.realms.update({ realm }, { dockerAuthenticationFlow: 'Registry', accessTokenLifespan: 75 });
  await assert.rejects(admin.realms.update({ realm }, { dockerAuthenticationFlow: 'direct grant' }), invalid);
  await assert.rejects(admin.realms.update({ realm }, { browserFlow: 'Registry' }), invalid);
  const prior = await token(baseUrl, password);
  await admin.components.create({
    parentId,
    providerType: 'org.keycloak.keys.KeyProvider',
    providerId: 'rsa-generated',
    name: 'next',
    config: { priority: ['200'], algorithm: ['RS256'] },
  });
  const next = await token(baseUrl, password),
    { kid } = decodeProtectedHeader(next);
  assert.notEqual(kid, decodeProtectedHeader(prior).kid);
  const keys = await admin.realms.getKeys({ realm });
  const issuer = baseUrl + '/realms/teams';
  const jwks = await (await fetch(issuer + '/protocol/openid-connect/certs')).json();
  const key = jwks.keys.find((k) => k.kid === keys.active.RS256);
  const { payload } = await jwtVerify(next, createLocalJWKSet({ keys: [{ ...key, kid }] }), {
    issuer,
    audience: service,
    algorithms: ['RS256'],
  });
  assert.equal(payload.exp - payload.iat, 75);
});
test('Installation snippets preserve punctuation in service names', async (t) => {
  const { admin, baseUrl } = await fixture(t, options);
  await tenant(admin);
  const name = "registry's $local",
    app = await admin.clients.create({ ...client, clientId: name });
  const download = async (type) => {
    const r = await fetch(
      baseUrl + '/admin/realms/teams/clients/' + app.id + '/installation/providers/docker-v2-' + type,
      { headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
    );
    assert.equal(r.status, 200);
    return r.text();
  };
  assert.equal(parse(await download('registry-config-file')).auth.token.service, name);
  assert.ok(
    (await download('variable-override')).includes("REGISTRY_AUTH_TOKEN_SERVICE='registry'\\''s $local'"),
  );
});
test('SQLite upgrades and realm imports preserve an earlier custom flow named docker auth', async (t) => {
  const storage = await storageFor(t);
  const first = await fixture(null, { storage, ...options });
  let password;
  try {
    ({ password } = await tenant(first.admin));
    await first.admin.clients.create({ ...client, protocolMappers: [mapper] });
    await first.admin.authenticationManagement.copyFlow({ flow: 'browser', newName: 'Legacy' });
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    const row = db
      .prepare('select id,settings,data from realms join realm_authentication on id=realm where name=?')
      .get(realm);
    const state = JSON.parse(row.data),
      settings = JSON.parse(row.settings);
    delete settings.dockerAuthenticationFlow;
    state.flows = state.flows.filter((f) => f.alias !== 'docker auth');
    state.flows.find((f) => f.alias === 'Legacy').alias = 'docker auth';
    settings.browserFlow = 'docker auth';
    db.prepare('update realm_authentication set data=? where realm=?').run(JSON.stringify(state), row.id);
    db.prepare('update realms set settings=? where id=?').run(JSON.stringify(settings), row.id);
    assert.equal(
      db.prepare('delete from knex_migrations where name=?').run('065-docker-authentication').changes,
      1,
    );
  } finally {
    db.close();
  }
  const { admin, baseUrl } = await fixture(t, { storage, ...options, bootstrapAdmin: first.bootstrapAdmin });
  assert.equal(decodeJwt(await token(baseUrl, password)).access[0].name, 'tools/api');
  admin.setConfig({ realmName: realm });
  const snapshot = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: false });
  assert.equal(snapshot.browserFlow, 'docker auth');
  assert.equal(snapshot.dockerAuthenticationFlow, 'docker auth built-in');
  for (const copy of ['upgraded', 'legacy']) {
    if (copy === 'legacy') {
      delete snapshot.dockerAuthenticationFlow;
      snapshot.authenticationFlows = snapshot.authenticationFlows.filter(
        (f) => f.alias !== 'docker auth built-in',
      );
    }
    await admin.realms.create({ ...snapshot, realm: copy });
    admin.setConfig({ realmName: copy });
    const imported = await admin.realms.findOne({ realm: copy });
    assert.equal(imported.browserFlow, 'docker auth');
    assert.equal(imported.dockerAuthenticationFlow, 'docker auth built-in');
    const [restored] = await admin.clients.find({ clientId: service });
    assert.equal(restored.protocol, protocol);
    assert.equal(
      (await admin.clients.findOne({ id: restored.id })).protocolMappers[0].protocolMapper,
      mapper.protocolMapper,
    );
  }
});
