import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { decodeJwt } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';
import { parameterizedScopes } from './parameterized-scopes-contract.mjs';

const features = ['parameterized-scopes'];
const attributes = {
  'is.parameterized.scope': 'true',
  'parameterized.scope.type': 'string',
  'include.in.token.scope': 'true',
};
const reject400 = (err) => err.response?.status === 400;
const mapper = (name, type = 'parameterized-scope') => ({
  protocol: 'openid-connect',
  name,
  protocolMapper: 'oidc-' + type + '-mapper',
  config: {
    'user.attribute': 'firstName',
    'claim.name': name,
    'jsonType.label': 'String',
    'access.token.claim': 'true',
    'introspection.token.claim': 'true',
  },
});
test('Parameterized scopes, mapped values, previews and validation match Keycloak', async (t) => {
  const { admin } = await fixture(t, { features });
  await parameterizedScopes(admin);
});
test('Preview configuration is isolated per server and scope defaults are checked on each write path', async (t) => {
  const enabled = await fixture(t, { features: ['parameterized-scopes:v1'] });
  const disabled = await fixture(t);
  const model = { name: 'bucket', protocol: 'openid-connect', attributes };
  for (const server of [enabled, disabled]) await tenant(server.admin);
  const meta = await disabled.admin.serverInfo.find();
  assert.equal(meta.features.find((f) => f.name === 'PARAMETERIZED_SCOPES').enabled, false);
  assert.deepEqual(meta.parameterizedScopeTypes, []);
  assert.ok(!meta.protocolMapperTypes['openid-connect'].some((m) => m.id.includes('parameterized')));
  await assert.rejects(() => disabled.admin.clientScopes.create(model), reject400);
  const { admin } = enabled;
  const scope = await admin.clientScopes.create(model);
  await assert.rejects(
    () => admin.clients.create({ clientId: 'incorrect', defaultClientScopes: ['bucket'] }),
    reject400,
  );
  const realmDefault = async (s) =>
    fetch(enabled.baseUrl + '/admin/realms/teams/default-default-client-scopes/' + s.id, {
      method: 'PUT',
      headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) },
    });
  assert.equal((await realmDefault(scope)).status, 400);
  const fixed = await admin.clientScopes.create({ name: 'fixed', protocol: 'openid-connect' });
  assert.equal((await realmDefault(fixed)).status, 204);
  await assert.rejects(() => admin.clientScopes.update(fixed, { ...model, name: 'fixed' }), reject400);
  const extra = await admin.clientScopes.create({ name: 'extra', protocol: 'openid-connect' });
  const app = await admin.clients.create({ clientId: 'app', defaultClientScopes: ['extra'] });
  await assert.rejects(() => admin.clientScopes.update(extra, { ...model, name: 'extra' }), reject400);
  await admin.clients.delDefaultClientScope({ ...app, clientScopeId: extra.id });
  await admin.clientScopes.update(extra, { ...model, name: 'extra' });
  await admin.clients.addOptionalClientScope({ ...app, clientScopeId: extra.id });
  const snapshot = await admin.realms.export({
    realm: 'teams',
    exportClients: true,
    exportGroupsAndRoles: true,
  });
  await admin.realms.create({ ...snapshot, realm: 'restored' });
  admin.setConfig({ realmName: 'restored' });
  const [copy] = await admin.clients.find({ clientId: 'app' });
  assert.ok(copy.optionalClientScopes.includes('extra'));
  const restored = (await admin.clientScopes.find()).find((s) => s.name === 'extra');
  assert.equal(restored.attributes['parameterized.scope.type'], 'string');
  await assert.rejects(
    () => admin.realms.create({ ...snapshot, realm: 'invalid', defaultDefaultClientScopes: ['bucket'] }),
    reject400,
  );
});
test('A refresh after restart only resolves previously approved account IDs and scope definitions', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'scope-parameters-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'store.sqlite') };
  const first = await fixture(null, { features, storage });
  const { admin, bootstrapAdmin, baseUrl } = first;
  const credentials = { client_id: 'reports', client_secret: randomUUID() };
  const token = async (fields) => {
    const response = await post(baseUrl + '/realms/teams/protocol/openid-connect/token', {
      ...credentials,
      ...fields,
    });
    assert.equal(response.status, 200);
    return response.json();
  };
  const issue = async (password, scope) =>
    token({ grant_type: 'password', username: 'alice', password, scope: 'openid ' + scope });
  const refresh = async (grant) => token({ grant_type: 'refresh_token', refresh_token: grant.refresh_token });
  const definitions = {
    name: 'report',
    attributes,
    protocol: 'openid-connect',
    protocolMappers: [mapper('report')],
  };
  const username = {
    name: 'person',
    attributes: {
      ...attributes,
      'parameterized.scope.type': 'username',
      'parameterized.scope.allow.user.data': 'true',
    },
    protocol: 'openid-connect',
    protocolMappers: [mapper('person'), mapper('firstName', 'parameterized-scope-user-property')],
  };
  const requested = 'person:bob report:april';
  let app, bob, report, initial, password;
  try {
    ({ password } = await tenant(admin));
    bob = await admin.users.create({ username: 'bob', firstName: 'Original', enabled: true });
    app = await admin.clients.create({
      clientId: credentials.client_id,
      secret: credentials.client_secret,
      directAccessGrantsEnabled: true,
    });
    report = await admin.clientScopes.create(definitions);
    for (const scope of [report, await admin.clientScopes.create(username)])
      await admin.clients.addOptionalClientScope({ ...app, clientScopeId: scope.id });
    initial = await issue(password, requested);
    assert.deepEqual(decodeJwt(initial.access_token).firstName, ['Original']);
  } finally {
    await first.server.close();
  }
  const next = await fixture(t, { storage, features, bootstrapAdmin, port: Number(new URL(baseUrl).port) });
  next.admin.setConfig({ realmName: 'teams' });
  const before = await refresh(initial);
  assert.deepEqual(decodeJwt(before.access_token).person, ['bob']);
  await next.admin.users.del(bob);
  await next.admin.users.create({ username: 'bob', firstName: 'Replacement', enabled: true });
  await next.admin.clientScopes.del(report);
  const newReport = await next.admin.clientScopes.create(definitions);
  await next.admin.clients.addOptionalClientScope({ ...app, clientScopeId: newReport.id });
  const after = decodeJwt((await refresh(before)).access_token);
  for (const key of ['person', 'firstName', 'report']) assert.equal(after[key], undefined);
  assert.ok(!after.scope.includes('person:') && !after.scope.includes('report:'));
  const fresh = decodeJwt((await issue(password, requested)).access_token);
  assert.deepEqual(fresh.firstName, ['Replacement']);
  assert.deepEqual(fresh.report, ['april']);
});
