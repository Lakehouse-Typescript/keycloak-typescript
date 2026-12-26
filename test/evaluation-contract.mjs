import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { audienceMapper } from './exchange.mjs';

const protocol = 'openid-connect';
const has = (rows, id) => rows.some((r) => r.id === id);
export async function evaluationContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'preview-' + randomUUID();
  const alice = await tenant(admin, realm);
  const prefix = baseUrl + '/admin/realms/' + realm;
  const issuer = baseUrl + '/realms/' + realm;
  async function request(path, method = 'GET', body, status) {
    const response = await fetch(prefix + path, {
      method,
      headers: {
        authorization: 'Bearer ' + (await admin.getAccessToken()),
        'content-type': 'application/json',
      },
      body: JSON.stringify(body),
    });
    if (status) assert.equal(response.status, status, method + ' ' + path);
    else assert.ok(response.ok, method + ' ' + path + ' returned ' + response.status);
    if (!response.ok) return;
    if (response.status === 201) return new URL(response.headers.get('location')).pathname.split('/').at(-1);
    if (response.status !== 204) return response.json();
  }
  try {
    const clientId = 'viewer';
    const { id } = await admin.clients.create({
      clientId,
      enabled: true,
      publicClient: true,
      directAccessGrantsEnabled: true,
      fullScopeAllowed: false,
      webOrigins: ['https://viewer.example'],
      protocolMappers: [audienceMapper('ledger')],
    });
    const api = await admin.clients.create({ clientId: 'ledger', enabled: true });
    await admin.clients.create({ clientId: 'other', enabled: true });
    const sid = await request(
      '/client-templates',
      'POST',
      { name: 'finance', protocol, attributes: { 'include.in.token.scope': 'true' } },
      201,
    );
    const legacy = '/client-templates/' + sid;
    assert.ok(has(await request('/client-templates'), sid));
    const scope = await request(legacy);
    assert.equal(scope.name, 'finance');
    await request(legacy, 'PUT', { ...scope, description: 'Financial reporting' });
    assert.equal((await admin.clientScopes.findOne({ id: sid })).description, 'Financial reporting');
    const available = await admin.clients.listAvailableClientScopes({ id });
    assert.ok(has(available, sid));
    assert.ok(available.some((s) => s.name === 'email'));
    for (const item of available) {
      assert.equal(item.protocolMappers, undefined);
      assert.equal(typeof item.attributes['is.parameterized.scope'], 'string');
    }
    const mapper = {
      name: 'tier',
      protocol,
      protocolMapper: 'oidc-hardcoded-claim-mapper',
      config: {
        'claim.name': 'tier',
        'claim.value': 'draft',
        'jsonType.label': 'String',
        'access.token.claim': 'true',
        'id.token.claim': 'true',
        'userinfo.token.claim': 'true',
      },
    };
    const hidden = await admin.clientScopes.create({
      name: 'internal',
      protocol,
      attributes: { 'include.in.token.scope': 'false' },
    });
    await admin.clientScopes.addProtocolMapper(
      { id: hidden.id },
      {
        ...mapper,
        name: 'locale source',
        config: { ...mapper.config, 'claim.name': 'locale_source', 'claim.value': 'account' },
      },
    );
    await admin.clients.addDefaultClientScope({ id, clientScopeId: hidden.id });
    const m = legacy + '/protocol-mappers';
    await request(m + '/models', 'POST', mapper);
    const [saved] = await request(m + '/models');
    const model = m + '/models/' + saved.id;
    assert.equal((await request(model)).config['claim.value'], 'draft');
    await request(model, 'PUT', { ...saved, config: { ...mapper.config, 'claim.value': 'analyst' } });
    await request(m + '/add-models', 'POST', [
      {
        ...mapper,
        name: 'flag',
        config: {
          ...mapper.config,
          'claim.name': 'flag',
          'claim.value': 'ok',
          'id.token.claim': 'false',
          'userinfo.token.claim': 'false',
        },
      },
    ]);
    assert.equal((await request(m + '/protocol/' + protocol)).length, 2);
    await admin.clients.addOptionalClientScope({ id, clientScopeId: sid });
    const list = (scope) => admin.clients.evaluateListProtocolMapper({ id, scope });
    const basic = await list('openid unknown');
    assert.ok(!basic.some((row) => row.mapperId === saved.id));
    for (const name of [
      'username',
      'full name',
      'realm roles',
      'client roles',
      'email verified',
      'sub',
      'acr loa level',
      'allowed web origins',
    ])
      assert.ok(
        basic.some((row) => row.mapperName === name && row.containerType === 'client-scope'),
        name,
      );
    const dedicated = basic.find((row) => row.mapperName === 'aud-ledger');
    assert.equal(dedicated.containerId, id);
    assert.equal(dedicated.containerName, '');
    assert.equal(dedicated.containerType, 'client');
    const row = (await list('finance finance')).filter((row) => row.mapperId === saved.id);
    assert.equal(row.length, 1);
    assert.equal(row[0].containerName, 'finance');
    assert.equal(row[0].containerId, sid);
    assert.equal(row[0].protocolMapper, mapper.protocolMapper);
    await admin.roles.create({ name: 'review' });
    const review = await admin.roles.findOneByName({ name: 'review' });
    await admin.clients.createRole({ id: api.id, name: 'reports' });
    const reports = await admin.clients.findRole({ id: api.id, roleName: 'reports' });
    await admin.clients.createRole({ id, name: 'own' });
    const own = await admin.clients.findRole({ id, roleName: 'own' });
    const permissions = (roleContainer, type, scope) =>
      admin.clients.evaluatePermission({ id, roleContainer, type, scope });
    assert.ok(has(await permissions(id, 'granted'), own.id));
    const mappings = legacy + '/scope-mappings';
    for (const [path, role, container] of [
      ['realm', review, realm],
      ['clients/' + api.id, reports, api.id],
    ]) {
      const route = mappings + '/' + path;
      assert.ok(has(await request(route + '/available'), role.id));
      await request(route, 'POST', [role]);
      assert.ok(has(await request(route), role.id));
      assert.ok(has(await request(route + '/composite'), role.id));
      assert.ok(has(await permissions(container, 'not-granted', 'openid'), role.id));
      assert.ok(has(await permissions(container, 'granted', 'finance'), role.id));
      assert.ok(!has(await permissions(container, 'not-granted', 'finance'), role.id));
    }
    const mapped = await request(mappings);
    assert.ok(has(mapped.realmMappings, review.id));
    assert.ok(has(mapped.clientMappings.ledger.mappings, reports.id));
    const input = { id, userId: alice.id, scope: 'openid finance' };
    const preview = () => admin.clients.evaluateGenerateAccessToken(input);
    const denied = await preview();
    assert.equal(denied.tier, undefined);
    assert.ok(!denied.scope.split(' ').includes('finance'));
    await admin.roles.createComposite({ roleId: review.id }, [reports]);
    await admin.users.addRealmRoleMappings({ id: alice.id, roles: [review] });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: id, roles: [own] });
    const access = await preview();
    assert.equal(access.iss, issuer);
    assert.equal(access.azp, clientId);
    assert.equal(access.sub, alice.id);
    assert.equal(access.typ, 'Bearer');
    assert.ok(access.jti && access.sid && access.exp > access.iat);
    assert.equal(access.tier, 'analyst');
    assert.equal(access.flag, 'ok');
    assert.deepEqual(access.realm_access.roles, ['review']);
    assert.deepEqual(access.resource_access.ledger.roles, ['reports']);
    assert.deepEqual(access.resource_access.viewer.roles, ['own']);
    assert.deepEqual(access['allowed-origins'], ['https://viewer.example']);
    assert.ok(access.scope.split(' ').includes('finance'));
    const identity = await admin.clients.evaluateGenerateIdToken(input);
    assert.equal(identity.typ, 'ID');
    assert.equal(identity.aud, clientId);
    assert.equal(identity.at_hash, undefined);
    const info = await admin.clients.evaluateGenerateUserInfo(input);
    for (const payload of [info, identity]) {
      assert.equal(payload.sub, alice.id);
      assert.equal(payload.tier, 'analyst');
      assert.equal(payload.flag, undefined);
      assert.equal(payload.email, 'alice@example.org');
      assert.equal(payload.name, 'A B');
      assert.equal(payload.preferred_username, 'alice');
    }
    assert.equal(info.sid, undefined);
    assert.ok(!access.scope.split(' ').includes('internal'));
    for (const value of [access, identity, info]) assert.equal(value.locale_source, 'account');
    const path = '/clients/' + id + '/evaluate-scopes/';
    await request(path + 'generate-example-access-token', 'GET', undefined, 404);
    await request(
      path + 'generate-example-id-token?userId=' + alice.id + '&audience=other',
      'GET',
      undefined,
      404,
    );
    await request(path + 'scope-mappings/missing/granted', 'GET', undefined, 404);
    const selected = await admin.clients.evaluateGenerateAccessToken({ ...input, audience: 'ledger' });
    assert.deepEqual([selected.aud].flat(), ['ledger']);
    assert.equal(selected.resource_access.viewer, undefined);
    assert.equal((await request('/clients/' + id + '/session-count')).count, 0);
    const endpoint = issuer + '/protocol/openid-connect/';
    const response = await post(endpoint + 'token', {
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      client_id: clientId,
      scope: input.scope,
    });
    assert.equal(response.status, 200);
    const { access_token, id_token } = await response.json();
    const keys = createRemoteJWKSet(new URL(endpoint + 'certs'));
    for (const [raw, example] of [
      [access_token, access],
      [id_token, identity],
    ]) {
      const { payload } = await jwtVerify(raw, keys, { issuer });
      for (const field of [
        'sub',
        'iss',
        'tier',
        'flag',
        'email',
        'name',
        'realm_access',
        'resource_access',
        'aud',
        'typ',
      ])
        assert.deepEqual(payload[field], example[field], field);
      assert.notEqual(payload.sid, example.sid);
    }
    const actual = await fetch(endpoint + 'userinfo', {
      headers: { authorization: 'Bearer ' + access_token },
    });
    assert.equal(actual.status, 200);
    assert.deepEqual(await actual.json(), info);
    await request(mappings + '/clients/' + api.id, 'DELETE', [reports]);
    await request(mappings + '/realm', 'DELETE', [review]);
    await request(model, 'DELETE');
    assert.equal((await preview()).tier, undefined);
    await request(legacy, 'DELETE');
    assert.ok(!has(await admin.clientScopes.find(), sid));
    return { evaluation: 'ok', templates: 'ok', claims: 'ok' };
  } finally {
    admin.setConfig({ realmName: 'master' });
    await admin.realms.del({ realm });
  }
}
