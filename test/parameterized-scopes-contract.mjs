import { parameterMappers } from '../dist/claims/mapper-metadata.js';
import { parameterTypes } from '../dist/claims/parameterized-scopes.js';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { tenant, post } from './fixture.mjs';

export async function parameterizedScopes(admin) {
  const metadata = await admin.serverInfo.find();
  const realm = 'params-' + randomUUID();
  const { id, password } = await tenant(admin, realm);
  try {
    const issuer = admin.baseUrl + '/realms/' + realm;
    const oidc = issuer + '/protocol/openid-connect/';
    const requested = 'openid project:blue project:red version:14 check:TRUE code:ab';
    const credentials = { client_id: 'directory', client_secret: randomUUID() };
    const attributes = { 'allow.userinfo.with.lightweight.access.token': 'true' };
    const app = await admin.clients.create({
      clientId: credentials.client_id,
      secret: credentials.client_secret,
      enabled: true,
      directAccessGrantsEnabled: true,
      fullScopeAllowed: true,
      attributes,
      protocolMappers: [
        {
          name: 'service audience',
          protocolMapper: 'oidc-audience-mapper',
          protocol: 'openid-connect',
          config: {
            'access.token.claim': 'true',
            'introspection.token.claim': 'true',
            'lightweight.claim': 'true',
            'included.client.audience': credentials.client_id,
          },
        },
      ],
    });
    const issue = async (fields) => {
      const r = await post(oidc + 'token', { ...credentials, ...fields });
      assert.equal(r.status, 200);
      return r.json();
    };
    const login = (s = requested) => issue({ grant_type: 'password', username: 'alice', password, scope: s });
    const refresh = (grant) => issue({ grant_type: 'refresh_token', refresh_token: grant.refresh_token });
    const info = async (grant) => {
      const r = await fetch(oidc + 'userinfo', {
        headers: { authorization: 'Bearer ' + grant.access_token },
      });
      assert.equal(r.status, 200);
      return r.json();
    };
    const introspect = async (grant) => {
      const r = await post(oidc + 'token/introspect', { ...credentials, token: grant.access_token });
      assert.equal(r.status, 200);
      const body = await r.json();
      assert.equal(body.active, true);
      return body;
    };

    const definitions = async (
      name,
      type,
      jsonType = 'String',
      extra = {},
      mapper = 'oidc-parameterized-scope-mapper',
    ) => {
      const model = {
        name,
        protocol: 'openid-connect',
        attributes: {
          'is.parameterized.scope': 'true',
          'parameterized.scope.type': type,
          'include.in.token.scope': 'true',
          'display.on.consent.screen': 'true',
          ...extra,
        },
        protocolMappers: [
          {
            name: 'map ' + name,
            protocol: 'openid-connect',
            protocolMapper: mapper,
            config: {
              'claim.name': name,
              'jsonType.label': jsonType,
              'access.token.claim': 'true',
              'id.token.claim': 'true',
              'introspection.token.claim': 'true',
              'userinfo.token.claim': 'true',
            },
          },
        ],
      };
      await admin.clientScopes.create(model);
      const scope = (await admin.clientScopes.find()).find((s) => s.name === name);
      await admin.clients.addOptionalClientScope({ ...app, clientScopeId: scope.id });
      return scope;
    };
    const feature = metadata.features.find((f) => f.name === 'PARAMETERIZED_SCOPES');
    assert.equal(feature.enabled, true);
    assert.equal(feature.type, 'PREVIEW');
    const sort = (values) => values.toSorted((a, b) => a.name.localeCompare(b.name));
    assert.deepEqual(sort(metadata.parameterizedScopeTypes), sort(parameterTypes));
    assert.equal(metadata.parameterizedScopeTypes.length, 7);
    const signature = (providers) =>
      sort(providers).map(({ id, category, name, priority, properties }) => ({
        id,
        category,
        name,
        priority,
        fields: properties.map((p) => [p.name, p.type, p.defaultValue ?? null]),
      }));
    const mappers = metadata.protocolMapperTypes['openid-connect'].filter((p) =>
      p.id.startsWith('oidc-parameterized-scope-'),
    );
    assert.equal(mappers.length, 4);
    assert.deepEqual(signature(mappers), signature(parameterMappers));
    const project = await definitions('project', 'string');
    await definitions('version', 'integer', 'long');
    await definitions('check', 'boolean', 'boolean');
    await definitions('code', 'custom', 'String', { 'parameterized.scope.regexp': '[a-z]{2}' });
    await definitions('tag', 'string', 'String', { 'parameterized.scope.repeatable': 'false' });
    await definitions('project:priority', 'integer', 'long');
    await definitions('internal', 'string', 'String', { 'include.in.token.scope': 'false' });
    await definitions('target', 'string', 'String', {}, 'oidc-parameterized-scope-audience-mapper');
    const username = await definitions('person', 'username');
    const bob = await admin.users.create({
      username: 'bob',
      email: 'bob@example.org',
      enabled: true,
      firstName: 'Bob',
      lastName: 'User',
    });
    await definitions('delegate', 'user-delegation');
    await definitions('delegate:client', 'client-delegation');
    const reject400 = (err) => err.response?.status === 400;
    await assert.rejects(
      () => admin.clients.addDefaultClientScope({ ...app, clientScopeId: project.id }),
      reject400,
    );
    await assert.rejects(() => definitions('unsupported', 'unknown'), reject400);
    await assert.rejects(() => definitions('pattern', 'custom'), reject400);
    await assert.rejects(
      () => definitions('invalid-pattern', 'custom', 'String', { 'parameterized.scope.regexp': '[' }),
      reject400,
    );
    await assert.rejects(
      () =>
        definitions('long-pattern', 'custom', 'String', { 'parameterized.scope.regexp': 'x'.repeat(513) }),
      reject400,
    );
    const available = await admin.clients.listAvailableClientScopes(app);
    assert.equal(available.find((s) => s.id === project.id).attributes['is.parameterized.scope'], 'true');
    const inspect = (body, expected = true) => {
      assert.deepEqual(body.project?.toSorted(), expected ? ['blue', 'red'] : undefined);
      assert.deepEqual(body.version, expected ? [14] : undefined);
      assert.equal(body.check, expected ? true : undefined);
      assert.deepEqual(body.code, expected ? ['ab'] : undefined);
    };
    const current = await login();
    const visible = new Set(current.scope.split(' '));
    for (const name of requested.split(' ')) assert.ok(visible.has(name), name);
    assert.ok(!visible.has('project'));
    for (const grant of [current, await refresh(current)]) {
      inspect(decodeJwt(grant.access_token));
      inspect(decodeJwt(grant.id_token));
      inspect(await introspect(grant));
      inspect(await info(grant), false);
    }
    for (const fn of ['evaluateGenerateAccessToken', 'evaluateGenerateIdToken', 'evaluateGenerateUserInfo']) {
      const body = await admin.clients[fn]({ ...app, userId: id, scope: requested });
      inspect(body, fn !== 'evaluateGenerateUserInfo');
    }
    const invalid = async (scope) => {
      const response = await post(oidc + 'token', {
        ...credentials,
        grant_type: 'password',
        username: 'alice',
        password,
        scope,
      });
      assert.equal(response.status, 400, scope);
      assert.equal((await response.json()).error, 'invalid_scope', scope);
    };
    for (const scope of [
      'project',
      'project:',
      'PROJECT:blue',
      'project:' + 'x'.repeat(256),
      'project:priority:bad',
      'version:1.5',
      'version:9223372036854775808',
      'version:-9223372036854775809',
      'check:1',
      'check:true check:false',
      'tag:x tag:y',
      'code:abz',
      'code:1',
    ])
      await invalid(scope);
    const read = async (scope) => decodeJwt((await login('openid ' + scope)).access_token);
    const one = await read('project:one:two project:one:two version:+10 check:FALSE check:FALSE tag:ok');
    assert.deepEqual(one.project, ['one:two']);
    assert.deepEqual(one.version, [10]);
    assert.equal(one.check, false);
    assert.equal(one.tag, 'ok');
    const nested = await read('project:priority:12');
    assert.deepEqual(nested['project:priority'], [12]);
    assert.equal(nested.project, undefined);
    assert.deepEqual((await read('project:' + 'x'.repeat(255))).project, ['x'.repeat(255)]);
    const hidden = await login('openid internal:dev');
    assert.deepEqual(decodeJwt(hidden.access_token).internal, ['dev']);
    assert.ok(!hidden.scope.includes('internal'));
    assert.equal((await introspect(hidden)).internal, undefined);
    const worker = await admin.clients.create({ clientId: 'worker', serviceAccountsEnabled: true });
    const service = await admin.clients.getServiceAccountUser(worker);
    await definitions('workload', 'string', 'String', {}, 'oidc-parameterized-scope-client-sub-mapper');
    assert.deepEqual((await read('workload:worker')).workload, [service.id]);
    const recipient = await login('openid target:assets target:media');
    for (const body of [
      decodeJwt(recipient.access_token),
      decodeJwt(recipient.id_token),
      await introspect(recipient),
    ]) {
      assert.ok(body.aud.includes('assets'));
      assert.ok(body.aud.includes('media'));
    }
    for (const name of ['person:alice', 'person:missing', 'delegate:bob', 'delegate:client:directory']) {
      const body = await read(name);
      assert.ok(!body.scope.split(' ').includes(name));
      assert.equal(body.person, undefined);
    }
    const property = {
      protocol: 'openid-connect',
      name: 'first name',
      protocolMapper: 'oidc-parameterized-scope-user-property-mapper',
      config: {
        'user.attribute': 'firstName',
        'claim.name': 'personName',
        'jsonType.label': 'String',
        'access.token.claim': 'true',
        'id.token.claim': 'true',
        'introspection.token.claim': 'true',
      },
    };
    await admin.clientScopes.addProtocolMapper({ id: username.id }, property);
    const person = await read('person:bob');
    assert.deepEqual(person.person, ['bob']);
    assert.equal(person.personName, undefined);
    const configured = await admin.clientScopes.findOne({ id: username.id });
    await admin.clientScopes.update(
      { id: username.id },
      {
        ...configured,
        attributes: { ...configured.attributes, 'parameterized.scope.allow.user.data': 'true' },
      },
    );
    const pinned = await login('openid person:bob');
    assert.deepEqual(decodeJwt(pinned.access_token).personName, ['Bob']);
    await admin.users.update({ id: bob.id }, { enabled: false });
    assert.equal((await read('person:bob')).person, undefined);
    await admin.clients.update(app, {
      attributes: { ...attributes, 'client.use.lightweight.access.token.enabled': 'true' },
    });
    const light = await login();
    inspect(decodeJwt(light.access_token), false);
    inspect(decodeJwt(light.id_token));
    inspect(await introspect(light));
  } finally {
    await admin.realms.del({ realm });
  }
}
