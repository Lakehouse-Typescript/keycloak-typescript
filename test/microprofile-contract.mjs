import { builtinProtocolMappers } from '../dist/claims/mapper-metadata.js';
import { builtinMappers } from '../dist/claims/builtin-mappers.js';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { tenant, post } from './fixture.mjs';

export async function microprofile(admin) {
  const templates = (await admin.serverInfo.find()).builtinProtocolMappers['openid-connect'];
  const realm = 'mp-' + randomUUID();
  const { id, password } = await tenant(admin, realm);
  try {
    const issuer = admin.baseUrl + '/realms/' + realm;
    const oidc = issuer + '/protocol/openid-connect/';
    const scope = 'microprofile-jwt',
      requested = 'openid ' + scope;
    const catalog = await admin.clientScopes.find();
    const entry = catalog.find((s) => s.name === scope);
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
    const role = async (name) => {
      await admin.roles.create({ name });
      return admin.roles.findOneByName({ name });
    };
    const direct = await role('researcher'),
      inherited = await role('reviewer');
    await admin.users.addRealmRoleMappings({ id, roles: [direct] });
    const parent = await admin.groups.create({ name: 'Engineering' });
    const child = await admin.groups.createChildGroup(parent, { name: 'Platform' });
    await admin.groups.addRealmRoleMappings({ ...parent, roles: [inherited] });
    await admin.users.addToGroup({ id, groupId: child.id });
    await admin.clients.createRole({ ...app, name: 'publisher' });
    await admin.users.addClientRoleMappings({
      id,
      clientUniqueId: app.id,
      roles: [await admin.clients.findRole({ ...app, roleName: 'publisher' })],
    });
    const params = { ...app, userId: id, scope: requested };
    const sorted = (items) => [...items].sort((a, b) => a.name.localeCompare(b.name));
    assert.equal(templates.length, 31);
    assert.deepEqual(sorted(templates), sorted(builtinProtocolMappers['openid-connect']));
    assert.deepEqual(
      catalog.map((c) => c.name).sort(),
      [
        'basic',
        'acr',
        'organization',
        'phone',
        'roles',
        'saml_organization',
        'role_list',
        'profile',
        'AuthnContextClassRef',
        'email',
        'offline_access',
        'service_account',
        'web-origins',
        'kc-admin-api',
        'microprofile-jwt',
        'address',
      ].sort(),
    );
    const name = 'service_account';
    const service = catalog.find((s) => s.name === name);
    for (const [c, description, visible] of [
      [entry, 'Microprofile - JWT built-in scope', 'true'],
      [service, 'Specific scope for a client enabled for service accounts', 'false'],
    ]) {
      assert.equal(c.description, description);
      assert.equal(c.protocol, 'openid-connect');
      assert.deepEqual(c.attributes, {
        'include.in.token.scope': visible,
        'display.on.consent.screen': 'false',
      });
      assert.deepEqual(
        sorted(
          c.protocolMappers.map(({ name, protocolMapper, config }) => ({ name, protocolMapper, config })),
        ),
        sorted(builtinMappers(c.name)),
      );
    }
    for (const c of await admin.clients.find()) {
      assert.deepEqual(
        c.optionalClientScopes.toSorted(),
        ['address', scope, 'offline_access', 'organization', 'phone'],
        c.clientId,
      );
      assert.ok(!c.defaultClientScopes.includes(name));
    }
    const defaults = ['default-roles-' + realm, 'offline_access', 'uma_authorization'];
    const allRoles = [...defaults, direct.name, inherited.name];
    const views = async (grant) => [
      decodeJwt(grant.access_token),
      decodeJwt(grant.id_token),
      await info(grant),
      await introspect(grant),
    ];
    function claims(body, user, roles) {
      assert.equal(body.upn, user);
      assert.deepEqual(body.groups?.toSorted(), roles?.toSorted());
    }
    for (const body of await views(await login('openid'))) claims(body);
    const initial = await login();
    assert.ok(initial.scope.split(' ').includes(scope));
    for (const body of await views(initial)) claims(body, 'alice', allRoles);
    for (const fn of ['evaluateGenerateAccessToken', 'evaluateGenerateIdToken', 'evaluateGenerateUserInfo'])
      claims(await admin.clients[fn](params), 'alice', allRoles);
    await admin.users.delFromGroup({ id, groupId: child.id });
    for (const body of await views(await refresh(initial))) claims(body, 'alice', [...defaults, direct.name]);
    await admin.clients.update(app, { fullScopeAllowed: false });
    for (const body of await views(await login())) claims(body, 'alice');
    await admin.clients.addRealmScopeMappings(app, [direct]);
    for (const body of await views(await login())) claims(body, 'alice', [direct.name]);
    const light = 'client.use.lightweight.access.token.enabled';
    await admin.clients.update(app, { attributes: { ...attributes, [light]: 'true' } });
    const [access, ...rest] = await views(await login());
    claims(access);
    for (const body of rest) claims(body, 'alice', [direct.name]);
    const svc = () => issue({ grant_type: 'client_credentials', scope: requested });
    const assigned = async (enabled) => {
      const client = await admin.clients.findOne(app);
      assert.equal(client.defaultClientScopes.includes(name), enabled);
      assert.ok(!client.optionalClientScopes.includes(name));
    };
    const checkService = async (grant, persistent, lightweight = false) => {
      const bodies = await views(grant);
      assert.equal(!!grant.session_state, persistent);
      assert.equal(!!grant.refresh_token, persistent);
      assert.ok(!grant.scope.split(' ').includes(name));
      for (const [i, body] of bodies.entries()) {
        const omitted = lightweight && i === 0;
        if (omitted) claims(body);
        else claims(body, 'service-account-directory', defaults);
        if (i < 2) assert.equal(body.sid, grant.session_state);
        const connection = !omitted && (persistent || i < 2);
        assert.equal(body.clientHost, connection ? '127.0.0.1' : undefined);
        assert.equal(body.clientAddress, connection ? '127.0.0.1' : undefined);
        assert.equal(body.client_id, connection || i === 3 ? credentials.client_id : undefined);
      }
    };
    await admin.clients.addOptionalClientScope({ ...app, clientScopeId: service.id });
    await admin.clients.update(app, {
      fullScopeAllowed: true,
      serviceAccountsEnabled: true,
      attributes: { ...attributes, [light]: 'false' },
    });
    await assigned(true);
    const count = async () => {
      const n = Number((await admin.clients.getSessionCount(app)).count);
      const stats = await admin.realms.getClientSessionStats({ realm });
      assert.equal(Number(stats.find((row) => row.id === app.id)?.active ?? 0), n);
      return n;
    };
    const before = await count();
    await checkService(await svc(), false);
    assert.equal(await count(), before);
    for (const [i, body] of (await views(await login())).entries()) {
      assert.equal(body.clientHost, undefined);
      assert.equal(body.clientAddress, undefined);
      if (i < 3) assert.equal(body.client_id, undefined);
    }
    const useRefresh = 'client_credentials.use_refresh_token';
    await admin.clients.update(app, { attributes: { ...attributes, [useRefresh]: 'true' } });
    const current = await svc();
    await checkService(current, true);
    await checkService(await refresh(current), true);
    assert.equal(await count(), before + 2);
    await admin.clients.update(app, {
      attributes: { ...attributes, [light]: 'true', [useRefresh]: 'false' },
    });
    await checkService(await svc(), false, true);
    await admin.clients.update(app, { serviceAccountsEnabled: false });
    await assigned(false);
    const minimal = await admin.clients.create({
      clientId: 'standalone',
      enabled: true,
      serviceAccountsEnabled: true,
      defaultClientScopes: [],
      optionalClientScopes: [],
    });
    assert.deepEqual((await admin.clients.findOne(minimal)).defaultClientScopes, [name]);
  } finally {
    await admin.realms.del({ realm });
  }
}
