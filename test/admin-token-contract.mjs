import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { post, tenant } from './fixture.mjs';
export async function adminTokens(admin) {
  const realm = 'admin-tokens-' + randomUUID();
  const { id, password } = await tenant(admin, realm);
  try {
    const base = admin.baseUrl,
      issuer = base + '/realms/' + realm,
      api = base + '/admin/realms/' + realm;
    const client = async (clientId) => (await admin.clients.find({ clientId }))[0];
    const cli = await client('admin-cli'),
      consoleClient = await client('security-admin-console');
    const scopes = await admin.clientScopes.find();
    const adminScope = scopes.find((s) =>
      s.protocolMappers?.some((m) => m.protocolMapper === 'oidc-admin-api-audience-mapper'),
    );
    const get = (path, token) =>
      fetch(path, { headers: { authorization: 'Bearer ' + token, accept: 'application/json' } });
    const login = async (client_id = 'admin-cli', scope = 'openid', refresh_token) => {
      const res = await post(
        issuer + '/protocol/openid-connect/token',
        refresh_token
          ? { client_id, grant_type: 'refresh_token', refresh_token }
          : { client_id, scope, grant_type: 'password', username: 'alice', password },
      );
      assert.equal(res.status, 200);
      return res.json();
    };
    const management = await client('realm-management');
    const link = {
      id,
      clientUniqueId: management.id,
      roles: [await admin.clients.findRole({ id: management.id, roleName: 'view-users' })],
    };
    const setting = 'client.use.lightweight.access.token.enabled';
    assert.equal(adminScope.name, 'kc-admin-api');
    assert.equal(adminScope.attributes['include.in.token.scope'], 'true');
    assert.equal(adminScope.attributes['display.on.consent.screen'], 'false');
    assert.equal(adminScope.protocolMappers.length, 1);
    const [mapper] = adminScope.protocolMappers;
    assert.equal(mapper.name, 'admin-api-audience');
    assert.deepEqual(mapper.config, {
      'access.token.claim': 'true',
      'lightweight.claim': 'true',
      'introspection.token.claim': 'true',
    });
    for (const c of [cli, consoleClient]) {
      assert.equal(c.attributes[setting], 'true');
      assert.ok(c.defaultClientScopes.includes(adminScope.name));
      assert.ok(!c.optionalClientScopes.includes(adminScope.name));
    }
    assert.equal(consoleClient.attributes['pkce.code.challenge.method'], 'S256');
    assert.equal(cli.standardFlowEnabled, false);
    const users = api + '/users';
    const codes = async (grant, expected) => {
      const r = await get(users, grant.access_token);
      assert.equal(r.status, expected);
      if (expected === 200) assert.ok((await r.json()).some((u) => u.id === id));
    };
    const verify = async (grant) => {
      const p = decodeJwt(grant.access_token);
      assert.deepEqual(Object.keys(p).sort(), [
        'aud',
        'azp',
        'exp',
        'iat',
        'iss',
        'jti',
        'scope',
        'sid',
        'typ',
      ]);
      assert.equal(p.iss, issuer);
      assert.equal(p.aud, api);
      assert.equal(p.azp, 'admin-cli');
      assert.equal(p.typ, 'Bearer');
      assert.deepEqual(p.scope.split(' ').sort(), ['email', 'kc-admin-api', 'openid', 'profile']);
      assert.equal(p.scope, grant.scope);
      assert.equal((await get(issuer + '/account/groups', grant.access_token)).status, 200);
      assert.equal((await get(issuer + '/protocol/openid-connect/userinfo', grant.access_token)).status, 401);
      return p;
    };
    const original = await login();
    const first = await verify(original);
    await codes(original, 403);
    await admin.users.addClientRoleMappings(link);
    await codes(original, 200);
    const next = await login('admin-cli', undefined, original.refresh_token);
    const refreshed = await verify(next);
    assert.equal(refreshed.sid, first.sid);
    assert.notEqual(refreshed.jti, first.jti);
    await codes(next, 200);
    const app = await admin.clients.create({
      clientId: 'test-app',
      publicClient: true,
      directAccessGrantsEnabled: true,
      enabled: true,
      fullScopeAllowed: true,
    });
    const normal = await login('test-app');
    const regular = decodeJwt(normal.access_token);
    assert.equal(regular.sub, id);
    assert.ok(regular.resource_access['realm-management'].roles.includes('view-users'));
    assert.ok(!regular.scope.split(' ').includes(adminScope.name));
    await codes(normal, 401);
    await admin.clients.addOptionalClientScope({ id: app.id, clientScopeId: adminScope.id });
    await codes(await login('test-app'), 401);
    const requested = await login('test-app', 'openid kc-admin-api');
    const scoped = decodeJwt(requested.access_token);
    assert.ok(scoped.aud.includes(api));
    await codes(requested, 200);
    await admin.clients.update(app, { fullScopeAllowed: false });
    await codes(requested, 200);
    await codes(await login('test-app', 'openid kc-admin-api'), 403);
    await admin.clients.addClientScopeMappings({ id: app.id, client: management.id }, link.roles);
    await codes(await login('test-app', 'openid kc-admin-api'), 200);
    await admin.clients.update({ id: cli.id }, { attributes: { [setting]: 'false' } });
    const full = await login();
    assert.equal(decodeJwt(full.access_token).sub, id);
    await codes(full, 200);
    await admin.users.delClientRoleMappings(link);
    await codes(full, 403);
    await codes(next, 403);
    const secret = randomUUID();
    const service = await admin.clients.create({
      clientId: 'directory-reader',
      secret,
      enabled: true,
      publicClient: false,
      serviceAccountsEnabled: true,
      fullScopeAllowed: false,
      attributes: { [setting]: 'true' },
    });
    const account = await admin.clients.getServiceAccountUser(service);
    const serviceLink = { ...link, id: account.id };
    await admin.users.addClientRoleMappings(serviceLink);
    await admin.clients.addClientScopeMappings({ id: service.id, client: management.id }, link.roles);
    const issue = async () => {
      const result = await post(issuer + '/protocol/openid-connect/token', {
        client_id: 'directory-reader',
        client_secret: secret,
        grant_type: 'client_credentials',
      });
      assert.equal(result.status, 200);
      return result.json();
    };
    await codes(await issue(), 401);
    await admin.clients.addDefaultClientScope({ id: service.id, clientScopeId: adminScope.id });
    const issued = await issue();
    const serviceToken = decodeJwt(issued.access_token);
    assert.equal(serviceToken.aud, api);
    assert.equal(serviceToken.sub, account.id);
    assert.equal(serviceToken.resource_access, undefined);
    await codes(issued, 200);
    await admin.users.delClientRoleMappings(serviceLink);
    await codes(issued, 403);
  } finally {
    await admin.realms.del({ realm });
  }
}
