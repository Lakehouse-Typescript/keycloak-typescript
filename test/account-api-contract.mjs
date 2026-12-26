import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { post, tenant } from './fixture.mjs';

export async function accountApiContract(admin, consoleCheck = false) {
  const realm = 'account-api-' + randomUUID();
  const { id, password } = await tenant(admin, realm);
  const issuer = admin.baseUrl + '/realms/' + realm;
  const root = issuer + '/account/';
  const versions = ['', 'v1alpha1/'];
  try {
    const [account] = await admin.clients.find({ clientId: 'account' });
    await admin.realms.update(
      { realm },
      { internationalizationEnabled: true, supportedLocales: ['de', 'en'] },
    );
    const secret = randomUUID();
    const portal = await admin.clients.create({
      clientId: 'portal',
      secret,
      directAccessGrantsEnabled: true,
      serviceAccountsEnabled: true,
      fullScopeAllowed: true,
    });
    const service = await admin.clients.getServiceAccountUser(portal);
    const manage = await admin.clients.findRole({ id: account.id, roleName: 'manage-account' });
    await admin.users.addClientRoleMappings({ id: service.id, clientUniqueId: account.id, roles: [manage] });
    const signIn = async (client_id, asService = false) => {
      const r = await post(issuer + '/protocol/openid-connect/token', {
        client_id,
        ...(client_id === 'portal' ? { client_secret: secret } : {}),
        ...(asService
          ? { grant_type: 'client_credentials' }
          : { grant_type: 'password', username: 'alice', password }),
      });
      assert.equal(r.status, 200, client_id);
      return (await r.json()).access_token;
    };
    const api = async (token, path, status = 200, body) => {
      const r = await fetch(root + path, {
        headers: {
          accept: 'application/json',
          'content-type': 'application/json',
          ...(token ? { authorization: 'Bearer ' + token } : {}),
        },
        ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}),
      });
      assert.equal(r.status, status, (body ? 'POST ' : 'GET ') + path);
      if (status === 200) return r.json();
    };
    const consolePage = () => fetch(root, { headers: { accept: 'text/html' } });
    if (consoleCheck) {
      const page = await consolePage();
      assert.equal(page.status, 200);
      assert.match(page.headers.get('content-type'), /text\/html/);
    }
    const full = await signIn('portal');
    const light = await signIn('admin-cli');
    const machine = await signIn('portal', true);
    assert.ok([decodeJwt(full).aud].flat().includes('account'));
    assert.ok([decodeJwt(machine).aud].flat().includes('account'));
    assert.equal(decodeJwt(light).resource_access, undefined);
    for (const version of versions) {
      for (const access of [full, light]) {
        const profile = await api(access, version);
        assert.equal(profile.id, id);
        assert.ok(profile.userProfileMetadata.attributes.length);
        const { userProfileMetadata, ...without } = profile;
        assert.deepEqual(await api(access, version + '?userProfileMetadata=false'), without);
        assert.deepEqual(await api(access, version + '?userProfileMetadata=true'), profile);
        assert.deepEqual((await api(access, version + 'supportedLocales')).sort(), ['de', 'en']);
        assert.deepEqual(await api(access, version + 'groups'), []);
        assert.deepEqual(
          (await api(access, version + 'credentials?type=password')).map((c) => c.type),
          ['password'],
        );
        assert.ok((await api(access, version + 'sessions')).length >= 2);
      }
      await api(undefined, version, 401);
      await api(machine, version, 401);
      await api(machine, version + 'sessions', 401);
    }
    await api(full, 'v1/', 404);
    await api(full, 'v1alpha2/groups', 404);
    const me = await api(full, '?userProfileMetadata=false');
    await api(full, 'v1alpha1/', 204, { ...me, firstName: 'Ada' });
    assert.equal((await api(light, '')).firstName, 'Ada');
    await admin.clients.create({
      clientId: 'isolated',
      publicClient: true,
      directAccessGrantsEnabled: true,
      defaultClientScopes: ['basic'],
      optionalClientScopes: [],
    });
    const isolated = await signIn('isolated');
    assert.ok(![decodeJwt(isolated).aud].flat().includes('account'));
    for (const version of versions) await api(isolated, version + 'credentials', 401);
    const assignedRoles = (await admin.clientScopes.find()).find((s) => s.name === 'roles');
    const roleMapper = assignedRoles.protocolMappers.find(
      (m) => m.protocolMapper === 'oidc-usermodel-client-role-mapper',
    );
    await admin.clients.create({
      clientId: 'reports',
      publicClient: true,
      directAccessGrantsEnabled: true,
      fullScopeAllowed: true,
      defaultClientScopes: ['basic'],
      protocolMappers: [
        {
          name: 'client access',
          protocol: 'openid-connect',
          protocolMapper: roleMapper.protocolMapper,
          config: roleMapper.config,
        },
        {
          name: 'report target',
          protocol: 'openid-connect',
          protocolMapper: 'oidc-audience-mapper',
          config: { 'included.custom.audience': 'reporting', 'access.token.claim': 'true' },
        },
      ],
    });
    const other = await signIn('reports');
    const claims = decodeJwt(other);
    assert.ok(claims.resource_access.account.roles.includes('manage-account'));
    assert.equal(claims.aud, 'reporting');
    for (const version of versions) await api(other, version + 'groups', 401);
    await admin.clients.update({ id: account.id }, { enabled: false });
    for (const version of versions) await api(full, version + 'groups', 404);
    if (consoleCheck) assert.equal((await consolePage()).status, 404);
    await admin.clients.update({ id: account.id }, { enabled: true });
    assert.equal((await api(full, 'v1alpha1/')).firstName, 'Ada');
    const roles = await admin.users.listRealmRoleMappings({ id });
    await admin.users.delRealmRoleMappings({ id, roles });
    for (const version of versions) {
      await api(light, version + 'sessions', 401);
      await api(light, version + 'credentials', 401);
    }
    await admin.clients.create({
      clientId: 'locales',
      publicClient: true,
      directAccessGrantsEnabled: true,
      defaultClientScopes: ['basic'],
      protocolMappers: [
        {
          name: 'account audience',
          protocol: 'openid-connect',
          protocolMapper: 'oidc-audience-mapper',
          config: {
            'included.client.audience': 'account',
            'access.token.claim': 'true',
            'introspection.token.claim': 'true',
          },
        },
      ],
    });
    const audienceOnly = await signIn('locales');
    for (const version of versions) {
      await api(audienceOnly, version, 403);
      assert.deepEqual((await api(audienceOnly, version + 'supportedLocales')).sort(), ['de', 'en']);
    }
    const view = await admin.clients.findRole({ id: account.id, roleName: 'view-profile' });
    await admin.users.addClientRoleMappings({ id, clientUniqueId: account.id, roles: [view] });
    for (const version of versions) {
      assert.equal((await api(light, version)).firstName, 'Ada');
      await api(light, version + 'groups', 403);
      await api(light, version, 403, { ...me, firstName: 'Grace' });
    }
    console.log(
      'Account API versions, metadata selection, token audiences, service accounts and client state passed',
    );
  } finally {
    admin.setConfig({ realmName: 'master' });
    await admin.realms.del({ realm });
  }
}
