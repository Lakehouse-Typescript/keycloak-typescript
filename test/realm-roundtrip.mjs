import { copyBinding } from './client-flow-contract.mjs';
import { serviceProvider } from './saml-contract.mjs';
import { readAssertion, samlMap } from './saml-mapper-contract.mjs';
import { randomUUID } from 'node:crypto';
import { strict as assert } from 'node:assert';
import { decodeJwt } from 'jose';
import { transferData } from './transfer-contract.mjs';
import { post } from './fixture.mjs';

export async function roundTrip(from, to) {
  const { data, user } = transferData();
  const realm = 'relocate-' + randomUUID();
  const created = [];
  try {
    await from.realms.create({ realm, enabled: true });
    created.push(from);
    from.setConfig({ realmName: realm });
    await from.realms.partialImport({ realm, rep: data });
    const parent = await from.realms.getGroupByPath({ realm, path: 'HQ' });
    await from.realms.addDefaultGroup({ realm, id: parent.id });
    const profile = await from.users.getProfile();
    const permissions = { view: ['admin', 'user'], edit: ['admin'] };
    await from.users.updateProfile({
      ...profile,
      attributes: [...profile.attributes, { name: 'office', permissions }],
    });
    await from.realms.addLocalization(
      { realm, selectedLocale: 'en', key: 'welcomeOffice' },
      'Welcome aboard',
    );
    const { id } = await from.clientScopes.create({ name: 'reporting', protocol: 'openid-connect' });
    const staff = await from.roles.findOneByName({ name: 'staff' });
    await from.clientScopes.addRealmScopeMappings({ id }, [staff]);
    const [client] = await from.clients.find({ clientId: 'portal' });
    await from.clients.addOptionalClientScope({ id: client.id, clientScopeId: id });
    const portalBrowser = await copyBinding(from, 'browser', 'Portal browser');
    const portalDirect = await copyBinding(from, 'direct grant', 'Portal direct');
    await from.clients.update(
      { id: client.id },
      { authenticationFlowBindingOverrides: { browser: portalBrowser.id, direct_grant: portalDirect.id } },
    );
    const sp = serviceProvider('https://staff.example.org/sp', 'https://staff.example.org/acs');
    sp.protocolMappers.push(
      samlMap('user-attribute', { 'user.attribute': 'office', 'attribute.name': 'location' }),
      samlMap('role-name', { role: 'staff', 'new.role.name': 'Employee' }),
      samlMap('audience', { 'included.custom.audience': 'urn:example:staff' }),
    );
    await from.clients.create({ ...sp, fullScopeAllowed: true });
    const exported = await from.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true });
    assert.equal(exported.users, undefined);
    await to.realms.create(exported);
    created.push(to);
    to.setConfig({ realmName: realm });
    const dept = await to.realms.getGroupByPath({ realm, path: '/HQ/Data' });
    assert.deepEqual(dept.clientRoles.portal, ['report']);
    assert.equal((await to.realms.getDefaultGroups({ realm }))[0].path, '/HQ');
    assert.ok((await to.users.getProfile()).attributes.some((f) => f.name === 'office'));
    assert.equal(
      (await to.realms.getRealmLocalizationTexts({ realm, selectedLocale: 'en' })).welcomeOffice,
      'Welcome aboard',
    );
    const [saved] = await to.clients.find({ clientId: 'portal' });
    const flows = await to.authenticationManagement.getFlows();
    const localFlow = (alias) => flows.find((f) => f.alias === alias).id;
    assert.deepEqual(saved.authenticationFlowBindingOverrides, {
      browser: localFlow(portalBrowser.alias),
      direct_grant: localFlow(portalDirect.alias),
    });
    const optional = await to.clients.listOptionalClientScopes({ id: saved.id });
    const scope = optional.find((s) => s.name === 'reporting');
    assert.ok(scope);
    assert.ok(
      (await to.clientScopes.listRealmScopeMappings({ id: scope.id })).some((r) => r.name === 'staff'),
    );
    const provider = await to.identityProviders.findOne({ alias: 'partner' });
    assert.equal(provider.enabled, false);
    assert.equal((await to.identityProviders.findMappers({ alias: 'partner' }))[0].name, 'cost center');
    assert.equal((await to.users.find({ username: user.username, exact: true })).length, 0);
    const password = randomUUID();
    const createdUser = await to.users.create({
      ...user,
      realmRoles: undefined,
      clientRoles: undefined,
      groups: undefined,
      attributes: { office: ['Bremen'] },
      credentials: [{ type: 'password', value: password, temporary: false }],
    });
    const login = async (credentials) => {
      const response = await post(to.baseUrl + '/realms/' + realm + '/protocol/openid-connect/token', {
        ...credentials,
        grant_type: 'password',
        username: user.username,
        password,
        scope: 'openid',
      });
      assert.equal(response.status, 200);
      return decodeJwt((await response.json()).access_token);
    };
    const light = 'client.use.lightweight.access.token.enabled';
    const original = exported.clients.find((c) => c.clientId === 'admin-cli');
    const [restored] = await to.clients.find({ clientId: 'admin-cli' });
    const lightweight = original.attributes?.[light] === 'true';
    assert.equal(restored.attributes?.[light] === 'true', lightweight);
    const cli = await login({ client_id: 'admin-cli' });
    if (lightweight) assert.equal(cli.realm_access, undefined);
    else assert.ok(cli.realm_access.roles.includes('staff'));
    // The export masks secrets. Rotate the restored application's secret before checking its own grant.
    const secret = await to.clients.generateNewClientSecret({ id: saved.id });
    const claims = await login({ client_id: 'portal', client_secret: secret.value });
    assert.ok(claims.realm_access.roles.includes('staff'));
    assert.ok(claims.realm_access.roles.includes('basic-reader'));
    assert.ok(claims.resource_access.portal.roles.includes('report'));
    const [application] = await to.clients.find({ clientId: sp.clientId });
    const preview = await fetch(
      to.baseUrl +
        '/admin/realms/' +
        realm +
        '/clients/' +
        application.id +
        '/evaluate-scopes/generate-example-saml-response?userId=' +
        createdUser.id,
      { headers: { authorization: 'Bearer ' + (await to.getAccessToken()) } },
    );
    assert.equal(preview.status, 200);
    const assertion = readAssertion(await preview.json());
    assert.deepEqual(assertion.values('location'), ['Bremen']);
    assert.ok(assertion.values('Role').includes('Employee'));
    assert.ok(assertion.audiences.includes('urn:example:staff'));
  } finally {
    await Promise.all(
      created.map(async (api) => {
        api.setConfig({ realmName: 'master' });
        await api.realms.del({ realm });
      }),
    );
  }
}
