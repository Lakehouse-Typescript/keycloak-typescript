import { masterAdmin } from './fixture.mjs';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';

const rejects = (work, status) => assert.rejects(work, (e) => e.response?.status === status);
export async function providerContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'providers-' + randomUUID();
  await admin.realms.create({ realm, enabled: true, organizationsEnabled: true });
  admin.setConfig({ realmName: realm });
  const api = admin.identityProviders,
    orgs = admin.organizations;
  const alias = 'coral',
    providerId = 'oidc';
  const root = baseUrl + '/admin/realms/' + realm;
  async function get(path) {
    const result = await fetch(root + path, {
      headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) },
    });
    assert.equal(result.status, 200, path);
    return result.json();
  }
  try {
    const { id: orgId } = await orgs.create({ name: 'North', alias: 'north' });
    const { id: second } = await orgs.create({ name: 'South', alias: 'south' });
    const org = { orgId, alias },
      south = { orgId: second, alias };
    const path = '/organizations/' + orgId + '/identity-providers/' + alias;
    const config = {
      clientId: 'portal',
      clientSecret: randomUUID(),
      authorizationUrl: 'https://login.example.org/auth',
      tokenUrl: 'https://login.example.org/token',
      issuer: 'https://login.example.org',
      useJwksUrl: 'true',
      jwksUrl: 'https://login.example.org/certs',
    };
    const body = { alias, providerId, enabled: true, displayName: 'Coral Login', trustEmail: true, config };
    for (const [type, name] of [
      ['oidc', 'OpenID Connect v1.0'],
      ['keycloak-oidc', 'Keycloak OpenID Connect'],
      ['saml', 'SAML v2.0'],
    ]) {
      const factory = await api.findFactory({ providerId: type });
      assert.equal(factory.name, name);
      assert.equal(factory.id, type);
    }
    assert.equal((await api.create(body)).id, alias);
    const p = await api.findOne({ alias });
    assert.ok(p.internalId);
    assert.equal(p.enabled, true);
    assert.equal(p.trustEmail, true);
    assert.equal(p.config.clientSecret, '**********');
    assert.equal(p.config.tokenUrl, config.tokenUrl);
    assert.ok(p.types.includes('USER_AUTHENTICATION'));
    assert.deepEqual(await api.findOne({ alias: p.internalId }), p);
    await rejects(api.update({ alias }, { ...p, alias: 'renamed' }), 400);
    await rejects(
      api.update(
        { alias },
        { ...p, config: { ...p.config, tokenUrl: 'https://login.example.org/new-token' } },
      ),
      400,
    );
    await api.update({ alias }, { ...p, displayName: 'Ocean Login' });
    assert.equal((await api.findOne({ alias })).displayName, 'Ocean Login');
    const [brief] = await get('/identity-provider/instances?briefRepresentation=true');
    assert.equal(brief.alias, alias);
    assert.deepEqual(brief.config, {});
    for (const search of ['COR', '*ora*', '"coral"', 'Ocean Login'])
      assert.equal((await api.find({ search }))[0].alias, alias);
    assert.deepEqual(await api.find({ search: 'oral' }), []);
    await api.create({ providerId: 'saml', alias: 'sso', enabled: false });
    assert.deepEqual(
      (await api.find({ type: 'CLIENT_ASSERTION' })).map((x) => x.alias),
      [alias],
    );
    const mapper = {
      name: 'Department',
      identityProviderMapper: 'oidc-user-attribute-idp-mapper',
      identityProviderAlias: alias,
      config: { claim: 'department', 'user.attribute': 'department' },
    };
    const { id } = await api.createMapper({ alias, identityProviderMapper: mapper });
    assert.deepEqual(await api.findOneMapper({ alias, id }), { id, ...mapper });
    const changed = { id, ...mapper, name: 'Business unit' };
    await api.updateMapper({ alias, id }, changed);
    assert.deepEqual(await api.findMappers({ alias }), [changed]);
    await api.delMapper({ alias, id });
    assert.deepEqual(await api.findMappers({ alias }), []);
    await orgs.linkIdp(org);
    await rejects(orgs.linkIdp(org), 409);
    const initial = { organizationId: orgId, autoMembership: true, membershipType: 'UNMANAGED' };
    const [linked] = await orgs.listIdentityProviders({ orgId });
    assert.deepEqual(linked.organizationLinks, [initial]);
    assert.equal(linked.config.clientSecret, '**********');
    assert.deepEqual(await get(path), linked);
    await orgs.linkIdp({ ...south, alias: p.internalId });
    assert.equal((await api.findOne({ alias })).organizationLinks.length, 2);
    assert.deepEqual(
      (await api.find({ realmOnly: true })).map((x) => x.alias),
      ['sso'],
    );
    assert.deepEqual((await orgs.find({ identityProvider: alias })).map((o) => o.name).sort(), [
      'North',
      'South',
    ]);
    await orgs.updateIdentityProviderLink(org, { membershipType: 'MANAGED' });
    await rejects(orgs.updateIdentityProviderLink(south, { membershipType: 'MANAGED' }), 400);
    await rejects(
      orgs.updateIdentityProviderLink(org, { membershipType: 'MANAGED', autoMembership: false }),
      400,
    );
    assert.deepEqual((await get(path)).organizationLinks, [{ ...initial, membershipType: 'MANAGED' }]);
    await orgs.updateIdentityProviderLink(south, { autoMembership: false });
    const [other] = await orgs.listIdentityProviders({ orgId: second });
    assert.deepEqual(other.organizationLinks, [
      { ...initial, organizationId: second, autoMembership: false },
    ]);
    const groups = orgs.groups(orgId);
    const { id: team } = await groups.create({ name: 'Engineering', attributes: { area: ['Products'] } });
    const { id: child } = await groups.createChildGroup({ id: team }, { name: 'Mobile' });
    await orgs.groups(second).create({ name: 'Billing' });
    const [top] = await get(path + '/groups?subGroupsCount=true');
    assert.equal(top.id, team);
    assert.equal(top.subGroupCount, 1);
    assert.deepEqual(
      (await get(path + '/groups?search=Mobile&exact=true')).map((g) => g.id),
      [child],
    );
    for (const query of ['search=eng', 'search=*ineer*', 'q=area:products']) {
      const listed = await get(path + '/groups?' + query);
      assert.deepEqual(
        listed.map((g) => g.id),
        [team],
        query,
      );
    }
    for (const query of ['search=ineer', 'search=engineering&exact=true', 'q=area:other']) {
      assert.deepEqual(await get(path + '/groups?' + query), [], query);
    }
    await orgs.unLinkIdp(org);
    assert.deepEqual(await orgs.listIdentityProviders({ orgId }), []);
    assert.equal((await api.findOne({ alias })).organizationLinks.length, 1);
    await api.del({ alias });
    assert.deepEqual(await orgs.listIdentityProviders({ orgId: second }), []);
    await api.del({ alias: 'sso' });
    assert.deepEqual(await api.find(), []);
    return 'Identity provider settings, mapper lifecycle, organization links and membership constraints passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
