import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import Admin from '@keycloak/keycloak-admin-client';
import { fixture, tenant } from './fixture.mjs';

const realm = 'teams',
  alias = 'corporate',
  providerId = 'oidc';
const provider = () => ({
  alias,
  providerId,
  enabled: true,
  config: { clientId: 'portal', tokenUrl: 'https://example.org/token', clientSecret: randomUUID() },
});
const forbidden = (e) => e.response?.status === 403;
test('provider permissions and organization permissions are independent', async (t) => {
  const { baseUrl, admin } = await fixture(t);
  const { id, password } = await tenant(admin, realm);
  await admin.realms.update({ realm }, { organizationsEnabled: true });
  await admin.identityProviders.create(provider());
  const { id: orgId } = await admin.organizations.create({ name: 'Bremen' });
  await admin.organizations.linkIdp({ orgId, alias });
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const user = new Admin({ baseUrl, realmName: realm });
  const grant = async (roleName) => {
    const role = await admin.clients.findRole({ id: management.id, roleName });
    await admin.users.addClientRoleMappings({ id, clientUniqueId: management.id, roles: [role] });
    await user.auth({ clientId: 'admin-cli', grantType: 'password', username: 'alice', password });
  };
  await grant('view-identity-providers');
  const api = user.identityProviders,
    orgs = user.organizations;
  const p = await api.findOne({ alias });
  assert.equal(p.config.clientSecret, '**********');
  assert.equal(p.organizationLinks, undefined);
  assert.equal((await api.find())[0].organizationLinks, undefined);
  await assert.rejects(api.update({ alias }, p), forbidden);
  await assert.rejects(orgs.listIdentityProviders({ orgId }), forbidden);
  await grant('manage-organizations');
  assert.equal((await orgs.listIdentityProviders({ orgId }))[0].alias, alias);
  await assert.rejects(orgs.unLinkIdp({ orgId, alias }), forbidden);
  await grant('manage-identity-providers');
  await orgs.unLinkIdp({ orgId, alias });
  assert.deepEqual(await orgs.listIdentityProviders({ orgId }), []);
});
test('realm import, same-alias isolation, redacted updates and organization deletion', async (t) => {
  const { admin } = await fixture(t);
  for (const r of [realm, 'other']) {
    await admin.realms.create({
      realm: r,
      enabled: true,
      organizationsEnabled: true,
      identityProviders: [provider()],
    });
    admin.setConfig({ realmName: r });
  }
  const api = admin.identityProviders;
  const other = await api.findOne({ alias });
  admin.setConfig({ realmName: realm });
  const current = await api.findOne({ alias });
  assert.notEqual(current.internalId, other.internalId);
  assert.equal(await api.findOne({ alias: other.internalId }), null);
  for (const key of ['tokenUrl', 'clientId', 'clientAuthMethod', 'issuer', 'tokenIntrospectionUrl']) {
    await assert.rejects(
      api.update({ alias }, { ...current, config: { ...current.config, [key]: 'changed' } }),
      (e) => e.response?.status === 400,
    );
  }
  const { id: orgId } = await admin.organizations.create({ name: 'North' });
  await admin.organizations.linkIdp({ orgId, alias });
  await admin.organizations.updateIdentityProviderLink({ orgId, alias }, { membershipType: 'MANAGED' });
  await admin.organizations.delById({ id: orgId });
  assert.deepEqual(await api.findOne({ alias }), current);
  await api.del({ alias });
  admin.setConfig({ realmName: 'other' });
  assert.deepEqual(await api.findOne({ alias }), other);
});
