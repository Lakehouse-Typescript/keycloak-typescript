import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { masterAdmin, tenant } from './fixture.mjs';

export async function federationContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'links-' + randomUUID();
  const { id } = await tenant(admin, realm);
  const providers = admin.identityProviders,
    users = admin.users,
    alias = 'campus';
  try {
    await admin.realms.update({ realm }, { organizationsEnabled: true });
    await providers.create({ alias, providerId: 'oidc', enabled: true, displayName: 'University' });
    await providers.create({ alias: 'unavailable', providerId: 'oidc', enabled: false });
    await providers.create({ alias: 'office', providerId: 'oidc', enabled: true });
    const { id: orgId } = await admin.organizations.create({ name: 'Work' });
    await admin.organizations.linkIdp({ orgId, alias: 'office' });
    const available = {
      identityProvider: alias,
      providerId: 'oidc',
      displayName: 'University',
      social: false,
    };
    assert.deepEqual(await users.listFederatedIdentityLinks({ id, linked: false }), [available]);
    const federatedIdentity = { identityProvider: alias, userId: randomUUID(), userName: 'Alice' };
    const args = { id, federatedIdentityId: alias, federatedIdentity };
    await users.addToFederatedIdentity(args);
    assert.deepEqual(await users.listFederatedIdentities({ id }), [federatedIdentity]);
    assert.deepEqual((await users.findOne({ id })).federatedIdentities, [federatedIdentity]);
    await assert.rejects(users.addToFederatedIdentity(args), (e) => e.response?.status === 409);
    for (const search of ['cam', '*VERS*', '"campus"']) {
      assert.deepEqual(await users.listFederatedIdentityLinks({ id, search }), [
        { ...available, ...federatedIdentity },
      ]);
    }
    assert.deepEqual(await users.listFederatedIdentityLinks({ id, first: 1, max: 1 }), []);
    assert.deepEqual(await users.listFederatedIdentityLinks({ id, linked: false }), []);
    await users.delFromFederatedIdentity({ id, federatedIdentityId: alias });
    assert.deepEqual(await users.listFederatedIdentities({ id }), []);
    await users.addToFederatedIdentity(args);
    await providers.del({ alias });
    assert.deepEqual(await users.listFederatedIdentities({ id }), []);
    return 'Federated identity creation, search, available providers, unlink and cleanup passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
