import { masterAdmin } from './fixture.mjs';
import { deviceClient, pendingDevice } from './device.mjs';
import { scopeContract } from './scope-contract.mjs';
import { exchangeContract } from './exchange.mjs';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import * as oidc from 'openid-client';

export async function contract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'check-' + randomUUID();
  assert.equal((await admin.realms.create({ realm, enabled: true })).realmName, realm);
  try {
    admin.setConfig({ realmName: realm });
    const details = await admin.realms.findOne({ realm });
    assert.equal(details.realm, realm);
    assert.equal(details.defaultRole.name, 'default-roles-' + realm);
    const defaults = await admin.roles.getCompositeRoles({ id: details.defaultRole.id });
    for (const expected of ['manage-account', 'view-profile', 'offline_access', 'uma_authorization'])
      assert.ok(defaults.some((r) => r.name === expected));
    const clientId = 'reporting';
    const { id: cid } = await admin.clients.create({
      clientId,
      enabled: true,
      publicClient: false,
      serviceAccountsEnabled: true,
      directAccessGrantsEnabled: true,
      standardFlowEnabled: true,
      protocolMappers: [
        {
          name: 'reporting-audience',
          protocol: 'openid-connect',
          protocolMapper: 'oidc-audience-mapper',
          config: { 'included.client.audience': clientId, 'access.token.claim': 'true' },
        },
      ],
      redirectUris: ['https://client.example/callback'],
    });
    assert.equal((await admin.clients.find({ clientId }))[0].id, cid);
    const { value: secret } = await admin.clients.getClientSecret({ id: cid });
    assert.ok(secret);
    const { id } = await admin.users.create({
      username: 'alice',
      email: 'alice@example.org',
      firstName: 'Alice',
      lastName: 'Example',
      emailVerified: true,
      enabled: true,
    });
    const userPassword = randomUUID();
    await admin.users.resetPassword({
      id,
      credential: { type: 'password', temporary: false, value: userPassword },
    });
    assert.equal((await admin.users.find({ username: 'alice', exact: true }))[0].id, id);
    await admin.roles.create({ name: 'reader' });
    const role = await admin.roles.findOneByName({ name: 'reader' });
    const group = await admin.groups.create({ name: 'analysts' });
    await admin.groups.addRealmRoleMappings({ id: group.id, roles: [role] });
    await admin.users.addToGroup({ id, groupId: group.id });
    assert.equal((await admin.users.listGroups({ id }))[0].name, 'analysts');
    const issuer = new URL(baseUrl + '/realms/' + realm);
    const cfg = await oidc.discovery(issuer, clientId, secret, oidc.ClientSecretBasic(secret), {
      execute: [oidc.allowInsecureRequests],
    });
    const service = await oidc.clientCredentialsGrant(cfg);
    const account = await admin.clients.getServiceAccountUser({ id: cid });
    const keys = createRemoteJWKSet(new URL(cfg.serverMetadata().jwks_uri));
    const verify = async (jwt) =>
      (await jwtVerify(jwt, keys, { issuer: issuer.href, algorithms: ['RS256'] })).payload;
    assert.equal((await verify(service.access_token)).sub, account.id);
    const token = await oidc.genericGrantRequest(cfg, 'password', {
      username: 'alice',
      password: userPassword,
      scope: 'openid profile email',
    });
    const access = await verify(token.access_token);
    assert.equal(access.sub, id);
    assert.equal(access.azp, clientId);
    assert.ok(access.realm_access.roles.includes('reader'));
    for (const name of ['manage-account', 'view-profile', 'manage-account-links'])
      assert.ok(access.resource_access.account.roles.includes(name));
    assert.equal((await verify(token.id_token)).aud, clientId);
    assert.equal((await oidc.fetchUserInfo(cfg, token.access_token, id)).email, 'alice@example.org');
    assert.equal((await oidc.tokenIntrospection(cfg, token.access_token)).active, true);
    const refreshed = await oidc.refreshTokenGrant(cfg, token.refresh_token);
    assert.equal((await verify(refreshed.access_token)).sub, id);
    assert.equal(details.revokeRefreshToken, false);
    const second = await oidc.refreshTokenGrant(cfg, token.refresh_token);
    assert.equal((await verify(second.access_token)).sub, id);
    await exchangeContract(admin, issuer.href, id, userPassword);
    await scopeContract(admin, issuer.href, userPassword);
    await pendingDevice(await deviceClient(admin, issuer.href));
    await admin.users.logout({ id });
    assert.equal((await oidc.tokenIntrospection(cfg, refreshed.access_token)).active, false);
    await admin.users.del({ id });
    assert.equal(await admin.users.findOne({ id }), null);
    return {
      realm: 'ok',
      clients: 'ok',
      serviceAccount: 'ok',
      groups: 'ok',
      users: 'ok',
      tokens: 'ok',
      scopes: 'ok',
      exchange: 'ok',
      logout: 'ok',
    };
  } finally {
    admin.setConfig({ realmName: 'master' });
    await admin.realms.del({ realm });
  }
}
