import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { policy, profile } from './client-policy-contract.mjs';
import { audienceMapper } from './exchange.mjs';

export const claimRule = (name, pattern) => ({
  executor: 'jwt-claim-enforcer',
  configuration: { 'claim-name': name, 'allowed-value': pattern },
});
export async function exchangePolicyContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'claims-' + randomUUID();
  const user = await tenant(admin, realm);
  try {
    const endpoint = baseUrl + '/realms/' + realm + '/protocol/openid-connect/token';
    const grant_type = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const client_secret = randomUUID(),
      client_id = 'gateway';
    await admin.clients.create({
      clientId: client_id,
      secret: client_secret,
      attributes: { 'standard.token.exchange.enabled': 'true' },
    });
    await admin.clients.create({
      clientId: 'terminal',
      publicClient: true,
      directAccessGrantsEnabled: true,
      protocolMappers: [audienceMapper(client_id)],
    });
    const getToken = async () =>
      (
        await (
          await post(endpoint, {
            client_id: 'terminal',
            grant_type: 'password',
            username: 'alice',
            password: user.password,
            scope: 'openid',
          })
        ).json()
      ).access_token;
    const subject_token = await getToken();

    assert.ok(subject_token);
    const profiles = async (...rules) =>
      admin.clientPolicies.createProfiles({ profiles: [profile('Exchange', ...rules)] });
    await profiles(claimRule('azp', 'terminal'));
    await admin.clientPolicies.updatePolicy({
      policies: [policy('Inbound', ['Exchange'], 'grant-type', { grant_types: [grant_type] })],
    });
    const exchange = async (expected) => {
      const response = await post(endpoint, {
        client_id,
        client_secret,
        subject_token,
        grant_type,
        scope: 'openid',
        subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      });
      const body = await response.json();
      assert.equal(response.status, expected ? 400 : 200, body.error_description);
      if (expected) {
        assert.equal(body.error, 'invalid_request');
        assert.equal(body.error_description, expected);
        assert.ok(!body.access_token);
      } else assert.ok(body.access_token);
    };
    await exchange();
    await profiles(claimRule('azp', 'term'), claimRule('iat', '[0-9]+'));
    await exchange("Value for claim 'azp' not allowed");
    await profiles(claimRule('azp', 'term.*'), claimRule('iat', '[0-9]+'));
    await exchange();
    await profiles(claimRule('missing', '.*'));
    await exchange("Required claim 'missing' is missing from the token");
    assert.ok(await getToken());
    for (const name of ['email_verified', 'aud', 'realm_access']) {
      await profiles(claimRule(name, '.*'));
      await exchange("Value type for claim '" + name + "' not allowed");
    }
    await profiles(claimRule('email_verified', ''), claimRule('realm_access'), claimRule('aud', '  '));
    await exchange();
    await profiles(claimRule());
    await exchange('Invalid configuration');
    await admin.clientPolicies.updatePolicy({ policies: [] });
    await exchange();
    return 'Token exchange checked subject claim presence, types, full matches and policy updates';
  } finally {
    await admin.realms.del({ realm });
  }
}
