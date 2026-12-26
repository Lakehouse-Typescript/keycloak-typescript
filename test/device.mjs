import * as oidc from 'openid-client';
import { strict as assert } from 'node:assert';
import { post } from './fixture.mjs';
export async function deviceClient(admin, issuer) {
  const clientId = 'terminal-device';
  await admin.clients.create({
    clientId,
    publicClient: true,
    enabled: true,
    standardFlowEnabled: false,
    attributes: {
      'oauth2.device.authorization.grant.enabled': 'true',
      'oauth2.device.polling.interval': '1',
    },
  });
  return oidc.discovery(new URL(issuer), clientId, { token_endpoint_auth_method: 'none' }, oidc.None(), {
    execute: [oidc.allowInsecureRequests],
  });
}
export async function pendingDevice(client) {
  const device = await oidc.initiateDeviceAuthorization(client, { scope: 'openid profile' });
  const server = client.serverMetadata();
  assert.equal(device.verification_uri, server.issuer + '/device');
  assert.equal(new URL(device.verification_uri_complete).searchParams.get('user_code'), device.user_code);
  assert.ok(device.interval >= 1);
  const response = await post(server.token_endpoint, {
    client_id: 'terminal-device',
    device_code: device.device_code,
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
  });
  assert.equal((await response.json()).error, 'authorization_pending');
  return device;
}
