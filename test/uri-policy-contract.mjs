import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { adminCall, policy, profile } from './client-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

const trusted = 'https://trusted.test/cb';
const other = 'https://portal.example.test/finish';
export const uriRule = (fields, patterns = ['https://trusted[.]test/.*']) => ({
  executor: 'secure-client-uris-pattern',
  configuration: { 'allowed-patterns': patterns, ...(fields ? { 'client-uri-fields': fields } : {}) },
});

const fields = {
  rootUrl: { rootUrl: other },
  adminUrl: { adminUrl: other },
  baseUrl: { baseUrl: other },
  redirectUris: { redirectUris: [trusted, other] },
  webOrigins: { webOrigins: ['+'] },
  jwksUri: { attributes: { 'jwks.url': other } },
  requestUris: { attributes: { 'request.uris': trusted + '##' + other } },
  backchannelLogoutUrl: { attributes: { 'backchannel.logout.url': other } },
  frontChannelLogoutUrl: { attributes: { 'frontchannel.logout.url': other } },
  postLogoutRedirectUris: { attributes: { 'post.logout.redirect.uris': trusted + '##+' } },
  cibaClientNotificationEndpoint: { attributes: { 'ciba.backchannel.client.notification.endpoint': other } },
};
for (const key of [
  'logoUri',
  'policyUri',
  'tosUri',
  'sectorIdentifierUri',
  'saml_assertion_consumer_url_post',
  'saml_assertion_consumer_url_redirect',
  'saml_artifact_binding_url',
  'saml_single_logout_service_url_post',
  'saml_single_logout_service_url_artifact',
  'saml_single_logout_service_url_redirect',
  'saml_single_logout_service_url_soap',
  'saml_artifact_resolution_service_url',
  'saml.metadataDescriptorUrl',
]) {
  fields[key] = { attributes: { [key]: other }, ...(key.startsWith('saml') ? { protocol: 'saml' } : {}) };
}
async function checkUris(admin, realm, issuer, app, update) {
  const edit = (metadata) =>
    adminCall(admin, realm, 'clients/' + app.id, { clientId: 'service', ...metadata });
  await update(uriRule());
  for (const [field, metadata] of Object.entries(fields)) {
    const response = await adminCall(
      admin,
      realm,
      'clients',
      { clientId: 'check-' + field, ...metadata },
      'POST',
    );
    assert.equal(response.status, 400, field);
    assert.equal(response.data.error, 'invalid_client_metadata', field);
    assert.equal(response.data.error_description, 'Invalid ' + field, field);
  }
  assert.equal((await edit({ name: 'Rename' })).status, 204);
  assert.equal((await edit({ redirectUris: [trusted, other] })).status, 400);
  assert.deepEqual((await admin.clients.findOne(app)).redirectUris, [other]);
  await update(uriRule(['redirectUris'], ['[', 'https://trusted[.]test/.*']));
  assert.equal((await edit({ redirectUris: [trusted], webOrigins: ['+'] })).status, 204);
  assert.equal((await edit({ redirectUris: ['/finish'] })).status, 400);
  for (const patterns of [[], ['[']]) {
    await update(uriRule(['redirectUris'], patterns));
    assert.equal(
      (await edit({ redirectUris: [trusted] })).data.error_description,
      'Invalid redirectUris: No valid allowed patterns configured',
    );
  }
  await update(uriRule([]));
  const { token } = await admin.realms.createClientsInitialAccess({ realm }, { count: 10 });
  const endpoint = issuer + '/clients-registrations/';
  const create = (format, data) => registrationRequest('POST', endpoint + format, token, data);
  const denied = ({ status, data }) => {
    assert.equal(status, 403);
    assert.equal(data.error, 'insufficient_scope');
    assert.equal(data.error_description, 'invalid_client_metadata');
  };
  const first = await create('default', { clientId: 'target', redirectUris: [trusted] });
  assert.equal(first.status, 201);
  denied(
    await registrationRequest('PUT', endpoint + 'default/target', first.data.registrationAccessToken, {
      clientId: 'target',
      ...fields.requestUris,
    }),
  );
  denied(await create('default', { clientId: 'other', ...fields.baseUrl }));
  for (const extra of [
    { client_uri: other },
    { logo_uri: other },
    { request_uris: [other] },
    { redirect_uris: [other] },
  ]) {
    denied(await create('openid-connect', { redirect_uris: [trusted], ...extra }));
  }
  await update(uriRule(['webOrigins']));
  assert.equal((await create('openid-connect', { redirect_uris: [other] })).status, 201);
}
async function checkSessions(admin, realm, issuer, app, update, user) {
  const url = issuer + '/protocol/openid-connect/';
  const creds = { client_id: 'service', client_secret: (await admin.clients.getClientSecret(app)).value };
  await update('secure-session', 'suppress-refresh-token-rotation');
  const run = async (params, missing) => {
    const response = await fetch(url + 'auth?' + new URLSearchParams(params), { redirect: 'manual' });
    await response.arrayBuffer();
    assert.equal(response.status, 302);
    const location = new URL(response.headers.get('location'));
    assert.equal(location.origin + location.pathname, other);
    assert.equal(location.searchParams.get('state'), params.state ?? null);
    assert.equal(location.searchParams.get('error'), missing ? 'invalid_request' : 'login_required');
    if (missing)
      assert.equal(location.searchParams.get('error_description'), 'Missing parameter: ' + missing);
  };
  const params = { client_id: 'service', redirect_uri: other, response_type: 'code', prompt: 'none' };
  await run({ ...params, scope: 'openid', state: 'saved' }, 'nonce');
  await run({ ...params, scope: 'profile', nonce: 'n' }, 'state');
  await run(params, 'state');
  await run({ ...params, scope: 'openid', nonce: 'n' });
  await run({ ...params, scope: 'openid', nonce: '' });
  await run({ ...params, state: 'ok' });
  const pushed = await post(url + 'ext/par/request', { ...creds, ...params, scope: 'openid' });
  assert.equal(pushed.status, 201);
  await run({ client_id: 'service', request_uri: (await pushed.json()).request_uri }, 'nonce');
  for (const rotation of [false, true]) {
    await admin.realms.update({ realm }, { revokeRefreshToken: rotation });
    const initial = await (
      await post(url + 'token', {
        ...creds,
        grant_type: 'password',
        username: 'alice',
        password: user.password,
        scope: 'openid',
      })
    ).json();
    assert.ok(initial.refresh_token);
    const res = await post(url + 'token', {
      ...creds,
      grant_type: 'refresh_token',
      refresh_token: initial.refresh_token,
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.ok(data.id_token && data.access_token);
    assert.ok(!Object.hasOwn(data, 'refresh_token'));
    assert.equal(data.refresh_expires_in, 0);
  }
}
export async function uriPolicyContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'uris-' + randomUUID();
  const user = await tenant(admin, realm);
  try {
    const issuer = baseUrl + '/realms/' + realm;
    const app = await admin.clients.create({
      clientId: 'service',
      redirectUris: [other],
      directAccessGrantsEnabled: true,
    });
    const update = async (...rules) => {
      await admin.clientPolicies.createProfiles({ profiles: [profile('Check', ...rules)] });
      await admin.clientPolicies.updatePolicy({ policies: [policy('Active', ['Check'])] });
    };
    await checkSessions(admin, realm, issuer, app, update, user);
    await checkUris(admin, realm, issuer, app, update);
    return 'Client URI patterns, authorization parameters and refresh responses passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
