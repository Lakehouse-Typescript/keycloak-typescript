import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { policy, profile, adminCall } from './client-policy-contract.mjs';
import { masterAdmin } from './fixture.mjs';
import { registrationRequest } from './registration-contract.mjs';

export async function frontchannelContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'front-' + randomUUID();
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  try {
    const issuer = baseUrl + '/realms/' + realm;
    const metadata = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
    assert.equal(metadata.frontchannel_logout_supported, true);
    assert.equal(metadata.frontchannel_logout_session_supported, true);
    const setup = { redirect_uris: ['https://app.example.org/callback'], token_endpoint_auth_method: 'none' };
    const uri = 'https://app.example.org/logout?app=one';
    const input = { ...setup, frontchannel_logout_uri: uri };
    const converted = await registrationRequest(
      'POST',
      baseUrl + '/admin/realms/' + realm + '/client-description-converter',
      await admin.getAccessToken(),
      { ...input, client_id: 'app' },
    );
    assert.equal(converted.status, 200);
    assert.equal(converted.data.frontchannelLogout, true);
    assert.equal(converted.data.attributes['frontchannel.logout.url'], uri);
    assert.equal(converted.data.attributes['frontchannel.logout.session.required'], 'false');
    const ticket = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 300 });
    const created = await registrationRequest('POST', metadata.registration_endpoint, ticket.token, input);
    assert.equal(created.status, 201);
    const { client_id, registration_client_uri: endpoint } = created.data;
    const lookup = async () =>
      admin.clients.findOne({ id: (await admin.clients.find({ clientId: client_id }))[0].id });
    const check = async (response, url, required) => {
      assert.equal(response.data.frontchannel_logout_uri, url);
      assert.equal(response.data.frontchannel_logout_session_required, required);
      const client = await lookup();
      assert.equal(client.frontchannelLogout, true);
      assert.equal(client.attributes['frontchannel.logout.url'], url);
      assert.equal(client.attributes['frontchannel.logout.session.required'], String(required));
    };
    await check(created, uri, false);
    const update = (data, fields) =>
      registrationRequest('PUT', endpoint, data.registration_access_token, {
        ...setup,
        client_id,
        ...fields,
      });
    const second = uri + '2';
    const changed = await update(created.data, {
      frontchannel_logout_uri: second,
      frontchannel_logout_session_required: true,
    });
    assert.equal(changed.status, 200);
    await check(changed, second, true);
    const read = await registrationRequest('GET', endpoint, changed.data.registration_access_token);
    assert.equal(read.status, 200);
    await check(read, second, true);
    const removed = await update(changed.data, {});
    assert.equal(removed.status, 200);
    const client = await lookup();
    assert.equal(removed.data.frontchannel_logout_uri, undefined);
    assert.equal(removed.data.frontchannel_logout_session_required, false);
    assert.equal(client.frontchannelLogout, false);
    assert.equal(client.attributes['frontchannel.logout.url'], undefined);
    const configure = async (allowed) =>
      admin.clientPolicies.createProfiles({
        profiles: [
          profile('Secure', {
            executor: 'secure-logout',
            configuration: { 'allow-front-channel-logout': allowed },
          }),
        ],
      });
    await configure(false);
    await admin.clientPolicies.updatePolicy({ policies: [policy('Browser', ['Secure'])] });
    const optIn = { frontchannelLogout: true, attributes: { 'frontchannel.logout.url': uri } };
    const create = (data) => adminCall(admin, realm, 'clients', { clientId: 'strict', ...data }, 'POST');
    for (const data of [{ frontchannelLogout: true }, { attributes: optIn.attributes }]) {
      const denied = await create(data);
      assert.equal(denied.status, 400);
      assert.equal(denied.data.error, 'invalid_registration');
    }
    await configure(true);
    assert.equal((await create(optIn)).status, 201);
    const [strict] = await admin.clients.find({ clientId: 'strict' });
    await configure(false);
    const suspended = await adminCall(admin, realm, 'clients/' + strict.id, { enabled: false });
    assert.equal(suspended.status, 204);
    const modified = await adminCall(admin, realm, 'clients/' + strict.id, optIn);
    assert.equal(modified.status, 400);
    assert.equal(modified.data.error, 'invalid_registration');
    return 'Front-channel logout discovery, conversion and dynamic registration passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
