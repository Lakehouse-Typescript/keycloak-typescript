import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin } from './fixture.mjs';
import { policy, profile, auto, adminCall } from './client-policy-contract.mjs';
import { registrationRequest as request } from './registration-contract.mjs';

export const sourceCondition = 'client-updater-source-host';
export const loopback = ['127.0.0.1', '::1'];

export async function configureHosts(admin, realm, hosts, source = true, uris = true) {
  const { id: parentId } = await admin.realms.findOne({ realm });
  const config = (list, checkSource, checkUrls) => ({
    'trusted-hosts': list,
    'host-sending-registration-request-must-match': [String(checkSource)],
    'client-uris-must-match': [String(checkUrls)],
  });
  const body = {
    parentId,
    providerType: 'org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy',
    providerId: 'trusted-hosts',
    subType: 'authenticated',
    name: 'Host limits',
  };
  const rule = await admin.components.create({ ...body, config: config(hosts, source, uris) });
  return (list, checkSource = true, checkUrls = true) =>
    admin.components.update(rule, { ...rule, ...body, config: config(list, checkSource, checkUrls) });
}

export async function trustedHostsContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'hosts-' + randomUUID();
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  try {
    const endpoint = baseUrl + '/realms/' + realm + '/clients-registrations/default';
    const profiles = [
      profile('Consent', auto('consent-required')),
      profile('Keep', 'registration-access-token-rotation-disabled'),
      profile('Mappers', {
        executor: 'allowed-protocol-mappers',
        configuration: { 'allowed-protocol-mapper-types': ['oidc-full-name-mapper'] },
      }),
    ];
    await admin.clientPolicies.createProfiles({ profiles });
    const select = async (hosts, negative = false, names = ['Consent']) => {
      const rule = policy('Peer', names, sourceCondition, {
        'trusted-hosts': hosts,
        'is-negative-logic': negative,
      });
      const result = await adminCall(admin, realm, 'client-policies/policies', { policies: [rule] });
      assert.equal(result.status, 204);
    };
    const outside = ['192.0.2.18'];
    for (const [patterns, negative, consent] of [
      [loopback, false, true],
      [['localhost'], false, true],
      [['*.localhost'], false, true],
      [outside, false, false],
      [outside, true, true],
      [loopback, true, false],
    ]) {
      await select(patterns, negative);
      const clientId = randomUUID();
      const app = await admin.clients.create({ clientId, consentRequired: false });
      assert.equal((await admin.clients.findOne(app)).consentRequired, consent, patterns.join(','));
      await admin.clients.update(app, { clientId, consentRequired: false });
      assert.equal((await admin.clients.findOne(app)).consentRequired, consent);
    }
    await select(loopback, false, ['Consent', 'Keep']);
    const allowed = ['localhost', '*.example.test'];
    const change = await configureHosts(admin, realm, allowed);
    const grant = await admin.realms.createClientsInitialAccess({ realm }, { count: 30 });
    const register = (host, extra = {}) =>
      request('POST', endpoint, grant.token, {
        clientId: randomUUID(),
        redirectUris: ['https://' + host + '/callback'],
        ...extra,
      });
    const denied = (result) => {
      assert.equal(result.status, 403);
      assert.equal(result.data.error, 'insufficient_scope');
    };
    const app = await register('deep.portal.example.test');
    assert.equal(app.status, 201);
    assert.equal(app.data.consentRequired, true);
    assert.equal((await register('example.test')).status, 201);
    denied(await register('otherexample.test'));
    denied(await register('example.test.invalid'));
    const external = 'https://outside.invalid/page';
    for (const extra of [
      { baseUrl: external },
      { adminUrl: external },
      { rootUrl: external },
      { webOrigins: ['https://outside.invalid'] },
      { attributes: { 'request.uris': 'https://example.test/a##' + external } },
      { attributes: { 'post.logout.redirect.uris': '+##' + external } },
      { attributes: { 'frontchannel.logout.url': external } },
    ]) {
      denied(await register('example.test', extra));
    }
    const uri = endpoint + '/' + app.data.clientId;
    const token = app.data.registrationAccessToken;
    const edit = {
      clientId: app.data.clientId,
      redirectUris: ['https://portal.example.test/return'],
      consentRequired: false,
    };
    await change(outside, true, false);
    denied(await register('example.test'));
    for (const method of ['GET', 'PUT', 'DELETE'])
      denied(await request(method, uri, token, method === 'PUT' ? edit : undefined));
    await change(['*.example.test'], false, true);
    const existing = await request('GET', uri, token);
    assert.equal(existing.status, 200);
    assert.deepEqual(existing.data.redirectUris, app.data.redirectUris);
    const updated = await request('PUT', uri, token, edit);
    assert.equal(updated.status, 200);
    assert.equal(updated.data.consentRequired, true);
    assert.ok(updated.data.registrationAccessToken === token);
    assert.equal((await request('DELETE', uri, token)).status, 204);
    await change(loopback, true, false);
    assert.equal((await register('otherexample.test')).status, 201);
    await select(loopback, false, ['Mappers']);
    const ref = await admin.clients.create({ clientId: 'mapper-target' });
    const mapper = 'clients/' + ref.id + '/protocol-mappers/models';
    const fullName = {
      protocol: 'openid-connect',
      name: 'Name',
      protocolMapper: 'oidc-full-name-mapper',
      config: {},
    };
    const attribute = {
      ...fullName,
      name: 'Attribute',
      protocolMapper: 'oidc-usermodel-attribute-mapper',
      config: { 'user.attribute': 'office', 'claim.name': 'office' },
    };
    assert.equal((await adminCall(admin, realm, mapper, fullName, 'POST')).status, 201);
    assert.equal((await adminCall(admin, realm, mapper, attribute, 'POST')).status, 400);
    await select(outside, false, ['Mappers']);
    assert.equal((await adminCall(admin, realm, mapper, attribute, 'POST')).status, 201);
    return 'Source IP and DNS conditions, mapper writes, trusted URI hosts and registration management passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
