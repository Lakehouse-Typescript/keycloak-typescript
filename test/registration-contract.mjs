import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { decodeJwt, decodeProtectedHeader, createLocalJWKSet, compactVerify } from 'jose';
import * as oidc from 'openid-client';
import { masterAdmin } from './fixture.mjs';

export const spDescription =
  '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="demo-saml"><SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat><AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.org/acs" index="1"/></SPSSODescriptor></EntityDescriptor>';
export async function registrationRequest(method, url, token, input, type = 'application/json') {
  const response = await fetch(url, {
    method,
    headers: {
      ...(token ? { authorization: 'Bearer ' + token } : {}),
      ...(input !== undefined ? { 'content-type': type } : {}),
    },
    body: typeof input === 'string' ? input : JSON.stringify(input),
    redirect: 'manual',
  });
  const text = await response.text();
  return {
    status: response.status,
    location: response.headers.get('location'),
    data: text ? JSON.parse(text) : {},
  };
}
export async function registrationContract(baseUrl, username, password) {
  const realm = 'registration-' + randomUUID();
  const admin = await masterAdmin(baseUrl, username, password);
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  try {
    const issuer = baseUrl + '/realms/' + realm;
    const registration = issuer + '/clients-registrations/';
    const endpoint = registration + 'openid-connect';
    const discovery = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
    assert.equal(discovery.registration_endpoint, endpoint);
    const keys = createLocalJWKSet(await (await fetch(discovery.jwks_uri)).json());
    function registrationClaimsFor(token, type, duration = 0) {
      const { alg, kid } = decodeProtectedHeader(token);
      assert.equal(alg, 'HS512');
      assert.ok(kid);
      const claims = decodeJwt(token);
      assert.equal(claims.iss, issuer);
      assert.equal(claims.aud, issuer);
      assert.equal(claims.typ, type);
      assert.ok(claims.jti);
      assert.equal(claims.exp, duration ? claims.iat + duration : 0);
      return claims;
    }
    const providers = await admin.realms.getClientRegistrationPolicyProviders({ realm });
    assert.ok(
      providers.find((p) => p.id === 'trusted-hosts').properties.some((p) => p.name === 'trusted-hosts'),
    );
    assert.ok(providers.some((p) => p.id === 'allowed-protocol-mappers'));
    const redirect_uris = ['https://app.example.org/callback'];
    const input = { client_name: 'Portal', redirect_uris, token_endpoint_auth_method: 'none' };
    const convert = (input, type) =>
      registrationRequest(
        'POST',
        baseUrl + '/admin/realms/' + realm + '/client-description-converter',
        master,
        input,
        type,
      );
    const master = await admin.getAccessToken();
    const json = await convert({ ...input, client_id: 'portal' });
    assert.equal(json.status, 200);
    assert.equal(json.data.clientId, 'portal');
    assert.equal(json.data.publicClient, true);
    assert.deepEqual(json.data.redirectUris, redirect_uris);
    const xml = await convert(spDescription, 'text/plain');
    assert.equal(xml.status, 200);
    assert.equal(xml.data.protocol, 'saml');
    assert.equal(xml.data.attributes.saml_name_id_format, 'email');
    assert.equal(xml.data.attributes.saml_assertion_consumer_url_post, 'https://sp.example.org/acs');
    const api = admin.realms;
    const initial = await api.createClientsInitialAccess(
      { realm },
      { count: 3, expiration: 300, webOrigins: ['https://portal.example.org'] },
    );
    const claims = registrationClaimsFor(initial.token, 'InitialAccessToken', 300);
    assert.equal(claims.jti, initial.id);
    assert.deepEqual(claims['allowed-origins'], ['https://portal.example.org']);
    async function remaining(expected) {
      const [record] = await api.getClientsInitialAccess({ realm });
      assert.equal(record.id, initial.id);
      assert.equal(record.remainingCount, expected);
      assert.equal(record.count, 3);
      assert.equal(record.token, undefined);
    }
    const create = (body, token = initial.token) => registrationRequest('POST', endpoint, token, body);
    assert.equal((await create(input, null)).status, 403);
    const rejected = await create({ ...input, client_id: 'custom' });
    assert.equal(rejected.status, 400);
    assert.equal(rejected.data.error, 'invalid_client_metadata');
    assert.equal((await create({ ...input, scope: 'unknown-scope' })).status, 403);
    await remaining(3);
    const config = await oidc.dynamicClientRegistration(
      new URL(issuer),
      {
        client_name: 'Worker',
        grant_types: ['client_credentials'],
        response_types: [],
        token_endpoint_auth_method: 'client_secret_post',
      },
      undefined,
      { initialAccessToken: initial.token, execute: [oidc.allowInsecureRequests] },
    );
    const worker = config.clientMetadata();
    assert.ok(worker.client_secret);
    const result = await oidc.clientCredentialsGrant(config);
    await compactVerify(result.access_token, keys);
    assert.equal(decodeJwt(result.access_token).azp, worker.client_id);
    await remaining(2);
    const created = await create(input);
    assert.equal(created.status, 201);
    const { client_id, registration_client_uri: uri, registration_access_token: token } = created.data;
    assert.equal(created.location, uri);
    assert.equal(uri, endpoint + '/' + client_id);
    assert.ok(!created.data.client_secret);
    const registrationClaims = registrationClaimsFor(token, 'RegistrationAccessToken');
    assert.equal(registrationClaims.registration_auth, 'authenticated');
    assert.deepEqual(registrationClaims['allowed-origins'], ['https://portal.example.org']);
    const [client] = await admin.clients.find({ clientId: client_id });
    assert.equal(client.id, client_id);
    assert.equal(client.fullScopeAllowed, false);
    assert.deepEqual(client.webOrigins, ['https://app.example.org']);
    assert.ok(!client.registrationAccessToken);
    const read = await registrationRequest('GET', uri, token);
    assert.equal(read.status, 200);
    assert.ok(read.data.registration_access_token === token);
    const update = await registrationRequest('PUT', uri, token, {
      ...input,
      client_id,
      client_name: 'Updated portal',
    });
    assert.equal(update.status, 200);
    assert.equal(update.data.client_name, 'Updated portal');
    assert.ok(update.data.registration_access_token && update.data.registration_access_token !== token);
    const replacement = await admin.clients.generateRegistrationAccessToken({ id: client.id });
    registrationClaimsFor(replacement.registrationAccessToken, 'RegistrationAccessToken');
    assert.ok(replacement.registrationAccessToken !== update.data.registration_access_token);
    assert.equal((await registrationRequest('DELETE', uri, replacement.registrationAccessToken)).status, 204);
    assert.equal((await admin.clients.find({ clientId: client_id })).length, 0);
    await remaining(1);
    const native = await registrationRequest('POST', registration + 'default', initial.token, {
      clientId: 'example',
      redirectUris: redirect_uris,
    });
    assert.equal(native.status, 201);
    assert.equal(native.location, registration + 'default/example');
    assert.ok(native.data.secret);
    assert.equal(native.data.fullScopeAllowed, false);
    assert.ok(
      (await registrationRequest('GET', native.location, native.data.registrationAccessToken)).data.secret ===
        native.data.secret,
    );
    await remaining(0);
    assert.equal((await create(input)).status, 401);
    await api.delClientsInitialAccess({ realm, id: initial.id });
    assert.deepEqual(await api.getClientsInitialAccess({ realm }), []);
    const samlGrant = await api.createClientsInitialAccess({ realm }, { count: 1, expiration: 0 });
    registrationClaimsFor(samlGrant.token, 'InitialAccessToken');
    const saml = await registrationRequest(
      'POST',
      registration + 'saml2-entity-descriptor',
      samlGrant.token,
      spDescription,
      'application/xml',
    );
    assert.equal(saml.status, 201);
    assert.equal(saml.data.protocol, 'saml');
    assert.equal(saml.data.clientId, 'demo-saml');
    assert.ok(saml.data.registrationAccessToken);
    assert.deepEqual(saml.data.redirectUris, ['https://sp.example.org/acs']);
    const providerType = 'org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy';
    const { id: parentId } = await api.findOne({ realm });
    const rules = await admin.components.find({ parent: parentId, type: providerType });
    const authenticated = rules.filter((r) => r.subType === 'authenticated');
    assert.ok(authenticated.some((r) => r.providerId === 'scope'));
    assert.ok(authenticated.some((r) => r.providerId === 'allowed-client-templates'));
    const add = (providerId, config = {}) =>
      admin.components.create({
        providerType,
        providerId,
        subType: 'authenticated',
        name: 'Test ' + providerId,
        parentId,
        config,
      });
    const consent = await add('consent-required');
    const disabled = await add('client-disabled');
    const rule = await admin.components.findOne(disabled);
    assert.equal(rule.parentId, parentId);
    await admin.components.update(disabled, { ...rule, name: 'Review before use' });
    assert.equal((await admin.components.findOne(disabled)).name, 'Review before use');
    const policyGrant = await api.createClientsInitialAccess({ realm }, { count: 2, expiration: 300 });
    const apply = (clientId) =>
      registrationRequest('POST', registration + 'default', policyGrant.token, {
        clientId,
        publicClient: true,
      });
    const controlled = await apply('needs-review');
    assert.equal(controlled.status, 201);
    assert.equal(controlled.data.enabled, false);
    assert.equal(controlled.data.consentRequired, true);
    await admin.components.del(disabled);
    await admin.components.del(consent);
    const limit = await add('max-clients', { 'max-clients': ['1'] });
    assert.equal((await apply('over-limit')).status, 403);
    await admin.components.del(limit);
    const active = await apply('active');
    assert.equal(active.status, 201);
    assert.equal(active.data.enabled, true);
    assert.equal(active.data.consentRequired, false);
    return 'Registration, metadata conversion, quotas, client credentials and management token rotation passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function registrationConcurrency(baseUrl, username, password) {
  const realm = 'quota-' + randomUUID();
  const admin = await masterAdmin(baseUrl, username, password);
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  try {
    const url = baseUrl + '/realms/' + realm + '/clients-registrations/default';
    const grant = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 300 });
    const create = (clientId) =>
      registrationRequest('POST', url, grant.token, { clientId, publicClient: true });
    await admin.clients.create({ clientId: 'taken', publicClient: true });
    assert.equal((await create('taken')).status, 400);
    const results = await Promise.all(['one', 'two', 'three'].map(create));
    assert.deepEqual(results.map((r) => r.status).sort(), [201, 401, 401]);
    const app = results.find((r) => r.status === 201);
    const modify = (name) =>
      registrationRequest('PUT', app.location, app.data.registrationAccessToken, {
        clientId: app.data.clientId,
        name,
      });
    const edits = await Promise.all(['First', 'Second'].map(modify));
    assert.deepEqual(edits.map((r) => r.status).sort(), [200, 401]);
    const saved = edits.find((r) => r.status === 200).data;
    const get = (token) => registrationRequest('GET', app.location, token);
    assert.equal((await get(saved.registrationAccessToken)).data.name, saved.name);
    assert.equal((await get(app.data.registrationAccessToken)).status, 401);
    const replacement = await admin.clients.generateRegistrationAccessToken({ id: app.data.id });
    assert.equal((await get(saved.registrationAccessToken)).status, 401);
    assert.equal((await get(replacement.registrationAccessToken)).status, 200);
    return 'Concurrent registration and rotation each committed exactly once';
  } finally {
    await admin.realms.del({ realm });
  }
}
