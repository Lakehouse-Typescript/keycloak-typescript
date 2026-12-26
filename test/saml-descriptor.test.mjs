import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inflateRawSync } from 'node:zlib';
import { fixture, tenant } from './fixture.mjs';
import { descriptor, verifyDescriptor } from './saml-descriptor-contract.mjs';
import { samlBrokerSetup } from './saml-broker-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';
import { hidden } from './saml-frontchannel-contract.mjs';
import { submit, cookie } from './forms.mjs';

test('Realm metadata uses the configured algorithm and keeps a valid signing policy after a rejected update', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const realm = 'metadata';
  await admin.realms.create({
    realm,
    enabled: true,
    attributes: { 'saml.signature.algorithm': 'RSA_SHA512_MGF1', 'saml.descriptor.cache.seconds': '2678400' },
  });
  admin.setConfig({ realmName: realm });
  const url = baseUrl + '/realms/' + realm + '/protocol/saml/descriptor';
  const { active, keys } = await admin.realms.getKeys({ realm });
  const key = keys.find((k) => k.kid === active.RS256);
  const initial = await descriptor(url);
  verifyDescriptor(initial, key, 512, true);
  assert.equal(initial.getAttribute('cacheDuration'), 'P0Y1M0DT0H0M0.000S');
  await admin.realms.update({ realm }, { displayName: 'Partner' });
  for (const attributes of [
    { 'saml.signature.algorithm': 'unknown' },
    { 'saml.descriptor.cache.seconds': 'unclear' },
    { 'saml.descriptor.cache.seconds': '-1' },
  ])
    await assert.rejects(admin.realms.update({ realm }, { attributes }), (e) => e.response.status === 400);
  verifyDescriptor(await descriptor(url), key, 512, true);
  await admin.realms.update({ realm }, { attributes: { 'saml.descriptor.cache.seconds': '0' } });
  const plain = await descriptor(url);
  assert.equal(plain.getAttribute('cacheDuration'), 'P0Y0M0DT0H0M0.000S');
  assert.equal(plain.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature').length, 0);
});

test('The broker advertises the service index used in signed POST and Redirect login requests', async (t) => {
  const upstream = await fixture(t);
  const local = await fixture(t, { identityProviderOrigins: [upstream.baseUrl] });
  const ctx = await samlBrokerSetup(local, upstream, 'https://portal.example.org/finish', []);
  await ctx.change({
    signSpMetadata: 'true',
    xmlSigKeyInfoKeyNameTransformer: 'CERT_SUBJECT',
    attributeConsumingServiceIndex: '0',
    descriptorCacheSeconds: '0',
    attributeConsumingServiceName: 'Study <&> "work"',
  });
  const root = await descriptor(ctx.endpoint + '/descriptor');
  assert.ok(!root.hasAttribute('cacheDuration'));
  const { active, keys } = await local.admin.realms.getKeys({ realm: local.admin.realmName });
  verifyDescriptor(
    root,
    keys.find((k) => k.kid === active.RS256),
    256,
    false,
    ctx.cert.subject.split('\n').reverse().join(', '),
  );
  const service = root.getElementsByTagNameNS(
    'urn:oasis:names:tc:SAML:2.0:metadata',
    'AttributeConsumingService',
  )[0];
  assert.equal(service.getAttribute('index'), '0');
  assert.equal(service.firstChild.textContent, 'Study <&> "work"');
  const first = await fetch(ctx.start, { redirect: 'manual' });
  const xml = Buffer.from(hidden(await first.clone().text()).SAMLRequest, 'base64').toString();
  assert.match(xml, /AttributeConsumingServiceIndex="0"/);
  const login = await submit(first, {});
  const response = await submit(login, { username: 'alice', password: ctx.alice.password });
  const result = await submit(response, {}, cookie(first));
  assert.equal(result.status, 302);
  await ctx.check(result.headers.get('location'));
  await ctx.change({ postBindingAuthnRequest: 'false', attributeConsumingServiceIndex: '17' });
  const redirect = await fetch(ctx.start, { redirect: 'manual' });
  const request = new URL(redirect.headers.get('location')).searchParams;
  assert.ok(request.get('Signature'));
  const message = inflateRawSync(Buffer.from(request.get('SAMLRequest'), 'base64')).toString();
  assert.match(message, /AttributeConsumingServiceIndex="17"/);
  assert.equal((await fetch(redirect.headers.get('location'))).status, 200);
});

test('Signed public metadata registers requested fields as unbound SAML mappers and keeps provider settings private', async (t) => {
  const { baseUrl, admin } = await fixture(t);
  await tenant(admin);
  const alias = 'campus';
  const config = {
    entityId: 'urn:campus:sp',
    singleSignOnServiceUrl: baseUrl + '/realms/master/protocol/saml',
    clientSecret: 'private-marker',
    wantAuthnRequestsSigned: 'true',
    signSpMetadata: 'true',
  };
  await admin.identityProviders.create({ alias, providerId: 'saml', enabled: true, config });
  await admin.identityProviders.createMapper({
    alias,
    identityProviderMapper: {
      name: 'Course',
      identityProviderAlias: alias,
      identityProviderMapper: 'saml-user-attribute-idp-mapper',
      config: {
        'user.attribute': 'internal-field',
        'attribute.name': 'course',
        'attribute.friendly.name': 'studies',
        'attribute.name.format': 'ATTRIBUTE_FORMAT_UNSPECIFIED',
      },
    },
  });
  const root = await descriptor(baseUrl + '/realms/teams/broker/' + alias + '/endpoint/descriptor');
  const xml = root.toString();
  assert.doesNotMatch(xml, /private-marker|internal-field/);
  const { token } = await admin.realms.createClientsInitialAccess(
    { realm: 'teams' },
    { count: 1, expiration: 0 },
  );
  const register = (body) =>
    registrationRequest(
      'POST',
      baseUrl + '/realms/teams/clients-registrations/saml2-entity-descriptor',
      token,
      body,
      'application/xml',
    );
  const md = 'urn:oasis:names:tc:SAML:2.0:metadata';
  assert.equal(
    (await register(`<md:EntitiesDescriptor xmlns:md="${md}">${xml}${xml}</md:EntitiesDescriptor>`)).status,
    400,
  );
  const result = await register(xml);
  assert.equal(result.status, 201);
  const mapper = result.data.protocolMappers.find((m) => m.name === 'course');
  assert.equal(mapper.protocolMapper, 'saml-user-attribute-mapper');
  assert.deepEqual(mapper.config, {
    'attribute.name': 'course',
    'attribute.nameformat': 'Unspecified',
    'friendly.name': 'studies',
  });
  const imported = await admin.identityProviders.importFromUrl({
    providerId: 'saml',
    fromUrl: baseUrl + '/realms/teams/protocol/saml/descriptor',
  });
  assert.ok(imported.signingCertificate);
  assert.equal((await fetch(baseUrl + '/realms/teams/broker/missing/endpoint/descriptor')).status, 404);
  await admin.identityProviders.create({
    alias: 'other',
    providerId: 'oidc',
    enabled: true,
    config: { clientId: 'client' },
  });
  assert.equal((await fetch(baseUrl + '/realms/teams/broker/other/endpoint/descriptor')).status, 404);
});
