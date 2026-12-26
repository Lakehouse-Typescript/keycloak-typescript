import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixture, tenant } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { providerType } from './key-contract.mjs';
import { serviceProvider } from './saml-contract.mjs';
import { samlBrokerSetup } from './saml-broker-contract.mjs';
import { registrationRequest, spDescription } from './registration-contract.mjs';

const enc11 = 'http://www.w3.org/2009/xmlenc11#';
async function encryptedBroker(t) {
  const upstream = await fixture(t);
  const local = await fixture(t, { identityProviderOrigins: [upstream.baseUrl] });
  const context = await samlBrokerSetup(
    local,
    upstream,
    'https://portal.example.org/finish',
    [],
    false,
    true,
  );
  async function begin() {
    const start = await fetch(context.start, { redirect: 'manual' });
    const login = await submit(start, {});
    const response = await submit(login, { username: 'alice', password: context.alice.password });
    assert.equal(response.status, 200);
    return () => submit(response, {}, cookie(start));
  }
  const login = async () => (await begin())();
  return { ...context, begin, login };
}

test('Encrypted SAML broker accepts signed assertions, signed responses and both signatures', async (t) => {
  const { check, login, change } = await encryptedBroker(t);
  const signed = await login();
  assert.equal(signed.status, 302);
  const id = await check(signed.headers.get('location'));
  for (const [provider, client] of [
    [{}, { 'saml.server.signature': 'false', 'saml.encryption.algorithm': enc11 + 'aes192-gcm' }],
    [
      { wantAssertionsSigned: 'false' },
      { 'saml.assertion.signature': 'false', 'saml.encryption.algorithm': enc11 + 'aes128-gcm' },
    ],
    [
      {},
      {
        'saml.encryption.keyAlgorithm': enc11 + 'rsa-oaep',
        'saml.encryption.digestMethod': 'http://www.w3.org/2001/04/xmldsig-more#sha384',
        'saml.encryption.maskGenerationFunction': enc11 + 'mgf1sha384',
      },
    ],
  ]) {
    await change(provider, client);
    const response = await login();
    assert.equal(response.status, 302);
    assert.equal(await check(response.headers.get('location')), id);
  }
});

test('Encrypted SAML broker enforces confidentiality, realm key usage and signature requirements independently', async (t) => {
  const { login, change, admin, cert } = await encryptedBroker(t);
  for (const attributes of [
    { 'saml.encrypt': 'false' },
    { 'saml.encryption.certificate': cert.raw.toString('base64') },
    { 'saml.assertion.signature': 'false' },
  ]) {
    await change({}, attributes);
    assert.equal((await login()).status, 400);
  }
  assert.deepEqual(await admin.users.find({ email: 'alice@example.org' }), []);
});

test('Passive SAML recipient keys finish outstanding sign-ins and disabled keys retire', async (t) => {
  const { begin, admin, check, issuer, alias } = await encryptedBroker(t);
  const realm = admin.realmName;
  const { id: parentId } = await admin.realms.findOne({ realm });
  const keys = await admin.components.find({ parent: parentId, type: providerType });
  const initial = keys.find((c) => c.providerId === 'rsa-enc-generated');
  const pending = await begin();
  await admin.components.create({
    parentId,
    providerType,
    providerId: initial.providerId,
    name: 'next-recipient',
    config: { priority: ['200'] },
  });
  const retire = (enabled) =>
    admin.components.update(
      { id: initial.id },
      { ...initial, config: { ...initial.config, active: ['false'], enabled: [String(enabled)] } },
    );
  await retire(true);
  const descriptor = await fetch(
    admin.baseUrl + '/admin/realms/' + realm + '/identity-provider/instances/' + alias + '/export',
    { headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
  );
  const xml = await descriptor.text();
  const { keys: published } = await (await fetch(issuer + '/protocol/openid-connect/certs')).json();
  const recipients = published.filter((k) => k.use === 'enc');
  assert.equal(recipients.length, 2);
  assert.ok(xml.includes(recipients[0].x5c[0]) && !xml.includes(recipients[1].x5c[0]));
  const result = await pending();
  assert.equal(result.status, 302);
  await check(result.headers.get('location'));
  const later = await begin();
  await retire(false);
  assert.equal((await later()).status, 400);
});

test('SAML client requires a usable recipient certificate and supported encryption parameters before login', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const alice = await tenant(admin);
  const issuer = baseUrl + '/realms/teams';
  const { keys } = await (await fetch(issuer + '/protocol/openid-connect/certs')).json();
  const cert = keys.find((k) => k.use === 'enc').x5c[0];
  const config = serviceProvider('https://example.org/sp', 'https://example.org/acs');
  config.attributes['saml.encrypt'] = 'true';
  const app = await admin.clients.create(config);
  const url = issuer + '/protocol/saml/clients/portal';
  assert.equal((await fetch(url)).status, 400);
  config.attributes['saml.encryption.certificate'] = cert;
  await admin.clients.update(app, { attributes: { ...config.attributes, 'saml.encrypt': 'invalid' } });
  assert.equal((await fetch(url)).status, 400);
  // Client updates merge attributes. Reset the other settings between cases.
  for (const name of ['algorithm', 'keyAlgorithm', 'digestMethod', 'maskGenerationFunction'])
    config.attributes['saml.encryption.' + name] = null;
  for (const settings of [
    { certificate: 'unavailable' },
    { algorithm: enc11 + 'unknown' },
    { keyAlgorithm: 'unknown' },
    { digestMethod: 'http://www.w3.org/2001/04/xmlenc#sha512' },
    { maskGenerationFunction: enc11 + 'mgf1sha384' },
  ]) {
    const attributes = { ...config.attributes };
    for (const [name, value] of Object.entries(settings)) attributes['saml.encryption.' + name] = value;
    await admin.clients.update(app, { attributes });
    assert.equal((await fetch(url)).status, 400);
  }
  await admin.clients.update(app, config);
  const start = await fetch(url);
  assert.equal(start.status, 200);
  await admin.clients.update(app, { attributes: { ...config.attributes, 'saml.encrypt': 'false' } });
  assert.equal((await submit(start, { username: 'alice', password: alice.password })).status, 400);
  assert.equal((await admin.users.listSessions({ id: alice.id })).length, 0);
});

test('SAML metadata registration keeps distinct encryption and signing certificates', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  await tenant(admin);
  const realm = admin.realmName,
    issuer = baseUrl + '/realms/' + realm;
  const { keys } = await (await fetch(issuer + '/protocol/openid-connect/certs')).json();
  const signing = keys.find((k) => k.use === 'sig').x5c[0],
    encryption = keys.find((k) => k.use === 'enc').x5c[0];
  const key = (use, cert) =>
    `<KeyDescriptor use="${use}"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>${cert}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>`;
  const xml = spDescription.replace(
    '<NameIDFormat>',
    key('encryption', encryption) + key('signing', signing) + '<NameIDFormat>',
  );
  const { token } = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 0 });
  const result = await registrationRequest(
    'POST',
    issuer + '/clients-registrations/saml2-entity-descriptor',
    token,
    xml,
    'application/xml',
  );
  assert.equal(result.status, 201);
  const [client] = await admin.clients.find({ clientId: 'demo-saml' });
  assert.equal(client.attributes['saml.encrypt'], 'true');
  assert.equal(client.attributes['saml.encryption.certificate'], encryption);
  assert.equal(client.attributes['saml.signing.certificate'], signing);
});

test('SAML broker redirects use explicit client web origins and preserve the registered form destination', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const alice = await tenant(admin);
  const acs = 'https://example.org/saml';
  const config = serviceProvider('https://example.org/sp', acs);
  config.webOrigins = [
    'https://portal.example.org',
    '+',
    '*',
    'https://*.example.org',
    'https://other.example.org/subpath',
  ];
  await admin.clients.create(config);
  const page = await fetch(baseUrl + '/realms/teams/protocol/saml/clients/portal');
  const response = await submit(page, { username: 'alice', password: alice.password });
  assert.equal(response.status, 200);
  const policy = response.headers.get('content-security-policy');
  assert.equal(policy.split('form-action ')[1], 'https://example.org https://portal.example.org');
  assert.ok((await response.text()).includes('action="' + acs + '"'));
});
