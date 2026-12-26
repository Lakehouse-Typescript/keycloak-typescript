import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inflateRawSync } from 'node:zlib';
import { fixture, tenant } from './fixture.mjs';
import { submit } from './forms.mjs';
import { serviceProvider } from './saml-contract.mjs';
import { authn } from './saml-redirect-contract.mjs';
import { registrationRequest, spDescription } from './registration-contract.mjs';

const sp = 'https://portal.example.org/sp',
  redirect = 'https://portal.example.org/redirect';
async function setup(t) {
  const { admin, baseUrl } = await fixture(t);
  const alice = await tenant(admin);
  const issuer = baseUrl + '/realms/teams',
    endpoint = issuer + '/protocol/saml';
  const config = serviceProvider(sp, 'https://portal.example.org/post');
  delete config.adminUrl;
  Object.assign(config.attributes, {
    'saml.force.post.binding': 'false',
    saml_assertion_consumer_url_redirect: redirect,
  });
  const app = await admin.clients.create(config);
  const update = (attributes) => admin.clients.update(app, { attributes });
  const login = (page) => submit(page, { username: 'alice', password: alice.password });
  return { admin, alice, issuer, endpoint, update, login };
}

test('SAML response binding requires a matching consumer or an explicit registered destination', async (t) => {
  const { endpoint, update, login } = await setup(t);
  await update({ saml_assertion_consumer_url_redirect: null });
  assert.equal((await authn(endpoint, 'POST', 'Redirect')).page.status, 400);
  assert.equal((await authn(endpoint, 'Redirect', 'Artifact')).page.status, 400);
  assert.equal((await authn(endpoint, 'Redirect', 'Redirect', false, redirect)).page.status, 400);
  const { page } = await authn(endpoint, 'Redirect', 'Redirect', false, 'https://portal.example.org/post');
  assert.equal(page.status, 200);
  const result = await login(page);
  assert.equal(result.status, 302);
  assert.equal(new URL(result.headers.get('location')).pathname, '/post');
});

test('SAML Redirect checks endpoint query names, signing settings and configuration changes before admission', async (t) => {
  const { admin, alice, endpoint, update, login } = await setup(t);
  for (const name of ['SAMLRequest', 'SAMLResponse', 'SAMLart', 'RelayState', 'SigAlg', 'Signature']) {
    await update({ saml_assertion_consumer_url_redirect: redirect + '?' + name + '=old' });
    assert.equal((await authn(endpoint, 'POST', 'Redirect')).page.status, 400);
  }
  await update({ saml_assertion_consumer_url_redirect: redirect, 'saml.signature.algorithm': 'unsupported' });
  assert.equal((await authn(endpoint, 'POST', 'Redirect')).page.status, 400);
  await update({ 'saml.signature.algorithm': 'RSA_SHA512_MGF1' });
  const { page } = await authn(endpoint, 'POST', 'Redirect');
  assert.equal(page.status, 200);
  await update({ 'saml.force.post.binding': 'true' });
  assert.equal((await login(page)).status, 400);
  assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
});

test('SAML Redirect supports assertion-only signing and omits an absent RelayState', async (t) => {
  const { endpoint, update, login } = await setup(t);
  await update({
    'saml.server.signature': 'false',
    'saml.server.signature.keyinfo.ext': 'true',
    'saml.signature.algorithm': 'RSA_SHA512',
    saml_assertion_consumer_url_post: null,
  });
  const result = await login(await fetch(endpoint + '/clients/portal'));
  assert.equal(result.status, 302);
  const params = new URL(result.headers.get('location')).searchParams;
  assert.deepEqual([...params.keys()], ['SAMLResponse']);
  const xml = inflateRawSync(Buffer.from(params.get('SAMLResponse'), 'base64')).toString();
  assert.ok(
    xml.includes('rsa-sha512') && xml.includes('alice@example.org') && !xml.includes('MessageSigningKeyId'),
  );
});

test('SAML registration retains Redirect login and logout metadata through the initial access flow', async (t) => {
  const { admin, issuer } = await setup(t);
  const { token } = await admin.realms.createClientsInitialAccess(
    { realm: admin.realmName },
    { count: 1, expiration: 0 },
  );
  const xml = spDescription
    .replace('HTTP-POST', 'HTTP-Redirect')
    .replace(
      '<NameIDFormat>',
      '<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sp.example.org/logout"/><NameIDFormat>',
    );
  const result = await registrationRequest(
    'POST',
    issuer + '/clients-registrations/saml2-entity-descriptor',
    token,
    xml,
    'application/xml',
  );
  assert.equal(result.status, 201);
  const [client] = await admin.clients.find({ clientId: 'demo-saml' });
  assert.equal(client.attributes.saml_assertion_consumer_url_redirect, 'https://sp.example.org/acs');
  assert.equal(client.attributes.saml_single_logout_service_url_redirect, 'https://sp.example.org/logout');
});
