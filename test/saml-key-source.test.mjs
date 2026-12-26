import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { fixture, tenant, post } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { samlBrokerSetup } from './saml-broker-contract.mjs';
import { providerType } from './key-contract.mjs';
import { setup, redirect_uri } from './session-fixture.mjs';
import { hidden, participant } from './saml-frontchannel-contract.mjs';
import { authentication, signMessage, artifactReceiver } from './saml-incoming-contract.mjs';
import { receiver } from './saml-backchannel-contract.mjs';

async function host(t) {
  const paths = [],
    errors = [];
  const server = createServer(async (req, res) => {
    try {
      assert.equal(req.method, 'GET');
      assert.ok(!req.headers.authorization && !req.headers.cookie);
      paths.push(req.url);
      const text = await site.document(req.url);
      if (text === 'redirect') return res.writeHead(302, { location: '/other' }).end();
      res.writeHead(200, { 'content-type': 'application/samlmetadata+xml' }).end(text);
    } catch (e) {
      errors.push(e);
      res.writeHead(500).end();
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    assert.deepEqual(errors, []);
  });
  const site = { paths, origin: 'http://127.0.0.1:' + server.address().port };
  return site;
}
const key = (cert, use = 'signing') =>
  `<KeyDescriptor${use ? ' use="' + use + '"' : ''}><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>`;
const md = 'urn:oasis:names:tc:SAML:2.0:metadata';
function metadata(entity, keys, role = 'SP', options = '', roleOptions = '') {
  return `<EntityDescriptor xmlns="${md}" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="${entity}" ${options}><${role}SSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" ${roleOptions}>${keys}</${role}SSODescriptor></EntityDescriptor>`;
}
const dynamic = (site, path = '/keys') => ({
  'saml.useMetadataDescriptorUrl': 'true',
  'saml.metadataDescriptorUrl': site.origin + path,
  'saml.signing.certificate': null,
  'saml.encryption.certificate': null,
});
const content = async (url) => (await fetch(url)).text();

async function rotate(admin, providerId = 'rsa-generated') {
  const realm = admin.realmName;
  const { id: parentId } = await admin.realms.findOne({ realm });
  const [initial] = (await admin.components.find({ parent: parentId, type: providerType })).filter(
    (c) => c.providerId === providerId,
  );
  await admin.components.create({
    providerType,
    providerId,
    parentId,
    name: 'Next ' + providerId,
    config: { priority: ['250'], keySize: ['2048'] },
  });
  await admin.components.update(
    { id: initial.id },
    { ...initial, config: { ...initial.config, enabled: ['false'], active: ['false'] } },
  );
}

test('Remote broker and application metadata rotate signing keys independently and refresh encryption keys on cache clear', async (t) => {
  const site = await host(t);
  const upstream = await fixture(t, { clientJwksOrigins: [site.origin] });
  const local = await fixture(t, { identityProviderOrigins: [upstream.baseUrl, site.origin] });
  const ctx = await samlBrokerSetup(
    local,
    upstream,
    'https://portal.example.org/finish',
    [],
    false,
    true,
    true,
  );
  site.document = (path) =>
    content(path === '/idp' ? ctx.source + '/protocol/saml/descriptor' : ctx.endpoint + '/descriptor');
  await ctx.change(
    {
      useMetadataDescriptorUrl: 'true',
      metadataDescriptorUrl: site.origin + '/idp',
      signingCertificate: '',
      signSpMetadata: 'true',
    },
    dynamic(site, '/sp'),
  );
  const reload = () => local.admin.identityProviders.reloadKeys({ alias: ctx.alias });
  assert.equal(await reload(), true);
  const login = async () => {
    const page = await fetch(ctx.start, { redirect: 'manual' });
    const form = await submit(page, {});
    assert.equal(form.status, 200);
    const assertion = await submit(form, { username: 'alice', password: ctx.alice.password });
    assert.equal(assertion.status, 200);
    const response = await submit(assertion, {}, cookie(page));
    assert.equal(response.status, 302);
    return ctx.check(response.headers.get('location'));
  };
  const id = await login();
  assert.equal(await login(), id);
  assert.deepEqual(site.paths, ['/idp', '/sp']);
  await rotate(upstream.admin);
  assert.equal(await login(), id);
  assert.deepEqual(site.paths, ['/idp', '/sp', '/idp']);
  await rotate(local.admin);
  assert.equal(await login(), id);
  assert.deepEqual(site.paths, ['/idp', '/sp', '/idp', '/sp']);
  await rotate(local.admin, 'rsa-enc-generated');
  await upstream.admin.cache.clearKeysCache();
  assert.equal(await login(), id);
  assert.equal(site.paths.at(-1), '/sp');
  assert.equal(site.paths.length, 5);
  const working = site.document;
  site.document = () => '<invalid/>';
  assert.equal(await reload(), false);
  assert.equal(await login(), id);
  site.document = working;
  await local.admin.cache.clearKeysCache();
  assert.equal(await login(), id);
  assert.deepEqual(site.paths.slice(5), ['/idp', '/idp']);
});

test('SAML application key lookup coalesces concurrent requests, honors descriptor lifetime and selects only matching roles and keys', async (t) => {
  const site = await host(t);
  const { admin, baseUrl } = await fixture(t, { clientJwksOrigins: [site.origin] });
  await tenant(admin);
  const issuer = baseUrl + '/realms/teams';
  const app = await participant(admin, issuer, 'https://store.example.org', 'orders');
  const cert = app.provider.attributes['saml.signing.certificate'];
  const other = app.cert.raw.toString('base64');
  await admin.clients.update(app.ref, { attributes: dynamic(site) });
  const send = () =>
    post(app.entryPoint, {
      SAMLRequest: Buffer.from(signMessage(authentication(app), app)).toString('base64'),
    });
  const collection = (doc) =>
    `<EntitiesDescriptor xmlns="${md}">${metadata('urn:other', key(other))}${doc}</EntitiesDescriptor>`;
  site.document = () => collection(metadata(app.entity, key(other) + key(cert, '')));
  const results = await Promise.all([send(), send(), send(), send()]);
  assert.deepEqual(
    results.map((r) => r.status),
    [200, 200, 200, 200],
  );
  assert.equal(site.paths.length, 1);
  admin.setConfig({ realmName: 'master' });
  await admin.cache.clearKeysCache();
  admin.setConfig({ realmName: 'teams' });
  assert.equal((await send()).status, 200);
  assert.equal(site.paths.length, 1);
  await admin.cache.clearKeysCache();
  site.document = () => metadata(app.entity, key(cert), 'SP', 'cacheDuration="P1D"', 'cacheDuration="PT0S"');
  assert.equal((await send()).status, 200);
  assert.equal((await send()).status, 200);
  assert.equal(site.paths.length, 3);
  site.document = () => metadata(app.entity, key(other));
  // A mismatch can refresh a cached key once, never a fresh download.
  for (const requests of [4, 5, 5]) {
    assert.equal((await send()).status, 400);
    assert.equal(site.paths.length, requests);
  }
  for (const body of [
    metadata('other', key(cert)),
    metadata(app.entity, key(cert), 'IDP'),
    metadata(app.entity, key(cert, 'encryption')),
    metadata(app.entity, key(cert), 'SP', 'validUntil="2020-01-01T00:00:00Z"'),
    metadata(app.entity, key(cert), 'SP', 'cacheDuration="PT"'),
    metadata(
      app.entity,
      key(other).replace('</ds:X509Data>', `<ds:X509Certificate>${cert}</ds:X509Certificate></ds:X509Data>`),
    ),
    collection(metadata(app.entity, key(cert)) + metadata(app.entity, key(cert))),
    'redirect',
    ' '.repeat(262145),
  ]) {
    await admin.cache.clearKeysCache();
    site.document = () => body;
    assert.equal((await send()).status, 400);
  }
  assert.ok(!site.paths.includes('/other'));
});

test('A metadata URL uses its own approved origin list and never falls back to a pinned certificate', async (t) => {
  const site = await host(t);
  const { admin, baseUrl } = await fixture(t, { identityProviderOrigins: [site.origin] });
  await tenant(admin);
  const app = await participant(admin, baseUrl + '/realms/teams', 'https://store.example.org', 'orders');
  const cert = app.provider.attributes['saml.signing.certificate'];
  site.document = () => metadata(app.entity, key(cert));
  await admin.clients.update(app.ref, { attributes: { ...dynamic(site), 'saml.signing.certificate': cert } });
  const page = await fetch(await app.sp.getAuthorizeUrlAsync('login', {}));
  assert.equal(page.status, 400);
  assert.deepEqual(site.paths, []);
  const alias = 'shop',
    config = {
      idpEntityId: app.entity,
      singleSignOnServiceUrl: site.origin + '/login',
      signingCertificate: cert,
      useMetadataDescriptorUrl: 'true',
    };
  await assert.rejects(
    admin.identityProviders.create({ alias, providerId: 'saml', enabled: true, config }),
    (e) => e.response.status === 400,
  );
  config.metadataDescriptorUrl = site.origin + '/keys';
  const provider = { alias, providerId: 'saml', enabled: true, config };
  await admin.identityProviders.create(provider);
  assert.equal(await admin.identityProviders.reloadKeys({ alias }), false);
  await admin.identityProviders.update({ alias }, { ...provider, enabled: false });
  assert.equal(await admin.identityProviders.reloadKeys({ alias }), false);
  assert.deepEqual(site.paths, ['/keys']);
});

test('Incoming artifacts and SOAP logout use the application metadata certificate', async (t) => {
  const site = await host(t);
  const resolver = await artifactReceiver(),
    soap = await receiver();
  t.after(resolver.close);
  t.after(soap.close);
  const errors = [];
  const ctx = await fixture(t, {
    clientJwksOrigins: [site.origin],
    clientRequestOrigins: [resolver.origin],
    clientAdminOrigins: [soap.origin],
    onError: (e) => errors.push(e),
  });
  const session = await soap.setup(ctx, 'teams');
  const app = await resolver.register(ctx.admin, session.issuer);
  const cert = app.provider.attributes['saml.signing.certificate'];
  const cert2 = session.provider.attributes['saml.signing.certificate'];
  site.document = (path) =>
    path === '/application' ? metadata(app.entity, key(cert)) : metadata(soap.entity, key(cert2));
  await ctx.admin.clients.update(app.ref, { attributes: dynamic(site, '/application') });
  await ctx.admin.clients.update(session.ref, { attributes: dynamic(site, '/soap') });
  const artifact = resolver.offer(app, signMessage(authentication(app), app));
  assert.equal((await post(app.entryPoint, { SAMLart: artifact })).status, 200);
  const profile = await session.login();
  await ctx.admin.cache.clearKeysCache();
  await session.logout();
  session.check(profile);
  assert.deepEqual(errors, []);
  assert.deepEqual(site.paths, ['/application', '/soap', '/soap']);
});

test('Browser logout resolves signed artifacts and verifies the return after an application key cache reset', async (t) => {
  const site = await host(t);
  const app = await setup(t, { clientJwksOrigins: [site.origin] });
  const party = await participant(app.admin, app.issuer, 'https://shop.example.org', 'shop', 'Artifact');
  site.document = () => metadata(party.entity, key(party.provider.attributes['saml.signing.certificate']));
  await app.admin.clients.update(party.ref, { attributes: dynamic(site) });
  const { identity, tokens } = await app.login('one');
  const { profile } = await party.login(null, identity);
  const query = new URLSearchParams({
    id_token_hint: tokens.id_token,
    post_logout_redirect_uri: redirect_uri,
  });
  const logout = await fetch(app.issuer + '/protocol/openid-connect/logout?' + query, {
    headers: { cookie: identity },
    redirect: 'manual',
  });
  assert.equal(logout.status, 200);
  await app.admin.cache.clearKeysCache();
  const request = await party.read(hidden(await logout.text()), profile);
  assert.deepEqual(site.paths, ['/keys', '/keys']);
  await app.admin.cache.clearKeysCache();
  const result = await post(party.entryPoint, party.answer(request), { cookie: cookie(logout) });
  assert.equal(result.status, 302);
  assert.equal(result.headers.get('location'), redirect_uri);
  assert.deepEqual(site.paths, ['/keys', '/keys', '/keys']);
  assert.deepEqual(await app.sessions(), []);
});
