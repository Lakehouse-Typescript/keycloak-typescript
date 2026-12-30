import { strict as assert } from 'node:assert';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { getJwksCache } from 'openid-client';
import { fixture } from './fixture.mjs';
import { KeyCacheReset } from '../dist/providers/provider-key-cache.js';
import { remoteClient } from '../dist/broker/broker-client.js';
import { reloadProviderKeys } from '../dist/providers/provider-metadata.js';

const reject = (work) => assert.rejects(work, (e) => e.response?.status === 400);
async function source(t, handler) {
  const remote = createServer(handler);
  remote.listen(0, '127.0.0.1');
  await once(remote, 'listening');
  t.after(() => new Promise((resolve) => remote.close(resolve)));
  return 'http://127.0.0.1:' + remote.address().port;
}

test('provider discovery uses the configured origin, bounded responses and public fields', async (t) => {
  const visits = [];
  const origin = await source(t, (req, res) => {
    visits.push({ path: req.url, hasCredentials: !!(req.headers.authorization || req.headers.cookie) });
    if (req.url === '/redirect') return res.writeHead(302, { location: '/ignored' }).end();
    if (req.url === '/large') {
      res.write(' '.repeat(130 * 1024));
      return res.end(' '.repeat(130 * 1024) + '{}');
    }
    if (req.url === '/wrong') return res.end(JSON.stringify({ issuer: 'https://other.example.org' }));
    if (req.url === '/bad-keys') return res.end('{"keys":[]}');
    res.end(
      JSON.stringify({
        issuer: origin,
        token_endpoint: origin + '/token',
        clientSecret: 'ignored',
        other: 'ignored',
      }),
    );
  });
  const providerId = 'oidc',
    fromUrl = origin + '/discovery';
  const blocked = await fixture(t, { clientJwksOrigins: [origin] });
  await reject(blocked.admin.identityProviders.importFromUrl({ providerId, fromUrl }));
  assert.equal(visits.length, 0);
  const { admin, baseUrl } = await fixture(t, { identityProviderOrigins: [origin] });
  const api = admin.identityProviders;
  assert.deepEqual(await api.importFromUrl({ providerId, fromUrl }), {
    issuer: origin,
    tokenUrl: origin + '/token',
    metadataDescriptorUrl: fromUrl,
  });
  for (const address of [
    origin + '/redirect',
    origin + '/wrong',
    origin + '/large',
    baseUrl + '/realms/master',
    origin + '/#fragment',
  ]) {
    await reject(api.importFromUrl({ providerId, fromUrl: address }));
  }
  assert.deepEqual(await api.find(), []);
  await api.create({
    alias: 'demo',
    providerId,
    config: { issuer: origin, clientId: 'portal', useJwksUrl: 'true', jwksUrl: origin + '/bad-keys' },
  });
  assert.equal(await api.reloadKeys({ alias: 'demo' }), false);
  assert.deepEqual(
    visits.map((r) => r.path),
    ['/discovery', '/redirect', '/wrong', '/large', '/bad-keys'],
  );
  assert.ok(visits.every((r) => !r.hasCredentials));
});

test('key reload replaces verification material only after a valid public key set is available', async (t) => {
  const { baseUrl } = await fixture(t);
  const { keys } = await (await fetch(baseUrl + '/realms/master/protocol/openid-connect/certs')).json();
  const signing = keys.find((k) => k.use === 'sig');
  let published = [signing];
  const origin = await source(t, (_req, res) => res.end(JSON.stringify({ keys: published })));
  const tokens = {
    realm: { id: 'test' },
    issuer: baseUrl + '/realms/master',
    identityProviderOrigins: new Set([origin]),
  };
  const provider = {
    internalId: 'one',
    providerId: 'oidc',
    alias: 'partner',
    config: {
      issuer: origin,
      clientId: 'portal',
      useJwksUrl: 'true',
      jwksUrl: origin + '/keys',
      authorizationUrl: origin + '/auth',
      tokenUrl: origin + '/token',
    },
  };
  const cache = (server = tokens, p = provider) => getJwksCache(remoteClient(server, p).config);
  assert.equal(cache(), undefined);
  assert.equal(await reloadProviderKeys(tokens, provider), true);
  assert.equal(cache().jwks.keys[0].kid, signing.kid);
  assert.equal(cache({ ...tokens, identityProviderOrigins: new Set([origin]) }), undefined);
  assert.equal(cache(tokens, { ...provider, internalId: 'two' }), undefined);
  published = [{ ...signing, use: 'enc' }];
  assert.equal(await reloadProviderKeys(tokens, provider), false);
  assert.equal(cache().jwks.keys[0].kid, signing.kid);
  published = [{ ...signing, kid: 'next' }];
  assert.equal(await reloadProviderKeys(tokens, provider), true);
  assert.equal(cache().jwks.keys[0].kid, 'next');
  const other = { ...tokens, realm: { id: 'other' } };
  assert.equal(await reloadProviderKeys(other, provider), true);
  new KeyCacheReset(tokens.realm.id).apply(tokens.identityProviderOrigins, new Set());
  assert.equal(cache(), undefined);
  assert.equal(cache(other).jwks.keys[0].kid, 'next');
});

test('metadata forms reject ambiguous input and accept a SAML collection with a redirect binding', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const upload = async (providerId, content, extra) => {
    const body = new FormData();
    body.set('providerId', providerId);
    body.set('file', new Blob([content]), 'metadata');
    if (extra) body.append(...extra);
    return fetch(baseUrl + '/admin/realms/master/identity-provider/import-config', {
      method: 'POST',
      body,
      headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) },
    });
  };
  for (const args of [
    ['oidc', '{'],
    ['saml', '<test/>'],
    ['oidc', '{}', ['providerId', 'saml']],
    ['oidc', '{}', ['fromUrl', baseUrl]],
    ['unknown', '{}'],
  ]) {
    assert.equal((await upload(...args)).status, 400);
  }
  const saml = await upload(
    'saml',
    '<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><EntityDescriptor entityID="urn:example"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://id.example.org/login"/></IDPSSODescriptor></EntityDescriptor></EntitiesDescriptor>',
  );
  assert.equal(saml.status, 200);
  const result = await saml.json();
  assert.equal(result.postBindingAuthnRequest, 'false');
  assert.equal(result.validateSignature, 'false');
  assert.equal(result.idpEntityId, 'urn:example');
  assert.equal(result.singleSignOnServiceUrl, 'https://id.example.org/login');
});
