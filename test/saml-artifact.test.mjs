import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { X509Certificate } from 'node:crypto';
import { SAML } from '@node-saml/node-saml';
import { generate } from 'selfsigned';
import { fixture, masterAdmin, tenant } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { certificate, serviceProvider } from './saml-contract.mjs';
import { samlBrokerSetup } from './saml-broker-contract.mjs';
import {
  appId,
  artifactClient,
  concurrentArtifacts,
  consumer,
  containsResponse,
  issueArtifact,
  resolveArtifact,
} from './saml-artifact-contract.mjs';
import { registrationRequest, spDescription } from './registration-contract.mjs';

async function storage(t) {
  const dir = await mkdtemp(join(tmpdir(), 'saml-art-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(dir, 'store.sqlite') };
}
test('Two SQL connections resolve one artifact exactly once', async (t) => {
  await concurrentArtifacts(await storage(t));
});
test('An outstanding artifact survives a restart, expires and follows session revocation', async (t) => {
  const db = await storage(t);
  const first = await fixture(null, { storage: db });
  const issuer = first.baseUrl + '/realms/teams';
  let alice, issued, app;
  try {
    alice = await tenant(first.admin);
    app = await first.admin.clients.create(artifactClient());
    issued = await issueArtifact(issuer, alice);
  } finally {
    await first.server.close();
  }
  const file = new Database(db.filename);
  t.after(() => file.close());
  const entry = file.prepare("select * from tickets where kind='saml-artifact'").get();
  assert.ok(!JSON.stringify(entry).includes(issued.artifact));
  const second = await fixture(t, {
    storage: db,
    bootstrapAdmin: first.bootstrapAdmin,
    port: Number(new URL(first.baseUrl).port),
  });
  second.admin.setConfig({ realmName: 'teams' });
  assert.ok(containsResponse(await resolveArtifact(issuer, issued.artifact)));
  const expired = await issueArtifact(issuer, alice);
  file.prepare("update tickets set expires=0 where kind='saml-artifact'").run();
  assert.ok(!containsResponse(await resolveArtifact(issuer, expired.artifact)));
  const revoked = await issueArtifact(issuer, alice);
  await second.admin.users.logout({ id: alice.id });
  assert.ok(!containsResponse(await resolveArtifact(issuer, revoked.artifact)));
  const updated = await issueArtifact(issuer, alice);
  await second.admin.clients.update(app, { attributes: { 'saml.signature.algorithm': 'RSA_SHA512' } });
  assert.ok(!containsResponse(await resolveArtifact(issuer, updated.artifact)));
});

test('Signed SAML SOAP resolves login and logout only for the registered service provider', async (t) => {
  const { admin, baseUrl } = await fixture(t),
    alice = await tenant(admin),
    issuer = baseUrl + '/realms/teams';
  const endpoint = issuer + '/protocol/saml';
  const recipient = await generate([{ name: 'commonName', value: 'recipient' }], {
    algorithm: 'sha256',
    keySize: 2048,
  });
  const config = serviceProvider(appId, consumer, new X509Certificate(recipient.cert));
  Object.assign(config.attributes, {
    'saml.artifact.binding': 'true',
    saml_artifact_binding_url: consumer,
    saml_single_logout_service_url_artifact: consumer + '/logout',
  });
  await admin.clients.create(config);
  const other = serviceProvider('https://other.example.org/sp', 'https://other.example.org/acs');
  delete other.attributes.saml_idp_initiated_sso_url_name;
  await admin.clients.create(other);
  const sp = new SAML({
    issuer: appId,
    callbackUrl: consumer,
    entryPoint: endpoint,
    privateKey: recipient.private,
    publicCert: recipient.cert,
    idpCert: certificate(await (await fetch(endpoint + '/descriptor')).text(), issuer).toString(),
    signatureAlgorithm: 'sha256',
    digestAlgorithm: 'sha256',
    disableRequestedAuthnContext: true,
    identifierFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
  });
  const page = await fetch(await sp.getAuthorizeUrlAsync('login', {}));
  const response = await submit(page, { username: 'alice', password: alice.password });
  const read = async (response) => {
    assert.equal(response.status, 200);
    const artifact = (await response.text()).match(/name="SAMLart" value="([^"]+)"/)?.[1];
    assert.ok(artifact);
    assert.ok(!containsResponse(await resolveArtifact(issuer, artifact, other.clientId)));
    assert.ok(!containsResponse(await resolveArtifact(issuer, artifact)));
    return resolveArtifact(issuer, artifact, appId, 'text/xml', { key: recipient.private });
  };
  const wrapper = await read(response);
  assert.ok(containsResponse(wrapper));
  const ns = 'urn:oasis:names:tc:SAML:2.0:assertion',
    name = wrapper.getElementsByTagNameNS(ns, 'NameID')[0];
  const sessionIndex = wrapper.getElementsByTagNameNS(ns, 'AuthnStatement')[0].getAttribute('SessionIndex');
  const logout = await sp.getLogoutUrlAsync(
    { nameID: name.textContent, nameIDFormat: name.getAttribute('Format'), sessionIndex },
    'end',
    {},
  );
  const result = await fetch(logout, { redirect: 'manual', headers: { cookie: cookie(response) } });
  const answer = await read(result);
  assert.equal(
    answer.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:protocol', 'LogoutResponse').length,
    1,
  );
  assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
});

test('Artifact service accepts only SOAP at the resolution endpoint and returns a SOAP fault for other messages', async (t) => {
  const { baseUrl } = await fixture(t);
  const endpoint = baseUrl + '/realms/master/protocol/saml';
  const send = (url, type) =>
    fetch(url, { method: 'POST', headers: { 'content-type': type }, body: '<Other/>' });
  assert.equal((await send(endpoint, 'text/xml')).status, 415);
  assert.equal((await send(endpoint + '/resolve', 'text/plain')).status, 415);
  const fault = await send(endpoint + '/resolve', 'text/xml');
  assert.equal(fault.status, 500);
  assert.ok((await fault.text()).includes('<soap:Fault>'));
});

test('SAML metadata registration preserves artifact consumer, logout and SOAP resolution services', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  await tenant(admin);
  const binding = 'urn:oasis:names:tc:SAML:2.0:bindings:';
  const xml = spDescription
    .replace('HTTP-POST', 'HTTP-Artifact')
    .replace(
      '<NameIDFormat>',
      `<ArtifactResolutionService Binding="${binding}SOAP" Location="https://sp.example.org/resolve" index="0"/><SingleLogoutService Binding="${binding}HTTP-Artifact" Location="https://sp.example.org/end"/><SingleLogoutService Binding="${binding}SOAP" Location="https://sp.example.org/soap"/><NameIDFormat>`,
    );
  const { token } = await admin.realms.createClientsInitialAccess(
    { realm: 'teams' },
    { count: 1, expiration: 0 },
  );
  const r = await registrationRequest(
    'POST',
    baseUrl + '/realms/teams/clients-registrations/saml2-entity-descriptor',
    token,
    xml,
    'application/xml',
  );
  assert.equal(r.status, 201);
  const [client] = await admin.clients.find({ clientId: 'demo-saml' });
  assert.equal(client.attributes.saml_artifact_binding_url, 'https://sp.example.org/acs');
  assert.equal(client.attributes.saml_single_logout_service_url_artifact, 'https://sp.example.org/end');
  assert.equal(client.attributes.saml_single_logout_service_url_soap, 'https://sp.example.org/soap');
  assert.equal(client.attributes.saml_artifact_resolution_service_url, 'https://sp.example.org/resolve');
});

test('Local realm broker uses the configured SOAP service and a signed encrypted assertion', async (t) => {
  const local = await fixture(t);
  const upstream = await fixture(t);
  // Use two admin clients so each can keep its realm during setup.
  const { baseUrl, bootstrapAdmin } = local;
  const source = {
    baseUrl,
    admin: await masterAdmin(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password),
  };
  const ctx = await samlBrokerSetup(local, source, 'https://portal.example.org/finish', [], false, true);
  const settings = { artifactBindingResponse: 'true' };
  await ctx.change({
    ...settings,
    artifactResolutionServiceUrl: upstream.baseUrl + '/realms/other/protocol/saml/resolve',
  });
  assert.equal((await fetch(ctx.start, { redirect: 'manual' })).status, 400);
  await ctx.change(settings);
  const start = await fetch(ctx.start);
  const login = await submit(start, {});
  const result = await submit(login, { username: 'alice', password: ctx.alice.password });
  assert.match(await result.clone().text(), /name="SAMLart"/);
  const finished = await submit(result, {}, cookie(start));
  assert.equal(finished.status, 302);
  await ctx.check(finished.headers.get('location'));
});
