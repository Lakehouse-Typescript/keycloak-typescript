import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { DOMParser } from '@xmldom/xmldom';
import { SignedXml } from 'xml-crypto';
import { fixture, masterAdmin, tenant } from './fixture.mjs';
import { submit } from './forms.mjs';
import { certificate, serviceProvider } from './saml-contract.mjs';
import { authn } from './saml-redirect-contract.mjs';

export const appId = 'https://portal.example.org/sp',
  consumer = 'https://portal.example.org/artifact';
const protocol = 'urn:oasis:names:tc:SAML:2.0:protocol',
  assertion = 'urn:oasis:names:tc:SAML:2.0:assertion',
  md = 'urn:oasis:names:tc:SAML:2.0:metadata',
  ds = 'http://www.w3.org/2000/09/xmldsig#',
  soap = 'http://schemas.xmlsoap.org/soap/envelope/';
const parse = (xml) => new DOMParser().parseFromString(xml, 'application/xml').documentElement;
function one(root, ns, name) {
  const list = root.getElementsByTagNameNS(ns, name);
  assert.equal(list.length, 1, name);
  return list[0];
}
export function artifactClient() {
  const config = serviceProvider(appId, 'https://portal.example.org/post');
  config.redirectUris.push(consumer);
  config.attributes.saml_artifact_binding_url = consumer;
  return config;
}
export async function issueArtifact(issuer, alice, redirect = false, forced = false) {
  const { id, page } = await authn(issuer + '/protocol/saml', 'Redirect', forced ? 'Redirect' : 'Artifact');
  assert.equal(page.status, 200);
  const result = await submit(page, { username: 'alice', password: alice.password });
  let artifact;
  if (redirect) {
    assert.equal(result.status, 302);
    const url = new URL(result.headers.get('location'));
    assert.equal(url.origin + url.pathname, consumer);
    assert.equal(url.searchParams.get('RelayState'), "cart +&='!()*é");
    assert.deepEqual([...url.searchParams.keys()].sort(), ['RelayState', 'SAMLart']);
    artifact = url.searchParams.get('SAMLart');
  } else {
    assert.equal(result.status, 200);
    const html = await result.text();
    assert.ok(!html.includes('alice@example.org') && !html.includes('SAMLResponse'));
    assert.ok(html.toLowerCase().includes('action="' + consumer + '"'));
    artifact = html.match(/name="SAMLart" value="([^"]+)"/i)?.[1];
  }
  assert.ok(artifact);
  const bytes = Buffer.from(artifact, 'base64');
  assert.equal(bytes.length, 44);
  assert.equal(bytes.readUInt32BE(0), 0x00040000);
  assert.ok(bytes.subarray(4, 24).equals(createHash('sha1').update(issuer).digest()));
  return { id, artifact };
}
export async function resolveArtifact(issuer, artifact, entity = appId, type = 'text/xml', options = {}) {
  const destination = issuer + '/protocol/saml/resolve',
    id = 'ID_' + randomUUID();
  let xml = `<samlp:ArtifactResolve xmlns:samlp="${protocol}" xmlns:saml="${assertion}" ID="${id}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${destination}"><saml:Issuer>${entity}</saml:Issuer><samlp:Artifact>${artifact}</samlp:Artifact></samlp:ArtifactResolve>`;
  if (options.key) {
    const signer = new SignedXml({
      privateKey: options.key,
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
      canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
    });
    signer.addReference({
      xpath: '/*',
      transforms: [ds + 'enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'],
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
    });
    signer.computeSignature(xml, {
      prefix: 'ds',
      location: { reference: "/*/*[local-name()='Issuer']", action: 'after' },
    });
    xml = signer.getSignedXml();
  }
  const body = `<soap:Envelope xmlns:soap="${soap}"><soap:Body>${xml}</soap:Body></soap:Envelope>`;
  const response = await fetch(
    options.origin ? options.origin + new URL(destination).pathname : destination,
    {
      method: 'POST',
      headers: { 'content-type': type + '; charset=utf-8', soapaction: '""' },
      body,
    },
  );
  assert.equal(response.status, 200);
  assert.ok(response.headers.get('content-type').startsWith('text/xml'));
  const root = parse(await response.text());
  assert.equal(root.namespaceURI, soap);
  const wrapper = one(one(root, soap, 'Body'), protocol, 'ArtifactResponse');
  assert.equal(wrapper.getAttribute('InResponseTo'), id);
  return wrapper;
}
export function containsResponse(wrapper) {
  return wrapper.getElementsByTagNameNS(protocol, 'Response').length === 1;
}
export function verify(root, cert) {
  const signature = Array.from(root.childNodes).find(
    (e) => e.namespaceURI === ds && e.localName === 'Signature',
  );
  assert.ok(signature);
  const verifier = new SignedXml({ publicCert: cert.toString(), getCertFromKeyInfo: () => null });
  verifier.loadSignature(signature.toString());
  assert.equal(verifier.getReferences().length, 1);
  assert.equal(verifier.getReferences()[0].uri, '#' + root.getAttribute('ID'));
  assert.ok(verifier.checkSignature(root.toString()));
}
export async function samlArtifactContract(base, username, password) {
  const admin = await masterAdmin(base, username, password);
  const realm = 'artifact-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const issuer = base + '/realms/' + realm;
    const metadata = await (await fetch(issuer + '/protocol/saml/descriptor')).text();
    const cert = certificate(metadata, issuer);
    const service = one(parse(metadata), md, 'ArtifactResolutionService');
    assert.equal(service.getAttribute('Binding'), 'urn:oasis:names:tc:SAML:2.0:bindings:SOAP');
    assert.equal(service.getAttribute('Location'), issuer + '/protocol/saml/resolve');
    assert.equal(service.getAttribute('index'), '0');
    const config = artifactClient();
    const app = await admin.clients.create(config);
    for (const redirect of [false, true]) {
      if (redirect) {
        Object.assign(config.attributes, {
          'saml.force.post.binding': 'false',
          'saml.artifact.binding': 'true',
        });
        await admin.clients.update(app, config);
        const descriptor = await fetch(
          base +
            '/admin/realms/' +
            realm +
            '/clients/' +
            app.id +
            '/installation/providers/saml-sp-descriptor',
          { headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
        );
        assert.equal(descriptor.status, 200);
        const acs = one(parse(await descriptor.text()), md, 'AssertionConsumerService');
        assert.equal(acs.getAttribute('Location'), consumer);
        assert.ok(acs.getAttribute('Binding').endsWith('HTTP-Artifact'));
      }
      const { id, artifact } = await issueArtifact(issuer, alice, redirect, redirect);
      const wrapper = await resolveArtifact(
        issuer,
        artifact,
        appId,
        redirect ? 'application/soap+xml' : 'text/xml',
      );
      verify(wrapper, cert);
      const message = one(wrapper, protocol, 'Response');
      assert.equal(message.getAttribute('InResponseTo'), id);
      assert.equal(message.getAttribute('Destination'), consumer);
      const item = one(message, assertion, 'Assertion');
      verify(item, cert);
      assert.equal(one(item, assertion, 'NameID').textContent, 'alice@example.org');
      const again = await resolveArtifact(issuer, artifact);
      assert.ok(!containsResponse(again));
      assert.equal(
        one(again, protocol, 'StatusCode').getAttribute('Value'),
        'urn:oasis:names:tc:SAML:2.0:status:Success',
      );
    }
    return 'SAML artifacts, POST and Redirect, SOAP metadata, response correlation, signatures and single use passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function concurrentArtifacts(storage, bootstrapAdmin) {
  const first = await fixture(null, { storage, ...(bootstrapAdmin ? { bootstrapAdmin } : {}) });
  const realm = 'artifact-race-' + randomUUID(),
    issuer = first.baseUrl + '/realms/' + realm;
  let second;
  try {
    second = await fixture(null, { storage, bootstrapAdmin: first.bootstrapAdmin, hostname: first.baseUrl });
    const alice = await tenant(first.admin, realm);
    await first.admin.clients.create(artifactClient());
    const { artifact } = await issueArtifact(issuer, alice);
    const outcomes = await Promise.all(
      [first, second].map(({ baseUrl: origin }) =>
        resolveArtifact(issuer, artifact, appId, 'text/xml', { origin }),
      ),
    );
    assert.equal(outcomes.filter(containsResponse).length, 1);
    assert.ok(!containsResponse(await resolveArtifact(issuer, artifact)));
    return 'Two servers delivered a shared SAML artifact exactly once';
  } finally {
    try {
      if (first.admin.realmName === realm) await first.admin.realms.del({ realm });
    } finally {
      await second?.server.close();
      await first.server.close();
    }
  }
}
