import assert from 'node:assert/strict';
import { constants, randomUUID, verify, X509Certificate } from 'node:crypto';
import { DOMParser } from '@xmldom/xmldom';
import { SignedXml } from 'xml-crypto';
import { masterAdmin, tenant } from './fixture.mjs';
import { providerType } from './key-contract.mjs';

const md = 'urn:oasis:names:tc:SAML:2.0:metadata';
const ds = 'http://www.w3.org/2000/09/xmldsig#';
const elements = (root, ns, name) => Array.from(root.getElementsByTagNameNS(ns, name));
const one = (root, ns, name) => {
  const matches = elements(root, ns, name);
  assert.equal(matches.length, 1, name);
  return matches[0];
};
export async function descriptor(url, token) {
  const response = await fetch(url, token ? { headers: { authorization: 'Bearer ' + token } } : {});
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type'), /xml/);
  const xml = await response.text();
  const root = new DOMParser().parseFromString(xml, 'application/xml').documentElement;
  assert.equal(root.namespaceURI, md);
  assert.equal(root.localName, 'EntityDescriptor');
  return root;
}

export function verifyDescriptor(root, key, bits = 256, pss = false, name = key.kid) {
  const signature = one(root, ds, 'Signature');
  assert.equal(
    Array.from(root.childNodes).find((node) => node.nodeType === 1),
    signature,
  );
  const id = root.getAttribute('ID');
  assert.match(id, /^ID_.+/);
  const info = one(signature, ds, 'KeyInfo');
  assert.equal(elements(info, ds, 'KeyName')[0]?.textContent, name || undefined);
  const cert = new X509Certificate(Buffer.from(key.certificate, 'base64'));
  assert.equal(
    one(info, ds, 'X509Certificate').textContent.replace(/\s/g, ''),
    key.certificate.replace(/\s/g, ''),
  );
  const verifier = new SignedXml({ publicCert: cert.toString(), getCertFromKeyInfo: () => null });
  const uri = pss
    ? 'http://www.w3.org/2007/05/xmldsig-more#sha' + bits + '-rsa-MGF1'
    : 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha' + bits;
  if (pss)
    verifier.SignatureAlgorithms[uri] = class {
      getAlgorithmName() {
        return uri;
      }
      verifySignature(input, publicKey, signature) {
        return verify(
          'sha' + bits,
          Buffer.from(input),
          { key: publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: bits / 8 },
          Buffer.from(signature, 'base64'),
        );
      }
    };
  verifier.loadSignature(signature.toString());
  assert.equal(verifier.signatureAlgorithm, uri);
  assert.deepEqual(
    verifier.getReferences().map((r) => r.uri),
    ['#' + id],
  );
  assert.equal(verifier.checkSignature(root.toString()), true);
}

export async function descriptorContract(base, username, password) {
  const admin = await masterAdmin(base, username, password);
  const realm = 'descriptor-' + randomUUID();
  await tenant(admin, realm);
  try {
    const issuer = base + '/realms/' + realm,
      url = issuer + '/protocol/saml/descriptor';
    const active = async () => {
      const { active, keys } = await admin.realms.getKeys({ realm });
      return keys.find((k) => k.kid === active.RS256);
    };
    const initial = await descriptor(url);
    assert.equal(elements(initial, ds, 'Signature').length, 0);
    assert.ok(!initial.hasAttribute('cacheDuration'));
    const key = await active();
    const settings = { 'saml.signature.algorithm': 'RSA_SHA256', 'saml.descriptor.cache.seconds': '90061' };
    await admin.realms.update(
      { realm },
      {
        attributes: settings,
        displayName: 'Research & Design',
        defaultLocale: 'de',
        internationalizationEnabled: true,
        supportedLocales: ['de', 'en'],
      },
    );
    const config = await admin.realms.findOne({ realm });
    for (const [k, v] of Object.entries(settings)) assert.equal(config.attributes[k], v);
    const signed = await descriptor(url);
    assert.equal(signed.getAttribute('entityID'), issuer);
    assert.equal(signed.getAttribute('cacheDuration'), 'P0Y0M1DT1H1M1.000S');
    verifyDescriptor(signed, key);
    const alias = 'school';
    const endpoint = issuer + '/broker/' + alias + '/endpoint';
    const provider = {
      alias,
      providerId: 'saml',
      enabled: true,
      config: {
        entityId: 'urn:school:service',
        singleSignOnServiceUrl: base + '/realms/master/protocol/saml',
        signSpMetadata: 'true',
        signatureAlgorithm: 'RSA_SHA512',
        descriptorCacheSeconds: '600',
        wantAuthnRequestsSigned: 'false',
        attributeConsumingServiceIndex: '7',
        attributeConsumingServiceName: 'Student & staff',
      },
    };
    const api = admin.identityProviders;
    await api.create(provider);
    const publicUrl = endpoint + '/descriptor';
    const adminUrl = base + '/admin/realms/' + realm + '/identity-provider/instances/' + alias + '/export';
    const bare = await descriptor(publicUrl);
    verifyDescriptor(bare, key, 512, false, null);
    assert.equal(elements(bare, md, 'AttributeConsumingService').length, 0);
    const mapper = async (name, type, config) =>
      api.createMapper({
        alias,
        identityProviderMapper: { identityProviderAlias: alias, identityProviderMapper: type, name, config },
      });
    const mail = {
      'attribute.name': 'urn:oid:0.9.2342.19200300.100.1.3',
      'attribute.friendly.name': 'mail',
      'attribute.name.format': 'ATTRIBUTE_FORMAT_URI',
      'user.attribute': 'email',
    };
    await mapper('Email', 'saml-user-attribute-idp-mapper', mail);
    await mapper('Duplicate', 'saml-user-attribute-idp-mapper', mail);
    await mapper('Staff', 'saml-role-idp-mapper', {
      'attribute.name': 'group',
      'attribute.value': 'staff',
      role: 'staff',
    });
    await mapper('Extra', 'saml-xpath-attribute-idp-mapper', {
      'attribute.name': 'extra',
      'attribute.friendly.name': 'details',
      'user.attribute': 'lastName',
      'attribute.xpath': '.',
    });
    for (const root of [
      await descriptor(publicUrl),
      await descriptor(adminUrl, await admin.getAccessToken()),
    ]) {
      verifyDescriptor(root, key, 512, false, null);
      assert.equal(root.getAttribute('entityID'), provider.config.entityId);
      assert.equal(root.getAttribute('cacheDuration'), 'P0Y0M0DT0H10M0.000S');
      const sp = one(root, md, 'SPSSODescriptor');
      assert.equal(sp.getAttribute('AuthnRequestsSigned'), 'false');
      assert.equal(elements(sp, md, 'KeyDescriptor').length, 0);
      assert.ok(
        elements(sp, md, 'AssertionConsumerService').every((e) => e.getAttribute('Location') === endpoint),
      );
      const service = one(sp, md, 'AttributeConsumingService');
      assert.equal(service.getAttribute('index'), '7');
      assert.equal(service.getAttribute('isDefault'), 'true');
      const label = one(service, md, 'ServiceName');
      assert.equal(label.textContent, 'Student & staff');
      assert.equal(label.getAttribute('xml:lang'), 'de');
      const attrs = elements(service, md, 'RequestedAttribute');
      assert.deepEqual(attrs.map((a) => a.getAttribute('Name')).sort(), [
        'extra',
        'group',
        mail['attribute.name'],
      ]);
      const email = attrs.find((a) => a.getAttribute('Name') === mail['attribute.name']);
      assert.equal(email.getAttribute('FriendlyName'), 'mail');
      assert.equal(email.getAttribute('NameFormat'), 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri');
    }
    const convert = async (xml) => {
      const r = await fetch(base + '/admin/realms/' + realm + '/client-description-converter', {
        method: 'POST',
        headers: { 'content-type': 'text/plain', authorization: 'Bearer ' + (await admin.getAccessToken()) },
        body: xml,
      });
      assert.equal(r.status, 200);
      return r.json();
    };
    const converted = await convert((await descriptor(publicUrl)).toString());
    assert.equal(converted.clientId, provider.config.entityId);
    assert.equal(converted.protocolMappers.length, 3);
    const imported = converted.protocolMappers.find((m) => m.name === mail['attribute.name']);
    assert.equal(imported.protocolMapper, 'saml-user-attribute-mapper');
    assert.deepEqual(imported.config, {
      'attribute.name': mail['attribute.name'],
      'friendly.name': 'mail',
      'attribute.nameformat': 'URI Reference',
    });
    const bundled =
      await convert(`<md:EntitiesDescriptor xmlns:md="${md}"><md:EntityDescriptor entityID="urn:sp:team"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:Extensions><mdui:UIInfo xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui"><mdui:Logo height="64" width="64">https://example.org/logo.png</mdui:Logo><mdui:PrivacyStatementURL xml:lang="it">https://example.org/it</mdui:PrivacyStatementURL><mdui:PrivacyStatementURL xml:lang="en">https://example.org/en</mdui:PrivacyStatementURL></mdui:UIInfo></md:Extensions>
    <md:ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://example.org/nine" index="9"/>
    <md:ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://example.org/one" index="1"/>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://example.org/login" index="1"/>
    </md:SPSSODescriptor></md:EntityDescriptor></md:EntitiesDescriptor>`);
    assert.equal(bundled.clientId, 'urn:sp:team');
    assert.equal(bundled.attributes.saml_artifact_resolution_service_url, 'https://example.org/one');
    assert.equal(bundled.attributes.logoUri, 'https://example.org/logo.png');
    assert.equal(bundled.attributes.policyUri, 'https://example.org/en');
    await admin.components.create({
      providerType,
      providerId: 'rsa-generated',
      parentId: config.id,
      name: 'Next',
      config: { priority: ['250'], keySize: ['2048'], algorithm: ['RS256'] },
    });
    const next = await active();
    assert.notEqual(next.kid, key.kid);
    const rotated = await descriptor(url);
    verifyDescriptor(rotated, next);
    assert.notEqual(rotated.getAttribute('ID'), signed.getAttribute('ID'));
    const keys = elements(one(rotated, md, 'IDPSSODescriptor'), ds, 'KeyName').map((k) => k.textContent);
    assert.ok(keys.includes(key.kid) && keys.includes(next.kid));
    provider.config.wantAuthnRequestsSigned = 'true';
    provider.config.xmlSigKeyInfoKeyNameTransformer = 'KEY_ID';
    provider.config.signatureAlgorithm = 'RSA_SHA256_MGF1';
    delete provider.config.attributeConsumingServiceIndex;
    delete provider.config.attributeConsumingServiceName;
    await api.update({ alias }, provider);
    const changed = await descriptor(publicUrl);
    verifyDescriptor(changed, next, 256, true);
    assert.equal(one(changed, md, 'ServiceName').textContent, 'Research & Design');
    assert.equal(one(changed, md, 'AttributeConsumingService').getAttribute('index'), '1');
    assert.equal(elements(changed, md, 'KeyDescriptor').length, 2);
    await mapper('Given', 'saml-user-attribute-idp-mapper', {
      'attribute.friendly.name': 'given',
      'user.attribute': 'firstName',
    });
    await admin.realms.update({ realm }, { enabled: false });
    const published = await descriptor(publicUrl);
    verifyDescriptor(published, next, 256, true);
    assert.ok(
      elements(published, md, 'RequestedAttribute').some(
        (n) => !n.hasAttribute('Name') && n.getAttribute('FriendlyName') === 'given',
      ),
    );
    await admin.realms.update({ realm }, { enabled: true });
    await api.update({ alias }, { ...provider, enabled: false });
    assert.equal((await fetch(publicUrl)).status, 404);
    await admin.realms.update({ realm }, { attributes: {} });
    const clear = await descriptor(url);
    assert.equal(elements(clear, ds, 'Signature').length, 0);
    assert.ok(!clear.hasAttribute('cacheDuration'));
    return 'Signed IdP and broker metadata, public and admin descriptors, key rotation, cache duration and requested attributes passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
