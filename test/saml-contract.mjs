import { strict as assert } from 'node:assert';
import { randomUUID, X509Certificate } from 'node:crypto';
import { DOMParser } from '@xmldom/xmldom';
import { masterAdmin, tenant } from './fixture.mjs';

export function certificate(xml, issuer) {
  const root = new DOMParser().parseFromString(xml, 'application/xml').documentElement;
  assert.equal(root.getAttribute('entityID'), issuer);
  const md = 'urn:oasis:names:tc:SAML:2.0:metadata';
  const services = Array.from(root.getElementsByTagNameNS(md, 'SingleSignOnService'));
  for (const type of ['POST', 'Redirect'])
    assert.ok(
      services.some(
        (s) =>
          s.getAttribute('Binding').endsWith('HTTP-' + type) &&
          s.getAttribute('Location') === issuer + '/protocol/saml',
      ),
    );
  const cert = root.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'X509Certificate')[0];
  return new X509Certificate(Buffer.from(cert.textContent, 'base64'));
}
export function serviceProvider(clientId, acs, cert) {
  return {
    clientId,
    protocol: 'saml',
    enabled: true,
    adminUrl: acs,
    redirectUris: [acs],
    attributes: {
      'saml.client.signature': String(!!cert),
      'saml.server.signature': 'true',
      'saml.assertion.signature': 'true',
      'saml.force.post.binding': 'true',
      'saml.signature.algorithm': 'RSA_SHA256',
      'saml.authnstatement': 'true',
      saml_name_id_format: 'email',
      saml_assertion_consumer_url_post: acs,
      saml_idp_initiated_sso_url_name: 'portal',
      ...(cert ? { 'saml.signing.certificate': cert.raw.toString('base64') } : {}),
    },
    protocolMappers: [
      {
        name: 'Mail',
        protocol: 'saml',
        protocolMapper: 'saml-user-property-mapper',
        config: { 'user.attribute': 'email', 'attribute.name': 'mail', 'attribute.nameformat': 'Basic' },
      },
    ],
  };
}
export async function samlContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'saml-' + randomUUID();
  const { id: userId } = await tenant(admin, realm);
  try {
    const issuer = baseUrl + '/realms/' + realm;
    const read = async () => {
      const res = await fetch(issuer + '/protocol/saml/descriptor');
      assert.equal(res.status, 200);
      return certificate(await res.text(), issuer);
    };
    const [one, two] = await Promise.all([read(), read()]);
    assert.equal(one.fingerprint256, two.fingerprint256);
    const acs = 'https://portal.example.org/acs',
      sp = 'https://portal.example.org/service';
    const { id } = await admin.clients.create(serviceProvider(sp, acs));
    const client = await admin.clients.findOne({ id });
    assert.equal(client.protocol, 'saml');
    assert.ok(client.defaultClientScopes.includes('role_list'));
    assert.ok(!client.defaultClientScopes.includes('profile'));
    assert.equal(client.attributes['saml.client.signature'], 'false');
    const root = baseUrl + '/admin/realms/' + realm + '/clients/' + id + '/';
    const get = async (path) => {
      const res = await fetch(root + path, {
        headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) },
      });
      assert.equal(res.status, 200);
      return res;
    };
    const xml = await (await get('installation/providers/saml-sp-descriptor')).text();
    assert.ok(xml.includes('entityID="' + sp + '"') && xml.includes('Location="' + acs + '"'));
    const preview = await (
      await get('evaluate-scopes/generate-example-saml-response?userId=' + userId)
    ).json();
    assert.ok(
      preview.includes('alice@example.org') && preview.includes('Name="mail"') && preview.includes(sp),
    );
    assert.ok(!preview.includes('SignatureValue'));
    assert.equal((await (await get('session-count')).json()).count, 0);
    return 'SAML metadata, service provider settings and unsigned preview passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
