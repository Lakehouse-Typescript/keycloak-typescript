import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { deflateRawSync, inflateRawSync } from 'node:zlib';
import { DOMParser } from '@xmldom/xmldom';
import { masterAdmin, tenant, post } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { certificate, serviceProvider } from './saml-contract.mjs';

const protocol = 'urn:oasis:names:tc:SAML:2.0:protocol',
  saml = 'urn:oasis:names:tc:SAML:2.0:assertion',
  binding = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-',
  ds = 'http://www.w3.org/2000/09/xmldsig#',
  md = 'urn:oasis:names:tc:SAML:2.0:metadata',
  ext = 'urn:keycloak:ext:key:1.0';
const relay = "cart +&='!()*é",
  sp = 'https://portal.example.org/sp',
  acs = 'https://portal.example.org/post',
  redirect = 'https://portal.example.org/redirect?tenant=west';
const parse = (xml) => new DOMParser().parseFromString(xml, 'application/xml').documentElement;
function one(root, ns, name) {
  const items = root.getElementsByTagNameNS(ns, name);
  assert.equal(items.length, 1, name);
  return items[0];
}

export async function authn(endpoint, transport, requested, passive = false, destination) {
  const id = 'ID_' + randomUUID();
  const choice = requested ? ' ProtocolBinding="' + binding + requested + '"' : '';
  const service = destination ? ' AssertionConsumerServiceURL="' + destination + '"' : '';
  const xml = `<samlp:AuthnRequest xmlns:samlp="${protocol}" xmlns:saml="${saml}" ID="${id}" Version="2.0" Destination="${endpoint}" IssueInstant="${new Date().toISOString()}" IsPassive="${passive}"${choice}${service}><saml:Issuer>${sp}</saml:Issuer></samlp:AuthnRequest>`;
  const data = transport === 'POST' ? Buffer.from(xml) : deflateRawSync(xml);
  const fields = { SAMLRequest: data.toString('base64'), RelayState: relay };
  const page =
    transport === 'POST'
      ? await post(endpoint, fields)
      : await fetch(endpoint + '?' + new URLSearchParams(fields), { redirect: 'manual' });
  return { page, id };
}
async function signedRedirect(response, certificate, bits, pss) {
  assert.equal(response.status, 302);
  const url = new URL(response.headers.get('location'));
  assert.equal(url.origin + url.pathname, 'https://portal.example.org/redirect');
  const params = url.searchParams;
  assert.deepEqual([...params.keys()], ['tenant', 'SAMLResponse', 'RelayState', 'SigAlg', 'Signature']);
  assert.equal(params.get('tenant'), 'west');
  assert.equal(params.get('RelayState'), relay);
  const uri = pss
    ? 'http://www.w3.org/2007/05/xmldsig-more#sha' + bits + '-rsa-MGF1'
    : 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha' + bits;
  assert.equal(params.get('SigAlg'), uri);
  // Verify the raw binding octets independently of the server's XML and Redirect code.
  const name = pss ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5';
  const key = await crypto.subtle.importKey(
    'spki',
    certificate.publicKey.export({ type: 'spki', format: 'der' }),
    { name, hash: 'SHA-' + bits },
    false,
    ['verify'],
  );
  const query = url.search.slice(1).split('&').slice(1, 4).join('&');
  assert.ok(
    await crypto.subtle.verify(
      { name, saltLength: bits / 8 },
      key,
      Buffer.from(params.get('Signature'), 'base64'),
      Buffer.from(query),
    ),
  );
  const root = parse(inflateRawSync(Buffer.from(params.get('SAMLResponse'), 'base64')).toString());
  assert.equal(root.getAttribute('Destination'), redirect);
  assert.equal(root.localName, 'Response');
  return root;
}

export async function samlRedirectContract(base, username, password) {
  const admin = await masterAdmin(base, username, password);
  const realm = 'saml-binding-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const issuer = base + '/realms/' + realm,
      endpoint = issuer + '/protocol/saml';
    const cert = certificate(await (await fetch(endpoint + '/descriptor')).text(), issuer);
    const config = serviceProvider(sp, acs);
    config.redirectUris.push(redirect);
    const a = config.attributes;
    delete a['saml.force.post.binding'];
    a.saml_assertion_consumer_url_redirect = redirect;
    a.saml_single_logout_service_url_redirect = 'https://portal.example.org/logoff';
    a['saml.server.signature.keyinfo.ext'] = 'true';
    const app = await admin.clients.create(config);
    assert.equal((await admin.clients.findOne(app)).attributes['saml.force.post.binding'], 'true');
    async function login(transport, requested, expected, bits = 256, pss = false, mode = 'KEY_ID') {
      let { page, id } = await authn(endpoint, transport, requested);
      let prior = '';
      if (page.status === 302) {
        const next = new URL(page.headers.get('location'));
        assert.equal(next.origin + next.pathname, issuer + '/login-actions/authenticate');
        prior = cookie(page);
        page = await fetch(next, { headers: { cookie: prior }, redirect: 'manual' });
      }
      assert.equal(page.status, 200);
      const result = await submit(page, { username: 'alice', password: alice.password }, prior);
      if (expected === 'POST') {
        assert.equal(result.status, 200);
        const html = await result.text();
        assert.ok(html.includes('action="' + acs + '"'));
        const encoded = html.match(/name="SAMLResponse" value="([^"]+)"/)?.[1];
        assert.ok(encoded);
        const root = parse(Buffer.from(encoded, 'base64').toString());
        assert.equal(root.getAttribute('InResponseTo'), id);
        assert.equal(root.getElementsByTagNameNS(ds, 'Signature').length, 2);
        assert.equal(root.getElementsByTagNameNS(ext, 'KeyInfo').length, 0);
        return;
      }
      const root = await signedRedirect(result, cert, bits, pss);
      assert.equal(root.getAttribute('InResponseTo'), id);
      assert.equal(one(root, saml, 'NameID').textContent, 'alice@example.org');
      const assertion = one(root, saml, 'Assertion');
      const signature = one(root, ds, 'Signature');
      assert.equal(signature.parentNode, assertion);
      const name = one(root, ext, 'KeyInfo').getAttribute('MessageSigningKeyId');
      if (mode === 'NONE') {
        assert.equal(name, null);
        assert.equal(signature.getElementsByTagNameNS(ds, 'KeyName').length, 0);
      } else {
        assert.ok(name);
        assert.equal(one(signature, ds, 'KeyName').textContent, name);
        if (mode === 'CERT_SUBJECT') assert.equal(name, cert.subject);
      }
    }
    await login('Redirect', 'Redirect', 'POST');
    a['saml.force.post.binding'] = 'false';
    await admin.clients.update(app, config);
    const descriptor = await fetch(
      base + '/admin/realms/' + realm + '/clients/' + app.id + '/installation/providers/saml-sp-descriptor',
      { headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
    );
    assert.equal(descriptor.status, 200);
    const metadata = parse(await descriptor.text());
    for (const [element, url] of [
      ['AssertionConsumerService', redirect],
      ['SingleLogoutService', a.saml_single_logout_service_url_redirect],
    ]) {
      const service = one(metadata, md, element);
      assert.equal(service.getAttribute('Binding'), binding + 'Redirect');
      assert.equal(service.getAttribute('Location'), url);
    }
    const passive = await authn(endpoint, 'Redirect', 'Redirect', true);
    const error = await signedRedirect(passive.page, cert, 256, false);
    assert.equal(error.getAttribute('InResponseTo'), passive.id);
    assert.ok(error.toString().includes('status:NoPassive'));
    assert.equal(error.getElementsByTagNameNS(saml, 'Assertion').length, 0);
    assert.equal(error.getElementsByTagNameNS(ext, 'KeyInfo').length, 0);
    await login('Redirect', 'POST', 'POST');
    await login('POST', undefined, 'POST');
    for (const [transport, requested, bits, pss, mode] of [
      ['Redirect', undefined, 256, false, 'KEY_ID'],
      ['POST', 'Redirect', 512, false, 'NONE'],
      ['Redirect', 'Redirect', 256, true, 'CERT_SUBJECT'],
      ['POST', 'Redirect', 512, true, 'KEY_ID'],
    ]) {
      a['saml.signature.algorithm'] = 'RSA_SHA' + bits + (pss ? '_MGF1' : '');
      a['saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer'] = mode;
      await admin.clients.update(app, config);
      await login(transport, requested, 'Redirect', bits, pss, mode);
    }
    const idp = serviceProvider('https://portal.example.org/direct', redirect);
    delete idp.adminUrl;
    delete idp.attributes.saml_assertion_consumer_url_post;
    Object.assign(idp.attributes, {
      'saml.force.post.binding': 'false',
      saml_assertion_consumer_url_redirect: redirect,
      saml_idp_initiated_sso_url_name: 'direct',
      saml_idp_initiated_sso_relay_state: relay,
    });
    await admin.clients.create(idp);
    const start = await fetch(endpoint + '/clients/direct');
    const direct = await signedRedirect(
      await submit(start, { username: 'alice', password: alice.password }),
      cert,
      256,
      false,
    );
    assert.ok(!direct.hasAttribute('InResponseTo'));
    assert.equal(one(direct, saml, 'Audience').textContent, idp.clientId);
    return 'SAML response bindings, passive errors, metadata, relay state, key names and four RSA signatures passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
