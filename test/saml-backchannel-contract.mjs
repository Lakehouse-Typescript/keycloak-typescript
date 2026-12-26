import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { randomUUID, X509Certificate } from 'node:crypto';
import { DOMParser } from '@xmldom/xmldom';
import { SAML } from '@node-saml/node-saml';
import { SignedXml } from 'xml-crypto';
import { generate } from 'selfsigned';
import { post, tenant } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { certificate, serviceProvider } from './saml-contract.mjs';

const soap = 'http://schemas.xmlsoap.org/soap/envelope/',
  protocol = 'urn:oasis:names:tc:SAML:2.0:protocol',
  assertion = 'urn:oasis:names:tc:SAML:2.0:assertion',
  ds = 'http://www.w3.org/2000/09/xmldsig#';
const parse = (xml) => new DOMParser().parseFromString(xml, 'application/xml').documentElement;
function one(root, ns, name) {
  const list = root.getElementsByTagNameNS(ns, name);
  assert.equal(list.length, 1, name);
  return list[0];
}
function signedResponse(request, entity, key, mode) {
  const id = mode === 'correlation' ? 'other' : request.getAttribute('ID');
  const status = mode === 'denied' ? 'Responder' : 'Success';
  const xml = `<samlp:LogoutResponse xmlns:samlp="${protocol}" xmlns:saml="${assertion}" Version="2.0" IssueInstant="${new Date().toISOString()}" ID="ID_${randomUUID()}" InResponseTo="${id}"><saml:Issuer>${mode === 'issuer' ? 'other' : entity}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:${status}"/></samlp:Status></samlp:LogoutResponse>`;
  const signer = new SignedXml({
    privateKey: key,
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
  return `<soap:Envelope xmlns:soap="${soap}"><soap:Body>${mode === 'unsigned' ? xml : signer.getSignedXml()}</soap:Body></soap:Envelope>`;
}
export async function receiver() {
  const key = await generate([{ name: 'commonName', value: 'portal' }], {
    algorithm: 'sha256',
    keySize: 2048,
  });
  const received = [],
    errors = [];
  const server = createServer(async (req, res) => {
    try {
      let data = '';
      for await (const chunk of req) data += chunk;
      assert.equal(req.method, 'POST');
      const legacy = req.url === '/post';
      let request;
      if (legacy) {
        const form = new URLSearchParams(data);
        assert.equal(form.get('BACK_CHANNEL_LOGOUT'), 'BACK_CHANNEL_LOGOUT');
        request = parse(Buffer.from(form.get('SAMLRequest'), 'base64').toString());
      } else {
        const envelope = parse(data);
        assert.equal(envelope.namespaceURI, soap);
        request = one(one(envelope, soap, 'Body'), protocol, 'LogoutRequest');
      }
      received.push({ path: req.url, request });
      if (app.respond) await app.respond();
      if (app.mode === 'redirect') return res.writeHead(302, { location: origin + '/other' }).end();
      if (legacy) return res.writeHead(200).end();
      res
        .writeHead(200, { 'content-type': 'text/xml' })
        .end(signedResponse(request, app.responseEntity ?? entity, key.private, app.mode));
    } catch (e) {
      errors.push(e);
      res.writeHead(500).end();
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'http://127.0.0.1:' + server.address().port;
  const entity = origin + '/sp',
    acs = origin + '/acs';
  const app = {
    origin,
    entity,
    received,
    errors,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
  app.setup = async ({ baseUrl, admin }, realm, options = {}) => {
    const alice = await tenant(admin, realm);
    const issuer = baseUrl + '/realms/' + realm,
      entryPoint = issuer + '/protocol/saml';
    const cert = certificate(await (await fetch(entryPoint + '/descriptor')).text(), issuer);
    const provider = serviceProvider(entity, acs, new X509Certificate(key.cert));
    provider.frontchannelLogout = false;
    Object.assign(provider.attributes, {
      saml_single_logout_service_url_soap: origin + '/soap',
      saml_single_logout_service_url_post: origin + '/post',
      ...options,
    });
    const ref = await admin.clients.create(provider);
    const sp = new SAML({
      issuer: entity,
      callbackUrl: acs,
      entryPoint,
      privateKey: key.private,
      publicCert: key.cert,
      idpCert: cert.toString(),
      signatureAlgorithm: 'sha256',
      digestAlgorithm: 'sha256',
      disableRequestedAuthnContext: true,
      identifierFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    });
    async function login(prior = '') {
      const page = await fetch(await sp.getAuthorizeUrlAsync('login', {}), { headers: { cookie: prior } });
      assert.equal(page.status, 200, 'login form');
      const response = prior ? page : await submit(page, { username: 'alice', password: alice.password });
      assert.equal(response.status, 200);
      const field = (await response.text()).match(/name="SAMLResponse" value="([^"]+)"/)?.[1];
      assert.ok(field, 'SAML login response');
      const root = parse(Buffer.from(field, 'base64').toString());
      const name = one(root, assertion, 'NameID');
      return {
        nameID: name.textContent,
        nameIDFormat: name.getAttribute('Format'),
        sessionIndex: one(root, assertion, 'AuthnStatement').getAttribute('SessionIndex'),
        cookie: cookie(response),
      };
    }
    function check(profile, path = '/soap') {
      assert.ifError(errors[0]);
      const message = received.shift();
      assert.equal(message?.path, path);
      const root = message.request;
      assert.equal(root.localName, 'LogoutRequest');
      assert.equal(root.namespaceURI, protocol);
      assert.equal(root.getAttribute('Destination'), origin + path);
      assert.equal(root.getAttribute('Version'), '2.0');
      assert.ok(Number.isFinite(Date.parse(root.getAttribute('IssueInstant'))));
      assert.equal(one(root, assertion, 'Issuer').textContent, issuer);
      assert.equal(one(root, protocol, 'SessionIndex').textContent, profile.sessionIndex);
      const name = one(root, assertion, 'NameID');
      assert.equal(name.getAttribute('Format'), profile.nameIDFormat);
      assert.equal(name.textContent, profile.nameID);
      const signature = one(root, ds, 'Signature');
      const verifier = new SignedXml({ publicCert: cert.toString(), getCertFromKeyInfo: () => null });
      verifier.loadSignature(signature.toString());
      assert.equal(verifier.getReferences().length, 1);
      assert.equal(verifier.getReferences()[0].uri, '#' + root.getAttribute('ID'));
      assert.ok(verifier.checkSignature(root.toString()));
    }
    return {
      alice,
      provider,
      ref,
      sp,
      login,
      check,
      issuer,
      logout: () => admin.users.logout({ id: alice.id }),
    };
  };
  return app;
}

export async function samlBackchannelContract(app, server) {
  const realm = 'saml-logout-' + randomUUID();
  const { admin } = server;
  try {
    const { login, check, ref, provider, logout, alice, issuer } = await app.setup(server, realm);
    const first = await login();
    await admin.users.update({ id: alice.id }, { email: 'changed@example.org' });
    await logout();
    check(first);
    assert.equal(app.received.length, 0);
    assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
    // Reuse the browser sign-in from SAML, then close it through an OpenID Connect application.
    const shared = await login();
    const client_id = 'orders',
      client_secret = randomUUID(),
      redirect_uri = app.origin + '/return';
    await admin.clients.create({ clientId: client_id, secret: client_secret, redirectUris: [redirect_uri] });
    const oidc = issuer + '/protocol/openid-connect/';
    const auth = await fetch(
      oidc +
        'auth?' +
        new URLSearchParams({
          client_id,
          redirect_uri,
          response_type: 'code',
          scope: 'openid',
          prompt: 'none',
        }),
      { headers: { cookie: shared.cookie }, redirect: 'manual' },
    );
    assert.equal(auth.status, 302);
    const code = new URL(auth.headers.get('location')).searchParams.get('code');
    assert.ok(code, 'shared sign-in');
    const exchange = await post(oidc + 'token', {
      client_id,
      client_secret,
      code,
      redirect_uri,
      grant_type: 'authorization_code',
    });
    assert.equal(exchange.status, 200);
    const { id_token } = await exchange.json();
    assert.ok(id_token);
    const ended = await post(oidc + 'logout', { id_token_hint: id_token }, { cookie: shared.cookie });
    assert.equal(ended.status, 200);
    check(shared);
    assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
    await admin.clients.update(ref, {
      ...provider,
      attributes: {
        ...provider.attributes,
        saml_single_logout_service_url_soap: '',
        saml_name_id_format: 'transient',
        saml_force_name_id_format: 'true',
      },
    });
    const next = await login();
    assert.ok(next.nameIDFormat.endsWith(':transient'));
    await logout();
    check(next, '/post');
    assert.equal(app.received.length, 0);
    return 'SAML SOAP and legacy POST logout, shared OpenID Connect sign-out, signed requests, original NameID and SessionIndex passed';
  } finally {
    if (admin.realmName === realm) await admin.realms.del({ realm });
  }
}
