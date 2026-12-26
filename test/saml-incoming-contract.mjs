import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { DOMParser } from '@xmldom/xmldom';
import { SignedXml } from 'xml-crypto';
import { post, tenant } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { verify } from './saml-artifact-contract.mjs';
import { participant, hidden } from './saml-frontchannel-contract.mjs';

const protocol = 'urn:oasis:names:tc:SAML:2.0:protocol',
  assertion = 'urn:oasis:names:tc:SAML:2.0:assertion',
  soap = 'http://schemas.xmlsoap.org/soap/envelope/',
  ns = `xmlns:samlp="${protocol}" xmlns:saml="${assertion}"`;
const parse = (xml) => new DOMParser().parseFromString(xml, 'application/xml').documentElement;
const source = (entity) => createHash('sha1').update(entity).digest();
export function signMessage(xml, app) {
  const signer = new SignedXml({
    privateKey: app.key.private,
    signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
  });
  signer.addReference({
    xpath: '/*',
    transforms: [
      'http://www.w3.org/2000/09/xmldsig#enveloped-signature',
      'http://www.w3.org/2001/10/xml-exc-c14n#',
    ],
    digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
  });
  signer.computeSignature(xml, {
    prefix: 'ds',
    location: { reference: "/*/*[local-name()='Issuer']", action: 'after' },
  });
  return signer.getSignedXml();
}

export function authentication(app) {
  return `<samlp:AuthnRequest ${ns} ID="ID_${randomUUID()}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${app.entryPoint}" AssertionConsumerServiceURL="${app.acs}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>${app.entity}</saml:Issuer></samlp:AuthnRequest>`;
}

export function logoutMessage(app, profile) {
  return signMessage(
    `<samlp:LogoutRequest ${ns} ID="ID_${randomUUID()}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${app.entryPoint}"><saml:Issuer>${app.entity}</saml:Issuer><saml:NameID Format="${profile.nameIDFormat}">${profile.nameID}</saml:NameID><samlp:SessionIndex>${profile.sessionIndex}</samlp:SessionIndex></samlp:LogoutRequest>`,
    app,
  );
}
export async function artifactReceiver() {
  const pending = new Map(),
    received = [],
    errors = [];
  const server = createServer(async (req, res) => {
    try {
      assert.equal(req.method, 'POST');
      assert.equal(req.url, '/resolve');
      let data = '';
      for await (const chunk of req) data += chunk;
      const root = parse(data);
      assert.equal(root.namespaceURI, soap);
      const request = root.getElementsByTagNameNS(protocol, 'ArtifactResolve')[0];
      const artifact = request.getElementsByTagNameNS(protocol, 'Artifact')[0].textContent;
      received.push(artifact);
      const { app, body, mode, wait } = pending.get(artifact);
      pending.delete(artifact);
      assert.equal(request.getElementsByTagNameNS(assertion, 'Issuer')[0].textContent, app.entity);
      assert.ok(!request.hasAttribute('Destination'));
      assert.equal(request.getAttribute('Version'), '2.0');
      verify(request, app.cert);
      await wait?.();
      const id = mode === 'correlation' ? 'other' : request.getAttribute('ID');
      const from = mode === 'issuer' ? 'other' : app.entity;
      const status = mode === 'denied' ? 'Responder' : 'Success';
      const instant = new Date(Date.now() - (mode === 'stale' ? 600000 : 0)).toISOString();
      let xml = `<samlp:ArtifactResponse ${ns} ID="ID_${randomUUID()}" Version="2.0" IssueInstant="${instant}" InResponseTo="${id}"><saml:Issuer>${from}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:${status}"/></samlp:Status>${body}</samlp:ArtifactResponse>`;
      if (mode !== 'unsigned') xml = signMessage(xml, app);
      if (mode === 'changed') xml = xml.replace('status:Success', 'status:Responder');
      res.setHeader('Content-Type', 'text/xml; charset=utf-8');
      res.end(`<soap:Envelope xmlns:soap="${soap}"><soap:Body>${xml}</soap:Body></soap:Envelope>`);
    } catch (e) {
      errors.push(e);
      res.writeHead(500).end();
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  server.unref();
  const origin = 'http://127.0.0.1:' + server.address().port;
  return {
    origin,
    received,
    errors,
    async register(admin, issuer, alias = 'orders', required = true) {
      const app = await participant(admin, issuer, origin, alias);
      app.provider.attributes.saml_artifact_resolution_service_url = origin + '/resolve';
      app.provider.attributes['saml.client.signature'] = String(required);
      await admin.clients.update(app.ref, app.provider);
      return app;
    },
    offer(app, body, mode, wait) {
      const artifact = Buffer.concat([
        Buffer.from([0, 4, 0, 7]),
        source(app.entity),
        randomBytes(20),
      ]).toString('base64');
      pending.set(artifact, { app, body, mode, wait });
      return artifact;
    },
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

export async function incomingContract(receiver, { baseUrl, admin }) {
  const realm = 'incoming-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const issuer = baseUrl + '/realms/' + realm;
    const app = await receiver.register(admin, issuer, 'orders', true);
    const registered = await admin.clients.findOne(app.ref);
    assert.equal(
      registered.attributes['saml.artifact.binding.identifier'],
      source(app.entity).toString('base64'),
    );
    const descriptor = parse(await (await fetch(app.entryPoint + '/descriptor')).text());
    for (const service of ['SingleSignOnService', 'SingleLogoutService'])
      assert.ok(
        Array.from(descriptor.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:metadata', service)).some(
          (s) =>
            s.getAttribute('Binding').endsWith(':HTTP-Artifact') &&
            s.getAttribute('Location') === app.entryPoint,
        ),
        service,
      );
    for (const method of ['POST', 'GET']) {
      if (method === 'GET') {
        app.provider.attributes['saml.client.signature'] = 'false';
        await admin.clients.update(app.ref, app.provider);
      }
      const xml = authentication(app);
      const fields = {
        SAMLart: receiver.offer(app, method === 'POST' ? signMessage(xml, app) : xml),
        RelayState: 'orders-123',
      };
      const page = await (method === 'POST'
        ? post(app.entryPoint, fields)
        : fetch(app.entryPoint + '?' + new URLSearchParams(fields)));
      if (receiver.errors.length) throw receiver.errors[0];
      assert.equal(page.status, 200, method);
      const result = await submit(page, { username: 'alice', password: alice.password });
      const data = hidden(await result.text());
      assert.equal(data.RelayState, fields.RelayState);
      const profile = await app.authenticate(data);
      assert.equal(profile.nameID, 'alice@example.org');
      assert.equal(profile.inResponseTo, parse(xml).getAttribute('ID'));
      if (method === 'POST') {
        const logout = await post(
          app.entryPoint,
          { SAMLart: receiver.offer(app, logoutMessage(app, profile)), RelayState: 'done' },
          { cookie: cookie(result) },
        );
        if (receiver.errors.length) throw receiver.errors[0];
        assert.equal(logout.status, 200, 'signed logout');
        const answer = hidden(await logout.text());
        assert.equal(answer.RelayState, 'done');
        assert.ok((await app.sp.validatePostResponseAsync(answer)).loggedOut);
      }
    }
    assert.equal(receiver.received.length, 3);
    return 'Application-issued SAML artifacts completed GET and POST login and signed logout over SOAP';
  } finally {
    await admin.realms.del({ realm });
  }
}
