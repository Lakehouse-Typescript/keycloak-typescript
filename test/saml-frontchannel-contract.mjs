import { fixture, tenant, post } from './fixture.mjs';
import assert from 'node:assert/strict';
import { randomUUID, X509Certificate } from 'node:crypto';
import { generate } from 'selfsigned';
import { SAML } from '@node-saml/node-saml';
import { SignedXml } from 'xml-crypto';
import { serviceProvider, certificate } from './saml-contract.mjs';
import { resolveArtifact, verify } from './saml-artifact-contract.mjs';
import { cookie, submit } from './forms.mjs';

export const hidden = (html) =>
  Object.fromEntries(
    [...html.matchAll(/name="([^"]+)" value="([^"]*)"/g)].map(([, name, value]) => [
      name,
      value.replaceAll('&amp;', '&'),
    ]),
  );
export async function participant(admin, issuer, origin, alias, transport = 'POST') {
  const key = await generate([{ name: 'commonName', value: alias }], { algorithm: 'sha256', keySize: 2048 });
  const entity = origin + '/' + alias,
    acs = entity + '/acs',
    logout = entity + '/logout';
  const entryPoint = issuer + '/protocol/saml';
  const cert = certificate(await (await fetch(entryPoint + '/descriptor')).text(), issuer);
  const provider = serviceProvider(entity, acs, new X509Certificate(key.cert));
  provider.frontchannelLogout = true;
  const redirect = transport === 'Redirect';
  Object.assign(provider.attributes, {
    saml_idp_initiated_sso_url_name: alias,
    'saml.force.post.binding': String(!redirect),
    ['saml_single_logout_service_url_' + transport.toLowerCase()]: logout,
  });
  const artifact = transport === 'Artifact';
  if (artifact)
    Object.assign(provider.attributes, { 'saml.artifact.binding': 'true', saml_artifact_binding_url: acs });
  const ref = await admin.clients.create(provider);
  const sp = new SAML({
    issuer: entity,
    callbackUrl: acs,
    logoutCallbackUrl: logout,
    entryPoint,
    idpIssuer: issuer,
    idpCert: cert.toString(),
    privateKey: key.private,
    publicCert: key.cert,
    signatureAlgorithm: 'sha256',
    digestAlgorithm: 'sha256',
    identifierFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    disableRequestedAuthnContext: true,
  });
  async function resolve(fields, kind) {
    assert.ok(fields.SAMLart);
    const result = await resolveArtifact(issuer, fields.SAMLart, entity, 'text/xml', { key: key.private });
    verify(result, cert);
    const messages = result.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:protocol', kind);
    assert.equal(messages.length, 1, kind);
    const root = messages[0];
    assert.equal(root.getAttribute('Destination'), kind === 'Response' ? acs : logout);
    const first = (ns, tag) => root.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:' + ns, tag)[0];
    const name = first('assertion', 'NameID');
    return {
      ID: root.getAttribute('ID'),
      issuer: first('assertion', 'Issuer').textContent,
      nameID: name.textContent,
      nameIDFormat: name.getAttribute('Format'),
      sessionIndex:
        kind === 'Response'
          ? first('assertion', 'AuthnStatement').getAttribute('SessionIndex')
          : first('protocol', 'SessionIndex').textContent,
    };
  }
  async function authenticate(data) {
    return artifact ? resolve(data, 'Response') : (await sp.validatePostResponseAsync(data)).profile;
  }
  async function login(alice, prior = '') {
    const page = await fetch(await sp.getAuthorizeUrlAsync('login', {}), { headers: { cookie: prior } });
    const response = prior ? page : await submit(page, { username: 'alice', password: alice.password });
    assert.equal(response.status, 200);
    const profile = await authenticate(hidden(await response.text()));
    return { profile, cookie: cookie(response) || prior };
  }
  async function read(query, profile) {
    const verified = artifact
      ? { profile: await resolve(query, 'LogoutRequest'), loggedOut: true }
      : redirect
        ? await sp.validateRedirectAsync(query)
        : await sp.validatePostRequestAsync(query);
    assert.ok(verified.loggedOut);
    const request = verified.profile;
    assert.ok(request.ID);
    assert.equal(request.issuer, issuer);
    for (const name of ['nameID', 'nameIDFormat', 'sessionIndex'])
      assert.equal(request[name], profile[name], name);
    return request;
  }
  function answer(
    request,
    { status = 'Success', destination = entryPoint, from = entity, signed = true } = {},
  ) {
    const xml = `<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_${randomUUID()}" Version="2.0" IssueInstant="${new Date().toISOString()}" InResponseTo="${request.ID}" Destination="${destination}"><saml:Issuer>${from}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:${status}"/></samlp:Status></samlp:LogoutResponse>`;
    const signer = new SignedXml({
      privateKey: key.private,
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
    return { SAMLResponse: Buffer.from(signed ? signer.getSignedXml() : xml).toString('base64') };
  }
  return {
    entryPoint,
    issuer,
    entity,
    acs,
    logout,
    provider,
    ref,
    sp,
    authenticate,
    login,
    read,
    answer,
    redirect,
    key,
    cert,
  };
}

export async function concurrentSamlReturns(storage, bootstrapAdmin) {
  const first = await fixture(null, { storage, ...(bootstrapAdmin ? { bootstrapAdmin } : {}) });
  const realm = 'saml-slo-' + randomUUID(),
    issuer = first.baseUrl + '/realms/' + realm,
    origin = 'https://portal.example.org';
  let second;
  try {
    second = await fixture(null, { storage, bootstrapAdmin: first.bootstrapAdmin, hostname: first.baseUrl });
    const alice = await tenant(first.admin, realm);
    const app = await participant(first.admin, issuer, origin, 'orders');
    const other = await participant(first.admin, issuer, origin, 'shipping');
    const a = await app.login(alice);
    const b = await other.login(alice, a.cookie);
    const result = await fetch(await app.sp.getLogoutUrlAsync(a.profile, 'orders', {}), {
      headers: { cookie: a.cookie },
      redirect: 'manual',
    });
    assert.equal(result.status, 200);
    const request = await other.read(hidden(await result.text()), b.profile);
    const response = other.answer(request);
    const outcomes = await Promise.all(
      [first, second].map(({ baseUrl }) =>
        post(baseUrl + new URL(other.entryPoint).pathname, response, { cookie: cookie(result) }),
      ),
    );
    assert.deepEqual(outcomes.map((r) => r.status).sort(), [200, 400]);
    const final = hidden(await outcomes.find((r) => r.status === 200).text());
    assert.equal(final.RelayState, 'orders');
    assert.ok((await app.sp.validatePostResponseAsync(final)).loggedOut);
    return 'Two servers completed a SAML browser logout exactly once';
  } finally {
    try {
      if (first.admin.realmName === realm) await first.admin.realms.del({ realm });
    } finally {
      await second?.server.close();
      await first.server.close();
    }
  }
}
