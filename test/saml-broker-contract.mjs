import { DOMParser } from '@xmldom/xmldom';
import { configureNotes, noteMapper } from './broker-notes-contract.mjs';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { tenant } from './fixture.mjs';
import { certificate, serviceProvider } from './saml-contract.mjs';

export async function samlBrokerSetup(
  local,
  upstream,
  redirect_uri,
  cleanup,
  templates = false,
  encrypted = false,
  metadataKeys = false,
) {
  const sourceRealm = 'school-' + randomUUID(),
    realm = 'campus-' + randomUUID(),
    alias = 'school';
  const issuer = local.baseUrl + '/realms/' + realm,
    source = upstream.baseUrl + '/realms/' + sourceRealm;
  const admin = local.admin;
  const alice = await tenant(upstream.admin, sourceRealm);
  cleanup.push([upstream.admin, sourceRealm]);
  await admin.realms.create({ realm, enabled: true });
  cleanup.push([admin, realm]);
  admin.setConfig({ realmName: realm });
  const endpoint = issuer + '/broker/' + alias + '/endpoint';
  const cert = certificate(await (await fetch(issuer + '/protocol/saml/descriptor')).text(), issuer);
  const sp = serviceProvider(issuer, endpoint, cert);
  sp.webOrigins = [new URL(redirect_uri).origin];
  sp.protocolMappers.push({
    name: 'First',
    protocol: 'saml',
    protocolMapper: 'saml-user-property-mapper',
    config: {
      'user.attribute': 'firstName',
      'attribute.name': 'given',
      'friendly.name': 'first',
      'attribute.nameformat': 'Basic',
    },
  });
  sp.protocolMappers.push({
    name: 'Last',
    protocol: 'saml',
    protocolMapper: 'saml-user-property-mapper',
    config: { 'user.attribute': 'lastName', 'attribute.name': 'surname', 'attribute.nameformat': 'Basic' },
  });
  const { id } = await upstream.admin.clients.create(sp);
  const clientId = 'portal',
    secret = randomUUID();
  await admin.clients.create({
    clientId,
    secret,
    redirectUris: [redirect_uri],
    protocolMappers: [
      noteMapper('campus.code', 'campus_code'),
      noteMapper('identity_provider', 'login_source'),
    ],
  });
  const imported = await admin.identityProviders.importFromUrl({
    providerId: 'saml',
    fromUrl: source + '/protocol/saml/descriptor',
  });
  assert.equal(imported.idpEntityId, source);
  assert.ok(imported.signingCertificate);
  const provider = {
    alias,
    providerId: 'saml',
    enabled: true,
    trustEmail: true,
    config: {
      ...imported,
      ...(encrypted ? { wantAssertionsEncrypted: 'true' } : {}),
      wantAuthnRequestsSigned: 'true',
      wantAssertionsSigned: 'true',
      postBindingResponse: 'true',
      postBindingAuthnRequest: 'true',
      nameIDPolicyFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    },
  };
  await admin.identityProviders.create(provider);
  if (encrypted) {
    const response = await fetch(
      local.baseUrl + '/admin/realms/' + realm + '/identity-provider/instances/' + alias + '/export',
      {
        headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) },
      },
    );
    assert.equal(response.status, 200);
    const descriptor = new DOMParser().parseFromString(await response.text(), 'application/xml');
    const keys = Array.from(
      descriptor.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:metadata', 'KeyDescriptor'),
    );
    const key = keys.find((k) => k.getAttribute('use') === 'encryption');
    const certificate = key
      ?.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'X509Certificate')[0]
      ?.textContent.replace(/\s/g, '');
    assert.ok(certificate && certificate !== sp.attributes['saml.signing.certificate']);
    Object.assign(sp.attributes, { 'saml.encrypt': 'true', 'saml.encryption.certificate': certificate });
    await upstream.admin.clients.update({ id }, sp);
  }
  await configureNotes(admin, alias, true);
  await admin.identityProviders.createMapper({
    alias,
    identityProviderMapper: {
      name: 'Given name',
      identityProviderAlias: alias,
      identityProviderMapper: 'saml-user-attribute-idp-mapper',
      // Keycloak's metadata key loader requires Name even for a friendly-name mapper.
      config: {
        ...(metadataKeys ? { 'attribute.name': 'given' } : {}),
        'attribute.friendly.name': 'first',
        'user.attribute': 'firstName',
        syncMode: 'FORCE',
      },
    },
  });
  await admin.identityProviders.createMapper({
    alias,
    identityProviderMapper: {
      name: 'Surname',
      identityProviderAlias: alias,
      identityProviderMapper: 'saml-user-attribute-idp-mapper',
      config: { 'attribute.name': 'surname', 'user.attribute': 'lastName', syncMode: 'IMPORT' },
    },
  });
  if (templates) {
    for (const [target, template] of [
      ['LOCAL', '${ALIAS}.${NAMEID | localpart}'],
      ['BROKER_USERNAME', '${ATTRIBUTE.first | lowercase}.${ATTRIBUTE.surname | lowercase}'],
      ['BROKER_ID', 'id-${ATTRIBUTE.mail}'],
    ]) {
      await admin.identityProviders.createMapper({
        alias,
        identityProviderMapper: {
          name: 'Template ' + target,
          identityProviderAlias: alias,
          identityProviderMapper: 'saml-username-idp-mapper',
          config: { target, template, syncMode: 'IMPORT' },
        },
      });
    }
  }
  const start =
    issuer +
    '/protocol/openid-connect/auth?' +
    new URLSearchParams({
      client_id: clientId,
      scope: 'openid email profile',
      response_type: 'code',
      redirect_uri,
      state: 'portal-state',
      kc_idp_hint: alias,
    });
  const change = async (settings = {}, attrs = {}) => {
    await admin.identityProviders.update(
      { alias },
      { ...provider, config: { ...provider.config, ...settings } },
    );
    await upstream.admin.clients.update({ id }, { ...sp, attributes: { ...sp.attributes, ...attrs } });
  };
  async function check(location, { confirming = false } = {}) {
    const url = new URL(location);
    assert.equal(url.origin + url.pathname, redirect_uri);
    assert.equal(url.searchParams.get('state'), 'portal-state');
    const code = url.searchParams.get('code');
    assert.ok(code);
    const token = await fetch(issuer + '/protocol/openid-connect/token', {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        client_secret: secret,
        redirect_uri,
        code,
      }),
    });
    assert.equal(token.status, 200);
    const { access_token } = await token.json();
    const info = await fetch(issuer + '/protocol/openid-connect/userinfo', {
      headers: { authorization: 'Bearer ' + access_token },
    });
    assert.equal(info.status, 200);
    const profile = await info.json();
    assert.equal(
      profile.campus_code,
      confirming ? undefined : '42',
      'fixed session value at local confirmation or broker sign-in',
    );
    assert.equal(profile.login_source, alias);
    assert.equal(profile.email, 'alice@example.org');
    assert.equal(profile.email_verified, true);
    assert.equal(profile.given_name, 'A');
    const links = await admin.users.listFederatedIdentities({ id: profile.sub });
    assert.equal(links.length, 1);
    assert.equal(links[0].identityProvider, alias);
    assert.equal(links[0].userId, templates ? 'id-alice@example.org' : 'alice@example.org');
    if (templates) {
      assert.equal(links[0].userName, 'a.b');
      assert.equal(profile.preferred_username, 'school.alice');
    }
    return profile.sub;
  }
  return { admin, provider, alias, issuer, source, alice, start, endpoint, check, change, cert };
}
