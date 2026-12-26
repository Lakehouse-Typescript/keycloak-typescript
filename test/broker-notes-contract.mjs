import { randomUUID } from 'node:crypto';
import { SAML, ValidateInResponseTo } from '@node-saml/node-saml';
import { certificate, serviceProvider } from './saml-contract.mjs';
import { strict as assert } from 'node:assert';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import * as oidc from 'openid-client';

export function noteMapper(note, claim, extra = {}) {
  return {
    name: 'Session ' + claim,
    protocol: 'openid-connect',
    protocolMapper: 'oidc-usersessionmodel-note-mapper',
    config: {
      'user.session.note': note,
      'claim.name': claim,
      'jsonType.label': 'String',
      'id.token.claim': 'true',
      'access.token.claim': 'true',
      'userinfo.token.claim': 'true',
      'introspection.token.claim': 'true',
      ...extra,
    },
  };
}
export const noteMappers = [
  noteMapper('identity_provider', 'origin.name'),
  noteMapper('identity_provider_identity', 'signed_in_as'),
  noteMapper('campus.code', 'origin.code', { 'jsonType.label': 'int' }),
  noteMapper('preferred_username', 'origin.employee'),
  noteMapper('family_name', 'origin.family'),
  noteMapper('given_name', 'origin.given'),
  noteMapper('email', 'origin.address'),
  noteMapper('campus.code', 'campus_response', {
    'access.tokenResponse.claim': 'true',
    'id.token.claim': 'false',
    'access.token.claim': 'false',
    'userinfo.token.claim': 'false',
    'introspection.token.claim': 'false',
  }),
];
export async function configureNotes(admin, alias, saml = false) {
  const add = (name, identityProviderMapper, config) =>
    admin.identityProviders.createMapper({
      alias,
      identityProviderMapper: { name, identityProviderAlias: alias, identityProviderMapper, config },
    });
  await add('Office code', 'hardcoded-user-session-attribute-idp-mapper', {
    attribute: 'campus.code',
    'attribute.value': '42',
    syncMode: 'IMPORT',
  });
  if (saml) return;
  await add('Employee', 'oidc-user-session-note-idp-mapper', {
    syncMode: 'FORCE',
    'are.claim.values.regex': 'true',
    claims: JSON.stringify([
      { key: 'preferred_username', value: 'riv.*' },
      { key: 'email', value: 'unmatched' },
      { key: 'given_name', value: 'River' },
    ]),
  });
  await add('First visit', 'oidc-user-session-note-idp-mapper', {
    syncMode: 'IMPORT',
    claims: JSON.stringify([
      { key: 'family_name', value: 'Dale' },
      { key: 'family_name', value: 'B' },
    ]),
  });
}
export function noteCheck(issuer, config) {
  const keys = createRemoteJWKSet(new URL(issuer + '/protocol/openid-connect/certs'));
  return async (response, returning, changed) => {
    const expected = {
      name: 'campus',
      code: 42,
      employee: 'river',
      ...(returning ? {} : { family: 'Dale' }),
      ...(changed ? {} : { given: 'River' }),
    };
    for (const grant of [response, await oidc.refreshTokenGrant(config, response.refresh_token)]) {
      const { payload } = await jwtVerify(grant.access_token, keys, { issuer });
      assert.deepEqual(payload.origin, expected, 'access token session claims');
      assert.deepEqual(grant.claims().origin, expected, 'ID token session claims');
      const info = await oidc.fetchUserInfo(config, grant.access_token, payload.sub);
      assert.deepEqual(info.origin, expected, 'UserInfo session claims');
      assert.equal(grant.campus_response, '42', 'direct token response property');
      assert.equal(grant.claims().campus_response, undefined);
      assert.equal(payload.campus_response, undefined);
      assert.equal(info.campus_response, undefined);
    }
  };
}

export async function samlApplication(admin, issuer, acs) {
  const entity = 'https://library.example.org/saml';
  const client = serviceProvider(entity, acs);
  client.protocolMappers.push({
    name: 'Branch',
    protocol: 'saml',
    protocolMapper: 'saml-user-session-note-mapper',
    config: { note: 'campus.code', 'attribute.name': 'branch', 'attribute.nameformat': 'Basic' },
  });
  await admin.clients.create(client);
  const entryPoint = issuer + '/protocol/saml';
  const cert = certificate(await (await fetch(entryPoint + '/descriptor')).text(), issuer);
  const app = new SAML({
    issuer: entity,
    callbackUrl: acs,
    entryPoint,
    idpIssuer: issuer,
    idpCert: cert.toString(),
    audience: entity,
    disableRequestedAuthnContext: true,
    validateInResponseTo: ValidateInResponseTo.always,
    wantAuthnResponseSigned: true,
    wantAssertionsSigned: true,
  });
  const url = await app.getAuthorizeUrlAsync('library', {});
  return {
    url,
    check: async (SAMLResponse) => {
      const { profile } = await app.validatePostResponseAsync({ SAMLResponse });
      assert.equal(profile.branch, '42');
      assert.equal(profile.origin, undefined);
      assert.equal(profile.preferred_username, undefined);
    },
  };
}
export async function checkSso(admin, issuer, redirect_uri, page) {
  const client_id = 'library',
    client_secret = randomUUID();
  const { id } = await admin.clients.create({
    clientId: client_id,
    secret: client_secret,
    redirectUris: [redirect_uri],
    protocolMappers: [
      noteMapper('campus.code', 'library.previous', {
        'id.token.claim': 'false',
        'userinfo.token.claim': 'false',
      }),
      noteMapper('campus.code', 'library.branch', { 'introspection.token.claim': 'false' }),
      noteMapper('campus.code', 'library.location', {
        'access.token.claim': 'false',
        'id.token.claim': 'false',
        'userinfo.token.claim': 'false',
      }),
      {
        name: 'Library audience',
        protocol: 'openid-connect',
        protocolMapper: 'oidc-audience-mapper',
        config: { 'included.client.audience': client_id, 'access.token.claim': 'true' },
      },
    ],
  });
  const config = await oidc.discovery(
    new URL(issuer),
    client_id,
    client_secret,
    oidc.ClientSecretPost(client_secret),
    { execute: [oidc.allowInsecureRequests, oidc.enableNonRepudiationChecks] },
  );
  const state = oidc.randomState(),
    verifier = oidc.randomPKCECodeVerifier();
  await page.goto(
    oidc.buildAuthorizationUrl(config, {
      redirect_uri,
      state,
      prompt: 'none',
      scope: 'openid',
      code_challenge_method: 'S256',
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
    }).href,
  );
  await page.waitForURL(redirect_uri + '*');
  const grant = await oidc.authorizationCodeGrant(config, new URL(page.url()), {
    expectedState: state,
    pkceCodeVerifier: verifier,
  });
  assert.deepEqual(grant.claims().library, { branch: '42' });
  assert.equal(grant.claims().origin, undefined);
  const info = await oidc.tokenIntrospection(config, grant.access_token);
  assert.equal(info.active, true);
  assert.deepEqual(info.library, { location: '42', previous: '42' });
  const previous = (await admin.clients.listProtocolMappers({ id })).find(
    (m) => m.name === 'Session library.previous',
  );
  await admin.clients.delProtocolMapper({ id, mapperId: previous.id });
  for (const token of [grant.access_token, grant.refresh_token]) {
    const refreshed = await oidc.tokenIntrospection(config, token);
    assert.equal(refreshed.active, true);
    assert.deepEqual(refreshed.library, { location: '42' });
  }
  assert.equal(info.origin, undefined);
  const acs = redirect_uri + '/library';
  const saml = await samlApplication(admin, issuer, acs);
  const [posted] = await Promise.all([
    page.waitForRequest((r) => r.url() === acs && r.method() === 'POST'),
    page.goto(saml.url),
  ]);
  await saml.check(new URLSearchParams(posted.postData()).get('SAMLResponse'));
  await page.waitForURL(acs);
  console.log(
    'A second OIDC client, introspection and a signed SAML assertion each used their own note mappers',
  );
}
