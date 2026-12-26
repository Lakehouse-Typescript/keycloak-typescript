import { usernameFirst } from './username-first-flow.mjs';
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { createPublicKey, X509Certificate } from 'node:crypto';
import { SAML, ValidateInResponseTo } from '@node-saml/node-saml';
import { generate } from 'selfsigned';
import { fixture, tenant, post } from './fixture.mjs';
import { certificate, serviceProvider } from './saml-contract.mjs';
import { submit } from './forms.mjs';

async function setup(t, signed = true) {
  const { admin, baseUrl } = await fixture(t),
    alice = await tenant(admin);
  const issuer = baseUrl + '/realms/teams',
    entryPoint = issuer + '/protocol/saml',
    entity = 'https://portal.example.org/sp',
    acs = 'https://portal.example.org/acs';
  const key = signed
    ? await generate([{ name: 'commonName', value: 'portal' }], { algorithm: 'sha256', keySize: 2048 })
    : null;
  const config = serviceProvider(entity, acs, key ? new X509Certificate(key.cert) : undefined);
  const { id } = await admin.clients.create(config);
  const idp = certificate(await (await fetch(entryPoint + '/descriptor')).text(), issuer);
  const sp = (options = {}) =>
    new SAML({
      issuer: entity,
      callbackUrl: acs,
      entryPoint,
      idpIssuer: issuer,
      idpCert: idp.toString(),
      audience: entity,
      ...(key ? { privateKey: key.private, publicCert: key.cert } : {}),
      disableRequestedAuthnContext: true,
      signatureAlgorithm: 'sha256',
      digestAlgorithm: 'sha256',
      validateInResponseTo: ValidateInResponseTo.always,
      wantAuthnResponseSigned: true,
      wantAssertionsSigned: true,
      ...options,
    });
  return { admin, alice, issuer, entryPoint, entity, acs, sp, config, id, idp };
}
test('SAML and OIDC clients use separate protocol settings and share the realm public key', async (t) => {
  const { admin, issuer, entity, acs, idp, id } = await setup(t, false);
  const { keys } = await (await fetch(issuer + '/protocol/openid-connect/certs')).json();
  assert.ok(idp.publicKey.equals(createPublicKey({ format: 'jwk', key: keys[0] })));
  const discovery = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
  assert.ok(!discovery.scopes_supported.includes('role_list'));
  const q = new URLSearchParams({ client_id: entity, redirect_uri: acs, response_type: 'code' });
  assert.equal((await fetch(discovery.authorization_endpoint + '?' + q)).status, 400);
  assert.equal(
    (await post(discovery.token_endpoint, { client_id: entity, grant_type: 'client_credentials' })).status,
    401,
  );
  await assert.rejects(
    admin.clients.update({ id }, { protocol: 'openid-connect' }),
    (e) => e.response?.status === 400,
  );
  await assert.rejects(
    admin.clients.update({ id }, { defaultClientScopes: ['profile'] }),
    (e) => e.response?.status === 400,
  );
  const created = await admin.clients.create({ clientId: 'signed', protocol: 'saml' });
  const client = await admin.clients.findOne(created);
  assert.equal(client.attributes['saml.client.signature'], 'true');
  assert.equal(client.attributes['saml.server.signature'], 'true');
});
test('SAML requests use the configured consumer, one request ID and stable client settings during sign-in', async (t) => {
  const { admin, sp, alice, id, config } = await setup(t);
  const alternate = sp({ callbackUrl: 'https://portal.example.org/alternative' });
  assert.equal((await fetch(await alternate.getAuthorizeUrlAsync('', {}))).status, 400);
  const url = await sp().getAuthorizeUrlAsync('checkout', {});
  const page = await fetch(url);
  assert.equal(page.status, 200);
  assert.equal((await fetch(url)).status, 400);
  await admin.clients.update(
    { id },
    { attributes: { ...config.attributes, saml_name_id_format: 'username' } },
  );
  assert.equal((await submit(page, { username: 'alice', password: alice.password })).status, 400);
  assert.equal((await admin.users.listSessions({ id: alice.id })).length, 0);
});
test('Signed SAML POST round trip verifies attributes, audience and request correlation', async (t) => {
  const { admin, sp, alice, id, config, entryPoint } = await setup(t);
  await admin.clients.update(
    { id },
    {
      protocolMappers: [
        ...config.protocolMappers,
        {
          name: 'roles',
          protocol: 'saml',
          protocolMapper: 'saml-role-list-mapper',
          config: { 'attribute.name': 'allRoles', single: 'true' },
        },
        {
          name: 'department',
          protocol: 'saml',
          protocolMapper: 'saml-user-attribute-mapper',
          config: { 'user.attribute': 'department', 'attribute.name': 'department' },
        },
      ],
    },
  );
  await admin.users.updateProfile({
    ...(await admin.users.getProfile()),
    unmanagedAttributePolicy: 'ADMIN_EDIT',
  });
  await admin.users.update(
    { id: alice.id },
    {
      ...(await admin.users.findOne({ id: alice.id })),
      attributes: { department: ['Research & Development', 'Operations'] },
    },
  );
  const application = sp({ skipRequestCompression: true });
  const request = await application.getAuthorizeMessageAsync('cart', {});
  const page = await post(entryPoint, request);
  assert.equal(page.status, 200);
  const result = await submit(page, { username: 'alice', password: alice.password });
  assert.equal(result.status, 200);
  const html = await result.text();
  const SAMLResponse = html.match(/name="SAMLResponse" value="([^"]+)"/)[1];
  const { profile } = await application.validatePostResponseAsync({ SAMLResponse });
  assert.equal(profile.mail, 'alice@example.org');
  assert.deepEqual(profile.department, ['Research & Development', 'Operations']);
  assert.ok(profile.getAssertionXml().includes('>offline_access</saml:AttributeValue>'));
  assert.ok(profile.allRoles.includes('offline_access'));
  assert.ok(profile.allRoles.includes('uma_authorization'));
  assert.ok(profile.allRoles.includes(profile.Role));
  assert.equal((await admin.users.listSessions({ id: alice.id })).length, 1);
});
test('SAML clients can explicitly allow unsigned authentication requests with a signed response', async (t) => {
  const { sp, alice } = await setup(t, false);
  const app = sp();
  const page = await fetch(await app.getAuthorizeUrlAsync('cart', {}));
  assert.equal(page.status, 200);
  const result = await submit(page, { username: 'alice', password: alice.password });
  const SAMLResponse = (await result.text()).match(/name="SAMLResponse" value="([^"]+)"/)[1];
  const { profile } = await app.validatePostResponseAsync({ SAMLResponse });
  assert.equal(profile.nameID, 'alice@example.org');
});

test('A SAML client override preserves the signed request through account selection and password entry', async (t) => {
  const { admin, sp, alice, id } = await setup(t);
  const split = await usernameFirst(admin);
  await admin.clients.update({ id }, { authenticationFlowBindingOverrides: { browser: split.id } });
  const app = sp();
  const first = await fetch(await app.getAuthorizeUrlAsync('checkout', {}));
  assert.doesNotMatch(await first.clone().text(), /id="password"/);
  const second = await submit(first, { username: 'alice' });
  assert.match(await second.clone().text(), /id="password"/);
  assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
  const result = await submit(second, { password: alice.password });
  const markup = await result.text();
  assert.match(markup, /name="RelayState" value="checkout"/);
  const SAMLResponse = markup.match(/name="SAMLResponse" value="([^"]+)"/)[1];
  const { profile } = await app.validatePostResponseAsync({ SAMLResponse });
  assert.equal(profile.nameID, 'alice@example.org');
  assert.equal(profile.mail, 'alice@example.org');
});
