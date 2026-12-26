import { checkClientMethod } from './client-auth-flow-check.mjs';
import { browserCertificateContract } from './x509-browser-contract.mjs';
import { certificateGrantContract } from './x509-contract.mjs';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, tenant } from './fixture.mjs';
import { fingerprint, tlsRequest } from './mtls-fixture.mjs';
import { registrationRequest } from './registration-contract.mjs';
import { profile, policy } from './client-policy-contract.mjs';
import { visitPushed, submit } from './forms.mjs';
import { audienceMapper } from './exchange.mjs';

export const subject = 'CN=Worker,OU=Services,O=Example',
  caSubject = 'CN=Test CA,O=Example';
export const certificateSettings = {
  'x509.subjectdn': subject,
  'x509.allow.regex.pattern.comparison': 'false',
  'x509.casubjectdn': caSubject,
};
export const binding = 'tls.client.certificate.bound.access.tokens';
export async function mtlsContract(base, username, password, certs) {
  const admin = await masterAdmin(base, username, password);
  await browserCertificateContract(admin, base, certs);
  await certificateGrantContract(admin, base, certs);
  const realm = 'tls-' + randomUUID(),
    issuer = base + '/realms/' + realm;
  const alice = await tenant(admin, realm);
  try {
    const doc = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
    assert.equal(doc.tls_client_certificate_bound_access_tokens, true);
    for (const name of ['token', 'introspection', 'revocation']) {
      assert.ok(doc[name + '_endpoint_auth_methods_supported'].includes('tls_client_auth'));
    }
    for (const name of [
      'token',
      'introspection',
      'revocation',
      'device_authorization',
      'registration',
      'userinfo',
      'pushed_authorization_request',
    ])
      assert.equal(doc.mtls_endpoint_aliases[name + '_endpoint'], doc[name + '_endpoint']);
    const providers = await admin.authenticationManagement.getClientAuthenticatorProviders();
    assert.equal(providers.find((p) => p.id === 'client-x509')?.supportsSecret, false);
    const { ca, client, other, renewed, chain } = certs;
    const client_id = 'worker',
      redirect_uri = 'https://app.example.org/callback';
    const ref = await admin.clients.create({
      clientId: client_id,
      clientAuthenticatorType: 'client-x509',
      serviceAccountsEnabled: true,
      directAccessGrantsEnabled: true,
      redirectUris: [redirect_uri],
      attributes: { ...certificateSettings, 'oauth2.device.authorization.grant.enabled': 'true' },
      protocolMappers: [audienceMapper(client_id)],
    });
    const grant = (identity, attrs = {}) =>
      tlsRequest(ca, doc.token_endpoint, identity, { client_id, grant_type: 'client_credentials', ...attrs });
    const metadata = await admin.clients.findOne(ref);
    assert.equal(metadata.clientAuthenticatorType, 'client-x509');
    const credential = await admin.clients.getClientSecret(ref);
    assert.equal(credential.type, 'secret');
    assert.ok(credential.value);
    await admin.clients.update(ref, { name: 'Certificate worker' });
    assert.ok((await admin.clients.getClientSecret(ref)).value === credential.value);
    const rotated = await admin.clients.generateNewClientSecret(ref);
    assert.equal(rotated.type, 'secret');
    assert.ok(rotated.value && rotated.value !== credential.value);
    assert.ok((await admin.clients.getClientSecret(ref)).value === rotated.value);
    assert.equal((await admin.clients.findOne(ref)).clientAuthenticatorType, 'client-x509');
    for (const secret of [credential.value, rotated.value])
      assert.equal((await grant(undefined, { client_secret: secret })).status, 401);
    const alternate = await admin.clients.create({
      clientId: 'alternate',
      clientAuthenticatorType: 'client-secret',
      serviceAccountsEnabled: true,
    });
    const saved = (await admin.clients.getClientSecret(alternate)).value;
    assert.ok(saved);
    await admin.clients.update(alternate, {
      clientAuthenticatorType: 'client-x509',
      attributes: certificateSettings,
    });
    assert.ok((await admin.clients.getClientSecret(alternate)).value === saved);
    assert.equal((await grant(client, { client_id: 'alternate' })).status, 200);
    assert.equal((await grant(undefined, { client_id: 'alternate', client_secret: saved })).status, 401);
    await admin.clients.update(alternate, { clientAuthenticatorType: 'client-secret' });
    assert.equal((await grant(undefined, { client_id: 'alternate', client_secret: saved })).status, 200);
    await admin.clients.del(alternate);
    const expectError = (r, status, error, description) => {
      assert.equal(r.status, status);
      assert.equal(r.json().error, error);
      assert.equal(r.json().error_description, description);
    };
    for (const identity of [undefined, other])
      expectError(
        await grant(identity),
        401,
        'invalid_client',
        'Invalid client or Invalid client credentials',
      );
    for (const identity of [client, chain]) assert.equal((await grant(identity)).status, 200);
    await checkClientMethod(admin, realm, 'client-x509', () => grant(client));
    const ordinary = (await grant(client)).json();
    assert.ok(ordinary.access_token);
    assert.equal(decodeJwt(ordinary.access_token).cnf, undefined);
    const introspect = (identity, token) =>
      tlsRequest(ca, doc.introspection_endpoint, identity, { client_id, token });
    assert.equal((await introspect(client, ordinary.access_token)).json().active, true);
    const device = await tlsRequest(ca, doc.device_authorization_endpoint, client, {
      client_id,
      scope: 'openid',
    });
    assert.equal(device.status, 200);
    await admin.clients.update(ref, {
      attributes: { ...certificateSettings, [binding]: 'true', 'standard.token.exchange.enabled': 'true' },
    });
    const push = await tlsRequest(ca, doc.pushed_authorization_request_endpoint, client, {
      client_id,
      redirect_uri,
      scope: 'openid',
      response_type: 'code',
    });
    assert.equal(push.status, 201);
    const authUrl = new URL(doc.authorization_endpoint);
    authUrl.search = new URLSearchParams({ client_id, request_uri: push.json().request_uri });
    const { page, prior } = await visitPushed(authUrl, issuer);
    assert.equal(page.status, 200);
    const response = await submit(page, { username: 'alice', password: alice.password }, prior);
    const code = new URL(response.headers.get('location')).searchParams.get('code');
    assert.ok(code);
    const result = await grant(client, { grant_type: 'authorization_code', code, redirect_uri });
    assert.equal(result.status, 200, result.json().error_description);
    const expected = { 'x5t#S256': fingerprint(client) };
    assert.deepEqual(decodeJwt(result.json().access_token).cnf, expected);
    assert.deepEqual(decodeJwt(result.json().refresh_token).cnf, expected);
    const bound = (await grant(client)).json();
    assert.deepEqual(decodeJwt(bound.access_token).cnf, { 'x5t#S256': fingerprint(client) });
    const credentials = {
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid email',
    };
    const pair = (await grant(client, credentials)).json();
    assert.deepEqual(decodeJwt(pair.access_token).cnf, expected);
    assert.deepEqual(decodeJwt(pair.refresh_token).cnf, expected);
    assert.equal(decodeJwt(pair.id_token).cnf, undefined);
    const data = (await introspect(client, pair.access_token)).json();
    assert.equal(data.active, true);
    assert.deepEqual(data.cnf, expected);
    const read = (identity, access) =>
      tlsRequest(ca, doc.userinfo_endpoint, identity, undefined, { authorization: 'Bearer ' + access });
    assert.equal((await read(client, pair.access_token)).json().sub, alice.id);
    assert.equal((await read(undefined, pair.access_token)).status, 401);
    assert.equal((await read(renewed, pair.access_token)).status, 401);
    const exchange = (identity) =>
      grant(identity, {
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: pair.access_token,
        subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        scope: 'openid',
      });
    const denied = await exchange(renewed);
    assert.equal(denied.status, 400);
    assert.equal(denied.json().error, 'invalid_request');
    const exchanged = await exchange(client);
    assert.equal(exchanged.status, 200, exchanged.json().error_description);
    assert.deepEqual(decodeJwt(exchanged.json().access_token).cnf, expected);
    const refresh = (identity, token) =>
      grant(identity, { grant_type: 'refresh_token', refresh_token: token });
    const mismatch = await refresh(renewed, pair.refresh_token);
    const reason = 'Client certificate missing, or its thumbprint and one in the token did NOT match';
    expectError(mismatch, 401, 'unauthorized_client', reason);
    const next = (await refresh(client, pair.refresh_token)).json();
    assert.deepEqual(decodeJwt(next.access_token).cnf, expected);
    assert.deepEqual(decodeJwt(next.refresh_token).cnf, expected);
    const logout = (identity, refresh_token) =>
      tlsRequest(ca, doc.end_session_endpoint, identity, { client_id, refresh_token });
    expectError(await logout(renewed, next.refresh_token), 401, 'unauthorized_client', reason);
    assert.equal((await logout(client, next.refresh_token)).status, 204);
    const secret = randomUUID(),
      auth = { client_id: 'billing', client_secret: secret };
    await admin.clients.create({
      clientId: auth.client_id,
      secret,
      serviceAccountsEnabled: true,
      directAccessGrantsEnabled: true,
      attributes: { [binding]: 'true' },
    });
    expectError(
      await grant(undefined, { ...auth, ...credentials }),
      400,
      'invalid_request',
      'Client Certification missing for MTLS HoK Token Binding',
    );
    const independent = (await grant(other, { ...auth, ...credentials })).json();
    assert.deepEqual(decodeJwt(independent.access_token).cnf, { 'x5t#S256': fingerprint(other) });
    const initial = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 300 });
    const registration = await registrationRequest('POST', doc.registration_endpoint, initial.token, {
      redirect_uris: [redirect_uri],
      grant_types: ['authorization_code', 'client_credentials'],
      token_endpoint_auth_method: 'tls_client_auth',
      tls_client_auth_subject_dn: subject,
      tls_client_certificate_bound_access_tokens: true,
    });
    assert.equal(registration.status, 201, registration.data.error_description);
    assert.equal(registration.data.token_endpoint_auth_method, 'tls_client_auth');
    assert.equal(registration.data.tls_client_auth_subject_dn, subject);
    assert.equal(registration.data.tls_client_certificate_bound_access_tokens, true);
    assert.equal(registration.data.client_secret, undefined);
    assert.equal((await grant(client, { client_id: registration.data.client_id })).status, 200);
    const rule = profile(
      'Mutual TLS',
      { executor: 'holder-of-key-enforcer', configuration: { 'auto-configure': true } },
      {
        executor: 'tls-client-auth-ca-subject-dn',
        configuration: { 'ca-subject-dn': caSubject, enforced: true },
      },
    );
    await admin.clientPolicies.createProfiles({ profiles: [rule] });
    await admin.clientPolicies.updatePolicy({ policies: [policy('MTLS', [rule.name])] });
    const auto = await admin.clients.create({
      clientId: 'auto',
      clientAuthenticatorType: 'client-x509',
      attributes: { 'x509.subjectdn': subject, 'x509.allow.regex.pattern.comparison': 'false' },
      serviceAccountsEnabled: true,
    });
    const configured = await admin.clients.findOne(auto);
    assert.equal(configured.attributes['x509.casubjectdn'], caSubject);
    assert.equal(configured.attributes[binding], 'true');
    assert.equal((await grant(client, { client_id: 'auto' })).status, 200);
    const protectedPair = (await grant(client, credentials)).json();
    expectError(await refresh(renewed, protectedPair.refresh_token), 400, 'invalid_grant', reason);
    const revoke = (identity, token) =>
      tlsRequest(ca, doc.revocation_endpoint, identity, { client_id, token });
    const failedRevoke = await revoke(renewed, protectedPair.access_token);
    assert.equal(failedRevoke.status, 401);
    assert.equal((await introspect(client, protectedPair.access_token)).json().active, true);
    assert.equal((await revoke(client, protectedPair.access_token)).status, 200);
    assert.equal((await introspect(client, protectedPair.access_token)).json().active, false);
    await assert.rejects(
      admin.clients.create({
        clientId: 'wrong-root',
        clientAuthenticatorType: 'client-x509',
        attributes: { ...certificateSettings, 'x509.casubjectdn': 'CN=Another CA,O=Example' },
      }),
      (e) => e.response?.status === 400,
    );
    return 'Browser certificate sign-in, X.509 user grants, mutual TLS authentication, discovery, certificate binding, refresh, UserInfo, registration and policies passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
