import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { CompactEncrypt, exportJWK, generateKeyPair, importJWK, SignJWT } from 'jose';
import * as oidc from 'openid-client';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { registrationRequest } from './registration-contract.mjs';
import { policy, profile } from './client-policy-contract.mjs';
import { cookie, submit } from './forms.mjs';

export async function encryptRequest(metadata, request, enc = 'A256GCM', alg = 'RSA-OAEP') {
  const { keys } = await (await fetch(metadata.jwks_uri)).json();
  const key = keys.find((k) => k.use === 'enc' && k.alg === alg);
  assert.ok(key);
  const publicKey = await importJWK(key, alg);
  return new CompactEncrypt(new TextEncoder().encode(request))
    .setProtectedHeader({ kid: key.kid, alg, enc, cty: 'JWT' })
    .encrypt(publicKey);
}

export async function requestObjectContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'jar-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const client_id = 'reports',
      client_secret = randomUUID(),
      redirect_uri = 'https://portal.example.org/finish';
    const issuer = baseUrl + '/realms/' + realm;
    const { privateKey, publicKey } = await generateKeyPair('RS256');
    const kid = randomUUID();
    const jwks = { keys: [{ ...(await exportJWK(publicKey)), alg: 'RS256', use: 'sig', kid }] };
    const attributes = {
      'use.jwks.string': 'true',
      'jwks.string': JSON.stringify(jwks),
      'request.object.signature.alg': 'RS256',
    };
    const { id } = await admin.clients.create({
      clientId: client_id,
      secret: client_secret,
      redirectUris: [redirect_uri],
      attributes,
    });
    const config = await oidc.discovery(
      new URL(issuer),
      client_id,
      client_secret,
      oidc.ClientSecretBasic(client_secret),
      { execute: [oidc.allowInsecureRequests] },
    );
    const metadata = config.serverMetadata();
    assert.equal(metadata.request_parameter_supported, true);
    assert.equal(metadata.require_request_uri_registration, true);
    assert.ok(metadata.request_object_signing_alg_values_supported.includes('RS256'));
    assert.ok(metadata.request_object_encryption_alg_values_supported.includes('RSA-OAEP'));
    assert.ok(metadata.request_object_encryption_enc_values_supported.includes('A256GCM'));
    const auth = metadata.authorization_endpoint;
    const visit = (params) =>
      fetch(auth + '?' + new URLSearchParams({ client_id, ...params }), { redirect: 'manual' });
    const push = (request) =>
      post(metadata.pushed_authorization_request_endpoint, {
        client_id,
        client_secret,
        request,
        state: 'ignored',
      });
    const params = {
      client_id,
      redirect_uri,
      scope: 'openid email',
      response_type: 'code',
      prompt: 'none',
      state: 'signed',
    };
    const signed = async (changes = {}) =>
      new SignJWT({ ...params, ...changes })
        .setIssuer(client_id)
        .setAudience(issuer)
        .setIssuedAt()
        .setExpirationTime('2m')
        .setNotBefore('0s')
        .setProtectedHeader({ alg: 'RS256', typ: 'oauth-authz-req+jwt', kid })
        .sign(privateKey);
    async function silent(res) {
      assert.equal(res.status, 302);
      const location = new URL(res.headers.get('location'));
      assert.equal(location.origin + location.pathname, redirect_uri);
      assert.equal(location.searchParams.get('error'), 'login_required');
      assert.equal(location.searchParams.get('state'), 'signed');
    }
    const request = await signed();
    await silent(await visit({ request, state: 'outer' }));
    await silent(await post(auth, { client_id, request }));
    const encrypted = await encryptRequest(metadata, request);
    await silent(await visit({ request: encrypted }));
    for (const bad of [
      'bad',
      await signed({ client_id: 'another' }),
      await signed({ request_uri: 'urn:example:other' }),
    ]) {
      assert.equal((await visit({ request: bad })).status, 400);
      const rejected = await push(bad);
      assert.equal(rejected.status, 400);
      assert.equal((await rejected.json()).error, 'invalid_request_object');
    }
    assert.equal((await visit({ request, request_uri: 'urn:example:unused' })).status, 400);
    const pushed = await push(encrypted);
    assert.equal(pushed.status, 201);
    const { request_uri } = await pushed.json();
    await silent(await visit({ request_uri }));
    for (const usePar of [false, true]) {
      const expectedState = oidc.randomState(),
        expectedNonce = oidc.randomNonce(),
        pkceCodeVerifier = oidc.randomPKCECodeVerifier();
      const url = await oidc.buildAuthorizationUrlWithJAR(
        config,
        {
          redirect_uri,
          scope: 'openid email',
          state: expectedState,
          nonce: expectedNonce,
          code_challenge_method: 'S256',
          code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
        },
        { key: privateKey, kid },
      );
      const target = usePar ? await oidc.buildAuthorizationUrlWithPAR(config, url.searchParams) : url;
      let page = await fetch(target, { redirect: 'manual' }),
        prior;
      if (page.status === 302) {
        const next = new URL(page.headers.get('location'));
        assert.equal(next.origin + next.pathname, issuer + '/login-actions/authenticate');
        prior = cookie(page);
        page = await fetch(next, { headers: { cookie: prior }, redirect: 'manual' });
      }
      assert.equal(page.status, 200);
      const result = await submit(page, { username: 'alice', password: alice.password }, prior);
      assert.equal(result.status, 302);
      const grant = await oidc.authorizationCodeGrant(config, new URL(result.headers.get('location')), {
        pkceCodeVerifier,
        expectedState,
        expectedNonce,
      });
      assert.equal(grant.claims().sub, alice.id);
    }
    const initial = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 300 });
    const request_uris = ['https://portal.example.org/first', 'https://portal.example.org/second'];
    const created = await registrationRequest('POST', metadata.registration_endpoint, initial.token, {
      redirect_uris: [redirect_uri],
      request_object_signing_alg: 'RS256',
      request_uris,
      jwks,
    });
    assert.equal(created.status, 201);
    assert.equal(created.data.request_object_signing_alg, 'RS256');
    assert.deepEqual(created.data.request_uris, request_uris);
    const registered = (await admin.clients.find({ clientId: created.data.client_id }))[0];
    assert.equal(
      (await admin.clients.findOne({ id: registered.id })).attributes['request.uris'],
      request_uris.join('##'),
    );
    await admin.clients.update(
      { id },
      { attributes: { ...attributes, 'request.object.required': 'request only' } },
    );
    assert.equal((await visit(params)).status, 400);
    await silent(await visit({ request }));
    await admin.clientPolicies.createProfiles({
      profiles: [
        profile('Signed', {
          executor: 'secure-request-object',
          configuration: {
            'verify-nbf': true,
            'available-period': '300',
            'encryption-required': true,
            'allowed-clock-skew': '5',
          },
        }),
      ],
    });
    await admin.clientPolicies.updatePolicy({ policies: [policy('Requests', ['Signed'])] });
    const denied = await visit({ request });
    assert.equal(denied.status, 302);
    const error = new URL(denied.headers.get('location')).searchParams;
    assert.equal(error.get('error'), 'invalid_request_object');
    assert.equal(error.get('error_description'), 'Request object not encrypted');
    assert.equal(error.get('state'), 'signed');
    await silent(await visit({ request: encrypted }));
    return 'Signed and encrypted authorization requests, code redemption with and without PAR, registration and request policy passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
