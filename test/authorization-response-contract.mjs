import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { compactDecrypt, createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify } from 'jose';
import * as oidc from 'openid-client';
import { masterAdmin, tenant, post } from './fixture.mjs';
import { registrationRequest } from './registration-contract.mjs';
import { policy, profile } from './client-policy-contract.mjs';
import { cookie, submit } from './forms.mjs';

export async function recipient(alg = 'RSA-OAEP-256') {
  const { privateKey, publicKey } = await generateKeyPair(alg);
  const kid = randomUUID();
  const jwks = { keys: [{ ...(await exportJWK(publicKey)), alg, kid, use: 'enc' }] };
  const attributes = {
    'authorization.encrypted.response.alg': alg,
    'authorization.encrypted.response.enc': 'A256GCM',
    'use.jwks.string': 'true',
    'jwks.string': JSON.stringify(jwks),
  };
  return { privateKey, kid, jwks, attributes };
}
export async function unpack(metadata, response, client_id, alg, recipient) {
  if (recipient) {
    const { plaintext, protectedHeader } = await compactDecrypt(response, recipient.privateKey);
    assert.equal(protectedHeader.kid, recipient.kid);
    assert.equal(protectedHeader.alg, recipient.attributes['authorization.encrypted.response.alg']);
    assert.equal(protectedHeader.enc, recipient.attributes['authorization.encrypted.response.enc']);
    response = new TextDecoder().decode(plaintext);
  }
  const keys = createLocalJWKSet(await (await fetch(metadata.jwks_uri)).json());
  const { payload, protectedHeader } = await jwtVerify(response, keys, {
    issuer: metadata.issuer,
    audience: client_id,
    algorithms: [alg],
    requiredClaims: ['exp'],
  });
  assert.equal(protectedHeader.typ, 'JWT');
  assert.ok(protectedHeader.kid);
  return payload;
}
export async function authorizationResponseContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'jarm-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    await admin.realms.update({ realm }, { accessCodeLifespan: 91 });
    const client_id = 'portal',
      client_secret = randomUUID(),
      redirect_uri = 'https://app.example.org/callback';
    const issuer = baseUrl + '/realms/' + realm;
    const { id } = await admin.clients.create({
      clientId: client_id,
      secret: client_secret,
      redirectUris: [redirect_uri],
    });
    const discover = () =>
      oidc.discovery(new URL(issuer), client_id, client_secret, oidc.ClientSecretBasic(client_secret), {
        execute: [oidc.allowInsecureRequests],
      });
    const meta = (await discover()).serverMetadata();
    for (const mode of ['jwt', 'query.jwt', 'fragment.jwt', 'form_post.jwt'])
      assert.ok(meta.response_modes_supported.includes(mode));
    assert.equal(meta.authorization_response_iss_parameter_supported, true);
    assert.ok(meta.authorization_signing_alg_values_supported.includes('RS256'));
    assert.ok(meta.authorization_encryption_alg_values_supported.includes('RSA-OAEP-256'));
    assert.ok(meta.authorization_encryption_enc_values_supported.includes('A256GCM'));
    const state = 'signed <&" ' + randomUUID();
    const params = { client_id, redirect_uri, response_type: 'code', scope: 'openid', prompt: 'none', state };
    const visit = (fields) =>
      fetch(meta.authorization_endpoint + '?' + new URLSearchParams({ ...params, ...fields }), {
        redirect: 'manual',
      });
    const recipientKey = await recipient();
    for (const encrypted of [false, true]) {
      const config = await discover();
      oidc.useJwtResponseMode(config);
      const key = encrypted ? recipientKey : undefined;
      const alg = encrypted ? 'ES256' : 'RS256';
      if (encrypted) {
        await admin.clients.update(
          { id },
          { attributes: { ...key.attributes, 'authorization.signed.response.alg': alg } },
        );
        oidc.enableDecryptingResponses(config, ['A256GCM'], { key: key.privateKey, kid: key.kid });
      }
      for (const response_mode of ['jwt', 'query.jwt', 'fragment.jwt', 'form_post.jwt']) {
        const res = await visit({ response_mode });
        let response;
        if (response_mode === 'form_post.jwt') {
          assert.equal(res.status, 200);
          const html = await res.text();
          const values = [...html.matchAll(/name=["']response["']\s+value=["']([^"']+)["']/gi)];
          assert.equal(values.length, 1);
          assert.ok(!html.includes(state));
          response = values[0][1];
        } else {
          assert.equal(res.status, 302);
          const url = new URL(res.headers.get('location'));
          assert.equal(url.origin + url.pathname, redirect_uri);
          const fragment = response_mode === 'fragment.jwt';
          assert.ok(fragment ? !url.search : !url.hash);
          const values = fragment ? new URLSearchParams(url.hash.slice(1)) : url.searchParams;
          assert.deepEqual([...values.keys()], ['response']);
          response = values.get('response');
        }
        const payload = await unpack(meta, response, client_id, alg, key);
        assert.equal(payload.error, 'login_required');
        assert.equal(payload.state, state);
        assert.ok(!payload.code && !payload.session_state);
        const lifetime = payload.exp - Math.floor(Date.now() / 1000);
        assert.ok(lifetime >= 80 && lifetime <= 92);
      }
      const expectedState = oidc.randomState(),
        expectedNonce = oidc.randomNonce(),
        pkceCodeVerifier = oidc.randomPKCECodeVerifier();
      const options = {
        redirect_uri,
        scope: 'openid email',
        state: expectedState,
        nonce: expectedNonce,
        code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
        code_challenge_method: 'S256',
      };
      const start = encrypted
        ? await oidc.buildAuthorizationUrlWithPAR(config, options)
        : oidc.buildAuthorizationUrl(config, options);
      let page = await fetch(start, { redirect: 'manual' }),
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
      const callback = new URL(result.headers.get('location'));
      assert.deepEqual([...callback.searchParams.keys()], ['response']);
      const payload = await unpack(meta, callback.searchParams.get('response'), client_id, alg, key);
      assert.equal(payload.state, expectedState);
      assert.ok(payload.code && payload.session_state && !payload.error);
      const grant = await oidc.authorizationCodeGrant(config, callback, {
        expectedState,
        expectedNonce,
        pkceCodeVerifier,
      });
      assert.equal(grant.claims().sub, alice.id);
      assert.equal(grant.claims().sid, payload.session_state);
      if (encrypted) {
        await admin.clients.update(
          { id },
          {
            attributes: {
              ...key.attributes,
              'authorization.signed.response.alg': alg,
              'exclude.session.state.from.auth.response': 'true',
              'exclude.issuer.from.auth.response': 'true',
            },
          },
        );
        const silent = async (response_mode) =>
          fetch(
            meta.authorization_endpoint +
              '?' +
              new URLSearchParams({ ...params, response_type: 'none', response_mode }),
            { headers: { cookie: cookie(result) }, redirect: 'manual' },
          );
        const plain = await silent('query');
        assert.equal(plain.status, 302);
        const fields = new URL(plain.headers.get('location')).searchParams;
        assert.deepEqual([...fields.keys()], ['state']);
        assert.equal(fields.get('state'), state);
        const jwt = await silent('jwt');
        assert.equal(jwt.status, 302);
        const silentPayload = await unpack(
          meta,
          new URL(jwt.headers.get('location')).searchParams.get('response'),
          client_id,
          alg,
          key,
        );
        assert.equal(silentPayload.state, state);
        assert.ok(!silentPayload.error && !silentPayload.code && !silentPayload.session_state);
      }
      const replay = await post(meta.token_endpoint, {
        grant_type: 'authorization_code',
        client_id,
        client_secret,
        redirect_uri,
        code: payload.code,
        code_verifier: pkceCodeVerifier,
      });
      assert.equal(replay.status, 400);
    }
    const initial = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 300 });
    const registration = {
      authorization_signed_response_alg: 'ES256',
      authorization_encrypted_response_alg: 'RSA-OAEP-256',
      authorization_encrypted_response_enc: 'A256GCM',
    };
    const created = await registrationRequest('POST', meta.registration_endpoint, initial.token, {
      ...registration,
      redirect_uris: [redirect_uri],
      jwks: recipientKey.jwks,
    });
    assert.equal(created.status, 201);
    for (const [k, v] of Object.entries(registration)) assert.equal(created.data[k], v);
    const updated = await registrationRequest(
      'PUT',
      created.data.registration_client_uri,
      created.data.registration_access_token,
      {
        ...registration,
        client_id: created.data.client_id,
        redirect_uris: [redirect_uri],
        jwks: recipientKey.jwks,
        authorization_signed_response_alg: 'PS256',
        authorization_encrypted_response_enc: 'A128GCM',
      },
    );
    assert.equal(updated.status, 200);
    assert.equal(updated.data.authorization_signed_response_alg, 'PS256');
    assert.equal(updated.data.authorization_encrypted_response_enc, 'A128GCM');
    const enforce = (auto) =>
      admin.clientPolicies.createProfiles({
        profiles: [
          profile('Responses', {
            executor: 'secure-response-type',
            configuration: { 'auto-configure': auto },
          }),
        ],
      });
    await enforce(false);
    await admin.clientPolicies.updatePolicy({ policies: [policy('Browser', ['Responses'])] });
    await assert.rejects(
      admin.clients.create({ clientId: 'missing', redirectUris: [redirect_uri] }),
      (e) => e.response?.status === 400,
    );
    await enforce(true);
    const another = await admin.clients.create({ clientId: 'signed', redirectUris: [redirect_uri] });
    assert.equal((await admin.clients.findOne(another)).attributes['id.token.as.detached.signature'], 'true');
    for (const mode of ['query', 'query.jwt', 'jwt']) {
      const result = await visit({ client_id: 'signed', response_mode: mode });
      assert.equal(result.status, 302);
      const query = new URL(result.headers.get('location')).searchParams;
      const values =
        mode === 'query'
          ? Object.fromEntries(query)
          : await unpack(meta, query.get('response'), 'signed', 'RS256');
      assert.equal(values.state, state);
      assert.equal(values.error, mode === 'jwt' ? 'login_required' : 'invalid_request');
      if (mode !== 'jwt') assert.equal(values.error_description, 'invalid response_type');
    }
    return 'JWT authorization response modes, encrypted errors, PKCE code redemption, pushed requests and client registration passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
