import { submit } from './forms.mjs';
import assert from 'node:assert/strict';
import { randomUUID, createHash } from 'node:crypto';
import { decodeJwt, exportJWK, generateKeyPair, calculateJwkThumbprint, SignJWT } from 'jose';
import * as oidc from 'openid-client';
import { masterAdmin, tenant, post, fixture } from './fixture.mjs';
import { registrationRequest } from './registration-contract.mjs';
import { profile, policy } from './client-policy-contract.mjs';

export async function signer(alg = 'ES256') {
  const { privateKey, publicKey } = await generateKeyPair(alg);
  const jwk = await exportJWK(publicKey);
  const thumbprint = await calculateJwkThumbprint(jwk);
  const proof = async (url, method = 'POST', access, changes = {}, headers = {}) => {
    const { origin, pathname } = new URL(url);
    return new SignJWT({
      htm: method,
      htu: origin + pathname,
      iat: Math.floor(Date.now() / 1000),
      jti: randomUUID(),
      ...(access ? { ath: createHash('sha256').update(access).digest('base64url') } : {}),
      ...changes,
    })
      .setProtectedHeader({ typ: 'dpop+jwt', alg, jwk, ...headers })
      .sign(privateKey);
  };
  return { thumbprint, proof, jwk };
}
export async function dpopContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'dpop-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const issuer = baseUrl + '/realms/' + realm,
      root = issuer + '/protocol/openid-connect/',
      token = root + 'token',
      userinfo = root + 'userinfo';
    const client_id = 'portal',
      redirect_uri = 'https://app.example.org/callback';
    const ref = await admin.clients.create({
      clientId: client_id,
      publicClient: true,
      directAccessGrantsEnabled: true,
      redirectUris: [redirect_uri],
      attributes: { 'dpop.bound.access.tokens': 'true' },
    });
    const config = await oidc.discovery(
      new URL(issuer),
      client_id,
      { token_endpoint_auth_method: 'none' },
      oidc.None(),
      { execute: [oidc.allowInsecureRequests] },
    );
    const metadata = config.serverMetadata();
    assert.ok(metadata.dpop_signing_alg_values_supported.includes('ES256'));
    const form = {
      client_id,
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid email',
    };
    const key = await signer(),
      other = await signer();
    const send = (data, proof) => post(token, data, proof ? { DPoP: proof } : {});
    const check = async (res, status, error, description) => {
      const result = await res.json();
      assert.equal(res.status, status);
      assert.equal(result.error, error);
      if (description) assert.equal(result.error_description, description);
    };
    await check(await send(form), 400, 'invalid_request', 'DPoP proof is missing');
    const proof = await key.proof(token);
    const issued = await send(form, proof);
    assert.equal(issued.status, 200);
    const grant = await issued.json();
    const access = decodeJwt(grant.access_token),
      refresh = decodeJwt(grant.refresh_token);
    assert.equal(grant.token_type, 'DPoP');
    assert.equal(access.typ, 'DPoP');
    assert.equal(access.cnf['kc-jkt-type'], 'DPoP');
    assert.equal(refresh.cnf['kc-jkt-type'], 'DPoP');
    assert.equal(access.cnf.jkt, key.thumbprint);
    assert.equal(refresh.cnf.jkt, key.thumbprint);
    assert.equal(decodeJwt(grant.id_token).cnf, undefined);
    await check(await send(form, proof), 400, 'invalid_request', 'DPoP proof has already been used');
    for (const [changes, reason] of [
      [{ htm: 'GET' }, 'DPoP HTTP method mismatch'],
      [{ htu: root + 'other' }, 'DPoP HTTP URL mismatch'],
      [{ iat: Math.floor(Date.now() / 1000) - 120 }, 'DPoP proof is not active'],
    ]) {
      await check(
        await send(form, await key.proof(token, 'POST', undefined, changes)),
        400,
        'invalid_request',
        reason,
      );
    }
    const get = (proof) =>
      fetch(userinfo, { headers: { authorization: 'DPoP ' + grant.access_token, DPoP: proof } });
    const read = await key.proof(userinfo, 'GET', grant.access_token);
    assert.equal((await (await get(read)).json()).sub, alice.id);
    assert.equal((await get(read)).status, 401);
    assert.equal((await get(await other.proof(userinfo, 'GET', grant.access_token))).status, 401);
    assert.equal(
      (await fetch(userinfo, { headers: { authorization: 'Bearer ' + grant.access_token } })).status,
      401,
    );
    const renew = { client_id, grant_type: 'refresh_token', refresh_token: grant.refresh_token };
    await check(
      await send(renew, await other.proof(token)),
      400,
      'invalid_grant',
      "DPoP confirmation doesn't match DPoP proof",
    );
    const renewed = await send(renew, await key.proof(token));
    assert.equal(renewed.status, 200);
    assert.equal(decodeJwt((await renewed.json()).access_token).cnf.jkt, key.thumbprint);
    const DPoP = oidc.getDPoPHandle(config, await oidc.randomDPoPKeyPair());
    const result = await oidc.genericGrantRequest(
      config,
      'password',
      { username: 'alice', password: alice.password, scope: 'openid email' },
      { DPoP },
    );
    assert.equal(result.token_type, 'dpop');
    assert.equal(
      (await oidc.fetchUserInfo(config, result.access_token, alice.id, { DPoP })).email,
      'alice@example.org',
    );
    const refreshed = await oidc.refreshTokenGrant(config, result.refresh_token, undefined, { DPoP });
    assert.equal(decodeJwt(refreshed.access_token).cnf.jkt, await DPoP.calculateThumbprint());
    await admin.clients.update(ref, { attributes: { 'dpop.bound.access.tokens': 'false' } });
    const optional = await send(form);
    assert.equal((await optional.json()).token_type, 'Bearer');
    const optionalProof = await send(form, await key.proof(token));
    const optionalPair = await optionalProof.json();
    assert.equal(optionalPair.token_type, 'DPoP');
    await check(
      await send({ ...renew, refresh_token: optionalPair.refresh_token }),
      400,
      'invalid_grant',
      'DPoP proof is missing',
    );
    const pushed = metadata.pushed_authorization_request_endpoint;
    const conflicting = await post(
      pushed,
      {
        client_id,
        redirect_uri,
        response_type: 'code',
        scope: 'openid',
        code_challenge_method: 'S256',
        code_challenge: await oidc.calculatePKCECodeChallenge(oidc.randomPKCECodeVerifier()),
        dpop_jkt: other.thumbprint,
      },
      { DPoP: await key.proof(pushed) },
    );
    await check(
      conflicting,
      400,
      'invalid_request',
      'DPoP Proof public key thumbprint does not match dpop_jkt.',
    );
    const confidential = 'service',
      secret = randomUUID();
    await admin.clients.create({
      clientId: confidential,
      secret,
      directAccessGrantsEnabled: true,
      serviceAccountsEnabled: true,
      protocolMappers: [
        {
          name: 'self',
          protocol: 'openid-connect',
          protocolMapper: 'oidc-audience-mapper',
          config: { 'included.client.audience': confidential, 'access.token.claim': 'true' },
        },
      ],
    });
    const auth = { client_id: confidential, client_secret: secret };
    const machine = await send({ ...auth, grant_type: 'client_credentials' }, await key.proof(token));
    assert.equal(decodeJwt((await machine.json()).access_token).cnf.jkt, key.thumbprint);
    const service = await send({ ...form, ...auth }, await key.proof(token));
    const pair = await service.json();
    assert.equal(decodeJwt(pair.access_token).cnf.jkt, key.thumbprint);
    assert.equal(decodeJwt(pair.refresh_token).cnf, undefined);
    const introspect = await post(root + 'token/introspect', { ...auth, token: pair.access_token });
    const info = await introspect.json();
    assert.equal(info.token_type, 'DPoP');
    assert.equal(info.typ, 'DPoP');
    assert.equal(info.active, true);
    assert.equal(info.cnf.jkt, key.thumbprint);
    const rotate = await send(
      { ...auth, grant_type: 'refresh_token', refresh_token: pair.refresh_token },
      await other.proof(token),
    );
    assert.equal(decodeJwt((await rotate.json()).access_token).cnf.jkt, other.thumbprint);
    assert.equal((await post(root + 'revoke', { ...auth, token: pair.access_token })).status, 200);
    const initial = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 300 });
    const registration = await registrationRequest('POST', metadata.registration_endpoint, initial.token, {
      redirect_uris: [redirect_uri],
      token_endpoint_auth_method: 'none',
      dpop_bound_access_tokens: true,
    });
    assert.equal(registration.status, 201);
    assert.equal(registration.data.dpop_bound_access_tokens, true);
    const enforce = profile('Sender', {
      executor: 'dpop-bind-enforcer',
      configuration: { 'auto-configure': true, 'enforce-authorization-code-binding-to-dpop': true },
    });
    await admin.clientPolicies.createProfiles({ profiles: [enforce] });
    await admin.clientPolicies.updatePolicy({ policies: [policy('Proofs', [enforce.name])] });
    const auto = await admin.clients.create({
      clientId: 'auto',
      publicClient: true,
      redirectUris: [redirect_uri],
    });
    assert.equal((await admin.clients.findOne(auto)).attributes['dpop.bound.access.tokens'], 'true');
    const params = {
      client_id: 'auto',
      response_type: 'code',
      scope: 'openid',
      redirect_uri,
      code_challenge_method: 'S256',
      code_challenge: await oidc.calculatePKCECodeChallenge(oidc.randomPKCECodeVerifier()),
    };
    const authUrl = metadata.authorization_endpoint + '?' + new URLSearchParams(params);
    const required = await fetch(authUrl, { redirect: 'manual' });
    assert.equal(required.status, 302);
    assert.equal(new URL(required.headers.get('location')).searchParams.get('error'), 'invalid_request');
    const partial = profile('Refresh only', {
      executor: 'dpop-bind-enforcer',
      configuration: { 'allow-only-refresh-token-binding': true },
    });
    await admin.clientPolicies.createProfiles({ profiles: [enforce, partial] });
    await admin.clientPolicies.updatePolicy({ policies: [policy('Proofs', [partial.name])] });
    const codeGrant = async (sender) => {
      const code_verifier = oidc.randomPKCECodeVerifier();
      const page = await fetch(
        metadata.authorization_endpoint +
          '?' +
          new URLSearchParams({
            ...params,
            client_id,
            code_challenge: await oidc.calculatePKCECodeChallenge(code_verifier),
          }),
        { redirect: 'manual' },
      );
      const result = await submit(page, { username: 'alice', password: alice.password });
      const code = new URL(result.headers.get('location')).searchParams.get('code');
      assert.ok(code);
      return send(
        { client_id, redirect_uri, code, code_verifier, grant_type: 'authorization_code' },
        sender ? await sender.proof(token) : undefined,
      );
    };
    await check(await codeGrant(), 400, 'invalid_grant', 'DPoP proof is missing');
    const limited = await codeGrant(key);
    assert.equal(limited.status, 200);
    const limitedPair = await limited.json();
    assert.equal(limitedPair.token_type, 'Bearer');
    assert.equal(decodeJwt(limitedPair.access_token).cnf, undefined);
    assert.equal(decodeJwt(limitedPair.refresh_token).cnf.jkt, key.thumbprint);
    const renewal = { ...renew, refresh_token: limitedPair.refresh_token };
    await check(await send(renewal), 400, 'invalid_dpop_proof', 'DPoP proof is missing');
    const again = await send(renewal, await key.proof(token));
    assert.equal(again.status, 200);
    const next = await again.json();
    assert.equal(next.token_type, 'Bearer');
    assert.equal(decodeJwt(next.access_token).cnf, undefined);
    assert.equal(decodeJwt(next.refresh_token).cnf.jkt, key.thumbprint);
    const withProof = await fetch(userinfo, {
      headers: {
        authorization: 'Bearer ' + next.access_token,
        DPoP: await key.proof(userinfo, 'GET', next.access_token),
      },
    });
    assert.equal(withProof.status, 200);
    const revoke = root + 'revoke';
    const revokeRequest = { client_id, token: next.refresh_token };
    await check(await post(revoke, revokeRequest), 400, 'invalid_dpop_proof');
    await check(await post(revoke, revokeRequest, { DPoP: await other.proof(revoke) }), 400, 'invalid_token');
    assert.equal((await post(revoke, revokeRequest, { DPoP: await key.proof(revoke) })).status, 200);
    return 'DPoP proof binding, refresh, UserInfo, service credentials, registration and client policy passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function competingProofs(storage, bootstrapAdmin) {
  const first = await fixture(null, { storage, bootstrapAdmin });
  let second;
  try {
    const { admin, baseUrl } = first;
    second = await fixture(null, { storage, bootstrapAdmin: first.bootstrapAdmin, hostname: baseUrl });
    const realm = 'proof-' + randomUUID(),
      path = '/realms/' + realm + '/protocol/openid-connect/token';
    await tenant(admin, realm);
    const client_id = 'reports',
      client_secret = randomUUID();
    await admin.clients.create({
      clientId: client_id,
      secret: client_secret,
      serviceAccountsEnabled: true,
      attributes: { 'dpop.bound.access.tokens': 'true' },
    });
    const key = await signer();
    const proof = await key.proof(baseUrl + path);
    const send = (base, value) =>
      post(base + path, { client_id, client_secret, grant_type: 'client_credentials' }, { DPoP: value });
    assert.equal((await send(second.baseUrl, await key.proof(baseUrl + path))).status, 200);
    const requests = await Promise.all(
      Array.from({ length: 8 }, (_, i) => send(i % 2 ? baseUrl : second.baseUrl, proof)),
    );
    assert.deepEqual(requests.map((r) => r.status).sort(), [200, 400, 400, 400, 400, 400, 400, 400]);
    for (const r of requests)
      if (!r.ok) assert.equal((await r.json()).error_description, 'DPoP proof has already been used');
    await admin.realms.update({ realm }, { attributes: { 'dpop.nonce.required': 'true' } });
    const challenge = await send(baseUrl, await key.proof(baseUrl + path));
    assert.equal(challenge.status, 400);
    assert.equal((await challenge.json()).error, 'use_dpop_nonce');
    const nonce = challenge.headers.get('DPoP-Nonce');
    assert.ok(nonce);
    const sign = () => key.proof(baseUrl + path, 'POST', undefined, { nonce });
    assert.equal((await send(second.baseUrl, await sign())).status, 200);
    const shared = await sign();
    const retries = await Promise.all([send(baseUrl, shared), send(second.baseUrl, shared)]);
    assert.deepEqual(retries.map((r) => r.status).sort(), [200, 400]);
    assert.equal(
      (await retries.find((r) => !r.ok).json()).error_description,
      'DPoP proof has already been used',
    );
    await admin.realms.del({ realm });
    return 'Two server instances shared a nonce and accepted each DPoP proof exactly once';
  } finally {
    await second?.server.close();
    await first.server.close();
  }
}
