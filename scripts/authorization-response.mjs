import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { exportJWK, generateKeyPair } from 'jose';
import * as oidc from 'openid-client';
import { recipient, unpack } from '../test/authorization-response-contract.mjs';
import { logoutFixture } from './logout-browser-fixture.mjs';

const received = [];
async function receive(req, res) {
  if (req.url === '/finish' && req.method === 'POST') {
    let body = '';
    for await (const part of req) body += part;
    received.push(new URLSearchParams(body));
  }
  res.end('Complete');
}
await logoutFixture(async ({ id, password, admin, browser, root, redirect_uri }) => {
  const client_id = 'reports',
    kid = randomUUID(),
    key = await recipient();
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const keys = [...key.jwks.keys, { ...(await exportJWK(publicKey)), alg: 'ES256', use: 'sig', kid }];
  await admin.clients.create({
    clientId: client_id,
    publicClient: true,
    redirectUris: [redirect_uri],
    attributes: {
      ...key.attributes,
      'jwks.string': JSON.stringify({ keys }),
      'authorization.signed.response.alg': 'PS256',
      'request.object.signature.alg': 'ES256',
      'request.object.required': 'request or request_uri',
      'pkce.code.challenge.method': 'S256',
    },
  });
  const config = await oidc.discovery(
    new URL(root.split('/protocol/')[0]),
    client_id,
    { token_endpoint_auth_method: 'none', authorization_signed_response_alg: 'PS256' },
    oidc.None(),
    { execute: [oidc.allowInsecureRequests] },
  );
  const verifier = new oidc.Configuration(
    config.serverMetadata(),
    client_id,
    { token_endpoint_auth_method: 'none', authorization_signed_response_alg: 'PS256' },
    oidc.None(),
  );
  oidc.allowInsecureRequests(verifier);
  oidc.useJwtResponseMode(verifier);
  oidc.enableDecryptingResponses(verifier, ['A256GCM'], { key: key.privateKey, kid: key.kid });
  const page = await browser.newPage();
  page.setDefaultTimeout(10000);
  for (const response_mode of ['form_post.jwt', 'fragment.jwt', 'query.jwt', 'jwt']) {
    const expectedState = oidc.randomState(),
      expectedNonce = oidc.randomNonce(),
      pkceCodeVerifier = oidc.randomPKCECodeVerifier();
    const { searchParams } = await oidc.buildAuthorizationUrlWithJAR(
      config,
      {
        redirect_uri,
        response_mode,
        scope: 'openid email',
        nonce: expectedNonce,
        state: expectedState,
        code_challenge_method: 'S256',
        code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
        ...(response_mode === 'form_post.jwt' ? { login_hint: 'alice' } : { prompt: 'none' }),
      },
      { key: privateKey, kid },
    );
    const start = await oidc.buildAuthorizationUrlWithPAR(config, searchParams);
    await page.goto(start.href);
    if (response_mode === 'form_post.jwt') {
      assert.equal(await page.locator('#username').inputValue(), 'alice');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
    }
    await page.waitForURL(redirect_uri + '*');
    const callback = new URL(page.url());
    let values, grantInput;
    if (response_mode === 'form_post.jwt') {
      assert.equal(callback.href, redirect_uri);
      assert.equal(received.length, 1);
      values = received.shift();
      grantInput = new Request(redirect_uri, { method: 'POST', body: values });
    } else if (response_mode === 'fragment.jwt') {
      assert.ok(!callback.search);
      values = new URLSearchParams(callback.hash.slice(1));
      grantInput = new URL(redirect_uri + '?' + values);
    } else {
      assert.ok(!callback.hash);
      values = callback.searchParams;
      grantInput = callback;
    }
    assert.deepEqual([...values.keys()], ['response']);
    const claims = await unpack(config.serverMetadata(), values.get('response'), client_id, 'PS256', key);
    assert.ok(claims.state === expectedState && claims.code);
    const grant = await oidc.authorizationCodeGrant(verifier, grantInput, {
      expectedNonce,
      expectedState,
      pkceCodeVerifier,
    });
    assert.ok(grant.claims().sub === id && grant.claims().sid === claims.session_state);
    assert.equal((await oidc.fetchUserInfo(config, grant.access_token, id)).email, 'alice@example.org');
    console.log(
      'Encrypted ' + response_mode + ' callback with signed pushed request, PKCE and UserInfo passed',
    );
  }
}, receive);
