import { requestedMappers } from '../test/requested-claims-contract.mjs';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { exportJWK, generateKeyPair } from 'jose';
import * as oidc from 'openid-client';
import { encryptRequest } from '../test/request-object-contract.mjs';
import { logoutFixture } from './logout-browser-fixture.mjs';

let document,
  reads = 0;
function receive(req, res) {
  if (req.url === '/object') {
    reads++;
    res.setHeader('content-type', 'application/oauth-authz-req+jwt');
    return res.end(document);
  }
  res.end('Complete');
}
await logoutFixture(async ({ admin, browser, root, origin, redirect_uri, id, password }) => {
  const client_id = 'reports',
    request_uri = origin + '/object',
    kid = randomUUID();
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const jwks = { keys: [{ ...(await exportJWK(publicKey)), kid, use: 'sig', alg: 'ES256' }] };
  await admin.clients.create({
    clientId: client_id,
    publicClient: true,
    defaultClientScopes: ['basic'],
    protocolMappers: requestedMappers(),
    redirectUris: [redirect_uri],
    attributes: {
      'use.jwks.string': 'true',
      'jwks.string': JSON.stringify(jwks),
      'request.uris': request_uri,
      'request.object.signature.alg': 'ES256',
      'request.object.required': 'request or request_uri',
      'pkce.code.challenge.method': 'S256',
    },
  });
  const config = await oidc.discovery(
    new URL(root.split('/protocol/')[0]),
    client_id,
    { token_endpoint_auth_method: 'none' },
    oidc.None(),
    { execute: [oidc.allowInsecureRequests] },
  );
  const page = await browser.newPage();
  page.setDefaultTimeout(10000);
  for (const method of ['hosted', 'inline', 'pushed']) {
    const expectedNonce = oidc.randomNonce(),
      expectedState = oidc.randomState(),
      pkceCodeVerifier = oidc.randomPKCECodeVerifier();
    const { searchParams } = await oidc.buildAuthorizationUrlWithJAR(
      config,
      {
        redirect_uri,
        scope: 'openid',
        claims: JSON.stringify({
          id_token: { 'request.label': { essential: true, value: method } },
          userinfo: { email: { essential: true } },
        }),
        state: expectedState,
        nonce: expectedNonce,
        code_challenge_method: 'S256',
        code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
        ...(method === 'hosted' ? { login_hint: 'alice' } : { prompt: 'none' }),
      },
      { key: privateKey, kid },
    );
    document = await encryptRequest(config.serverMetadata(), searchParams.get('request'));
    const url =
      method === 'pushed'
        ? await oidc.buildAuthorizationUrlWithPAR(config, { request: document })
        : oidc.buildAuthorizationUrl(config, method === 'hosted' ? { request_uri } : { request: document });
    await page.goto(url.href);
    if (method === 'hosted') {
      assert.equal(reads, 1);
      assert.equal(await page.locator('#username').inputValue(), 'alice');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
    }
    await page.waitForURL(redirect_uri + '?*');
    const grant = await oidc.authorizationCodeGrant(config, new URL(page.url()), {
      expectedState,
      expectedNonce,
      pkceCodeVerifier,
    });
    assert.ok(grant.claims().sub === id);
    assert.equal(grant.claims().request.label, method);
    assert.equal(grant.claims().email, undefined);
    assert.deepEqual(grant.app, { lifetime: 17 });
    assert.equal((await oidc.fetchUserInfo(config, grant.access_token, id)).email, 'alice@example.org');
    console.log('Encrypted ES256 request, PKCE, state, nonce and UserInfo passed via ' + method + ' request');
  }
  assert.equal(reads, 1);
}, receive);
