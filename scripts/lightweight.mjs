import assert from 'node:assert/strict';
import * as oidc from 'openid-client';
import { createRemoteJWKSet, decodeJwt, jwtVerify } from 'jose';
import { logoutFixture } from './logout-browser-fixture.mjs';
import { light, allowInfo, supportJwt } from '../test/lightweight-contract.mjs';
import { post } from '../test/fixture.mjs';
import { audienceMapper } from '../test/exchange.mjs';

await logoutFixture(async ({ admin, root, browser, redirect_uri, password, id, client_secret }) => {
  const issuer = root.split('/protocol/')[0],
    client_id = 'portal',
    api = 'reports-api';
  const apiRef = await admin.clients.create({
    clientId: api,
    secret: client_secret,
    attributes: { [supportJwt]: 'true' },
  });
  const attrs = { [light]: 'true', 'dpop.bound.access.tokens': 'true' };
  const portal = await admin.clients.create({
    clientId: client_id,
    publicClient: true,
    redirectUris: [redirect_uri],
    attributes: attrs,
    protocolMappers: [audienceMapper(api)],
  });
  const config = await oidc.discovery(
    new URL(issuer),
    client_id,
    { token_endpoint_auth_method: 'none' },
    oidc.None(),
    { execute: [oidc.allowInsecureRequests] },
  );
  const DPoP = oidc.getDPoPHandle(config, await oidc.randomDPoPKeyPair());
  const pkceCodeVerifier = oidc.randomPKCECodeVerifier(),
    expectedState = oidc.randomState(),
    expectedNonce = oidc.randomNonce();
  const start = await oidc.buildAuthorizationUrlWithPAR(
    config,
    {
      scope: 'openid email profile',
      redirect_uri,
      state: expectedState,
      nonce: expectedNonce,
      code_challenge_method: 'S256',
      code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
    },
    { DPoP },
  );
  const page = await browser.newPage();
  page.setDefaultTimeout(12000);
  await page.goto(start.href);
  await page.locator('#username').fill('alice');
  await page.locator('#password').fill(password);
  await page.locator('#kc-login').click();
  await page.waitForURL(redirect_uri + '*');
  const grant = await oidc.authorizationCodeGrant(
    config,
    new URL(page.url()),
    { pkceCodeVerifier, expectedState, expectedNonce },
    undefined,
    { DPoP },
  );
  assert.equal(grant.claims().sub, id);
  const issued = decodeJwt(grant.access_token);
  assert.equal(issued.sub, undefined);
  assert.equal(issued.email, undefined);
  assert.equal(issued.cnf.jkt, await DPoP.calculateThumbprint());
  const check = async (access) =>
    (
      await post(
        root + 'token/introspect',
        { client_id: api, client_secret, token: access },
        { accept: 'application/jwt' },
      )
    ).json();
  const result = await check(grant.access_token);
  assert.equal(result.active, true);
  const { payload } = await jwtVerify(result.jwt, createRemoteJWKSet(new URL(root + 'certs')), {
    issuer,
    audience: api,
    algorithms: ['RS256'],
  });
  assert.equal(payload.jti, issued.jti);
  assert.equal(payload.sub, id);
  assert.deepEqual(payload.cnf, issued.cnf);
  assert.equal(payload.email, 'alice@example.org');
  await assert.rejects(
    oidc.fetchUserInfo(config, grant.access_token, id, { DPoP }),
    (e) => e.response?.status === 401,
  );
  await admin.clients.update(portal, { attributes: { ...attrs, [allowInfo]: 'true' } });
  const updated = await oidc.refreshTokenGrant(config, grant.refresh_token, undefined, { DPoP });
  assert.equal(decodeJwt(updated.access_token).sub, undefined);
  assert.equal(
    (await oidc.fetchUserInfo(config, updated.access_token, id, { DPoP })).email,
    'alice@example.org',
  );
  await admin.clients.update(apiRef, { attributes: { [supportJwt]: 'false' } });
  const plain = await check(updated.access_token);
  assert.equal(plain.active, true);
  assert.equal(plain.jwt, undefined);
  console.log('Chrome passed lightweight PKCE, PAR, DPoP, signed introspection, UserInfo opt-in and refresh');
});
