import assert from 'node:assert/strict';
import * as oidc from 'openid-client';
import { decodeJwt } from 'jose';
import { logoutFixture } from './logout-browser-fixture.mjs';
import { post } from '../test/fixture.mjs';
import { signer } from '../test/dpop-contract.mjs';

const requireNonce = process.argv.includes('--nonce');
if (requireNonce && process.env.REFERENCE_URL) throw Error('Use the local server for the nonce extension');
await logoutFixture(async ({ admin, realm, browser, root, redirect_uri, password, id }) => {
  if (requireNonce) await admin.realms.update({ realm }, { attributes: { 'dpop.nonce.required': 'true' } });
  const client_id = 'portal',
    issuer = root.split('/protocol/')[0];
  await admin.clients.create({
    clientId: client_id,
    publicClient: true,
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
  const DPoP = oidc.getDPoPHandle(config, await oidc.randomDPoPKeyPair());
  const jkt = await DPoP.calculateThumbprint();
  const page = await browser.newPage();
  page.setDefaultTimeout(12000);
  const other = await signer();
  for (const pushed of [false, true]) {
    for (const match of [true, false]) {
      const pkceCodeVerifier = oidc.randomPKCECodeVerifier(),
        expectedState = oidc.randomState(),
        expectedNonce = oidc.randomNonce();
      const params = {
        scope: 'openid email',
        redirect_uri,
        state: expectedState,
        nonce: expectedNonce,
        code_challenge_method: 'S256',
        code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
      };
      const start = pushed
        ? await oidc.buildAuthorizationUrlWithPAR(config, params, { DPoP })
        : oidc.buildAuthorizationUrl(config, { ...params, dpop_jkt: jkt });
      await page.goto(start.href);
      if (!pushed && match) {
        await page.locator('#username').fill('alice');
        await page.locator('#password').fill(password);
        await page.locator('#kc-login').click();
      }
      await page.waitForURL(redirect_uri + '*');
      const callback = new URL(page.url());
      assert.equal(callback.searchParams.get('state'), expectedState);
      assert.ok(callback.searchParams.get('code'));
      if (!match) {
        const redeem = async (nonce) =>
          post(
            root + 'token',
            {
              grant_type: 'authorization_code',
              client_id,
              redirect_uri,
              code: callback.searchParams.get('code'),
              code_verifier: pkceCodeVerifier,
            },
            { DPoP: await other.proof(root + 'token', 'POST', undefined, { nonce }) },
          );
        let response = await redeem();
        if (requireNonce) {
          assert.equal(response.status, 400);
          assert.equal((await response.json()).error, 'use_dpop_nonce');
          const nonce = response.headers.get('DPoP-Nonce');
          assert.ok(nonce);
          response = await redeem(nonce);
        }
        assert.equal(response.status, 400);
        const error = await response.json();
        assert.equal(error.error, 'invalid_request');
        assert.equal(error.error_description, 'DPoP Proof public key thumbprint does not match dpop_jkt');
        continue;
      }
      const grant = await oidc.authorizationCodeGrant(
        config,
        callback,
        { expectedState, expectedNonce, pkceCodeVerifier },
        undefined,
        { DPoP },
      );
      assert.equal(grant.claims().sub, id);
      assert.equal(decodeJwt(grant.access_token).cnf.jkt, jkt);
      const next = await oidc.refreshTokenGrant(config, grant.refresh_token, undefined, { DPoP });
      assert.equal(decodeJwt(next.refresh_token).cnf.jkt, jkt);
      assert.equal((await oidc.fetchUserInfo(config, next.access_token, id, { DPoP })).sub, id);
    }
    console.log(
      'DPoP code binding, refresh, UserInfo and mismatched key rejection passed with ' +
        (pushed ? 'PAR' : 'direct authorization'),
    );
  }
});
