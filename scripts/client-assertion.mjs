import assert from 'node:assert/strict';
import * as oidc from 'openid-client';
import { credential } from '../test/client-assertion-contract.mjs';
import { post } from '../test/fixture.mjs';
import { logoutFixture } from './logout-browser-fixture.mjs';

await logoutFixture(async ({ admin, browser, root, redirect_uri, id, password, sessions }) => {
  const issuer = root.split('/protocol/')[0];
  for (const shared of [false, true]) {
    const c = await credential(shared);
    const clientId = c.method;
    await admin.clients.create({
      clientId,
      clientAuthenticatorType: c.provider,
      secret: c.secret,
      redirectUris: [redirect_uri],
      attributes: {
        ...c.attributes,
        'require.pushed.authorization.requests': 'true',
        'pkce.code.challenge.method': 'S256',
      },
    });
    const config = await c.config(issuer, clientId);
    const expectedState = oidc.randomState(),
      expectedNonce = oidc.randomNonce(),
      pkceCodeVerifier = oidc.randomPKCECodeVerifier();
    const start = await oidc.buildAuthorizationUrlWithPAR(config, {
      scope: 'openid email',
      redirect_uri,
      state: expectedState,
      nonce: expectedNonce,
      code_challenge_method: 'S256',
      code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
    });
    const page = await browser.newPage();
    page.setDefaultTimeout(12000);
    await page.goto(start.href);
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    await page.waitForURL(redirect_uri + '*');
    const result = await oidc.authorizationCodeGrant(config, new URL(page.url()), {
      expectedState,
      expectedNonce,
      pkceCodeVerifier,
    });
    assert.equal(result.claims().sub, id);
    const refreshed = await oidc.refreshTokenGrant(config, result.refresh_token);
    assert.equal((await oidc.fetchUserInfo(config, refreshed.access_token, id)).email, 'alice@example.org');
    assert.equal((await sessions()).length, 1);
    const logout = await post(root + 'logout', {
      client_id: clientId,
      refresh_token: refreshed.refresh_token,
      ...(await c.assertion(issuer, clientId)),
    });
    assert.equal(logout.status, 204);
    assert.equal((await sessions()).length, 0);
    await page.close();
  }
  console.log(
    'JWT client authentication passed for pushed authorization, code exchange, refresh, UserInfo and logout',
  );
});
