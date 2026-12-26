import { requestedMappers } from '../test/requested-claims-contract.mjs';
import { strict as assert } from 'node:assert';
import { decodeJwt } from 'jose';
import { randomUUID } from 'node:crypto';
import * as oidc from 'openid-client';
import { logoutFixture } from './logout-browser-fixture.mjs';
import { post } from '../test/fixture.mjs';

const received = [];
async function receive(req, res) {
  if (req.url === '/finish' && req.method === 'POST') {
    let body = '';
    for await (const chunk of req) body += chunk;
    received.push(new URLSearchParams(body));
  }
  res.end('Done');
}
await logoutFixture(async ({ admin, browser, root, redirect_uri }) => {
  const password = randomUUID();
  const { id } = await admin.users.create({
    username: 'river',
    firstName: 'River',
    lastName: 'Dale',
    email: 'river@example.org',
    emailVerified: true,
    enabled: true,
    credentials: [{ type: 'password', value: password, temporary: false }],
  });
  const client_id = 'portal';
  await admin.clients.create({
    clientId: client_id,
    publicClient: true,
    defaultClientScopes: ['basic'],
    protocolMappers: requestedMappers(),
    redirectUris: [redirect_uri],
    attributes: { 'require.pushed.authorization.requests': 'true', 'pkce.code.challenge.method': 'S256' },
  });
  const config = await oidc.discovery(
    new URL(root.split('/protocol/')[0]),
    client_id,
    { token_endpoint_auth_method: 'none' },
    oidc.None(),
    { execute: [oidc.allowInsecureRequests] },
  );
  const create = async (extra = {}) => {
    const verifier = oidc.randomPKCECodeVerifier();
    const nonce = oidc.randomNonce(),
      state = 'state <&" ' + randomUUID();
    const url = await oidc.buildAuthorizationUrlWithPAR(config, {
      redirect_uri,
      scope: 'openid',
      login_hint: 'river',
      response_mode: 'form_post',
      state,
      nonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
      ...extra,
    });
    assert.deepEqual([...url.searchParams.keys()].sort(), ['client_id', 'request_uri']);
    return { url, state, nonce, verifier };
  };
  const page = await browser.newPage();
  page.setDefaultTimeout(9000);
  const first = await create({
    claims: JSON.stringify({
      id_token: { given_name: { essential: true }, 'request.label': { essential: true, value: 'first' } },
      userinfo: { email: { essential: true } },
    }),
  });
  await page.goto(first.url.href);
  assert.ok((await page.locator('#username').inputValue()) === 'river');
  await page.locator('#password').fill(password);
  await page.locator('#kc-login').click();
  await page.waitForURL(redirect_uri);
  assert.equal(received.length, 1);
  const callback = received.shift();
  assert.ok(callback.get('state') === first.state);
  assert.ok(callback.has('code'));
  const res = await post(root + 'token', {
    client_id,
    redirect_uri,
    grant_type: 'authorization_code',
    code: callback.get('code'),
    code_verifier: first.verifier,
  });
  assert.equal(res.status, 200);
  const grant = await res.json();
  const info = await oidc.fetchUserInfo(config, grant.access_token, id);
  assert.equal(info.email, 'river@example.org');
  const identity = decodeJwt(grant.id_token);
  assert.ok(identity.nonce === first.nonce);
  assert.equal(identity.given_name, 'River');
  assert.equal(identity.email, undefined);
  assert.equal(identity.request.label, 'first');
  assert.equal(info.given_name, undefined);
  assert.deepEqual(grant.app, { lifetime: 17 });
  assert.equal((await page.goto(first.url.href)).status(), 400);
  console.log('Public PKCE client, form POST callback, state, UserInfo and single-use authorization passed');
  const silent = await create({ prompt: 'none', response_type: 'none' });
  await page.goto(silent.url.href);
  await page.waitForURL(redirect_uri);
  const result = received.shift();
  assert.ok(result.get('state') === silent.state && !result.has('code') && !result.has('error'));
  assert.equal((await page.goto(silent.url.href)).status(), 400);
  const denied = await create({ prompt: 'none' });
  await page.context().clearCookies();
  await page.goto(denied.url.href);
  await page.waitForURL(redirect_uri);
  const error = received.shift();
  assert.ok(error.get('error') === 'login_required' && error.get('state') === denied.state);
  console.log('Silent authentication with response type none and form POST errors passed');
}, receive);
