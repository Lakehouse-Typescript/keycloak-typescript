import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { photoClient } from '../test/consent-contract.mjs';
import { post } from '../test/fixture.mjs';

export async function checkConsent(admin, baseUrl, realm, alice, browser, redirect_uri) {
  const { id, clientId, secret } = await photoClient(admin, redirect_uri);
  const oidc = baseUrl + '/realms/' + realm + '/protocol/openid-connect';
  const page = await browser.newPage();
  page.setDefaultTimeout(20000);
  const grants = async () =>
    (await admin.users.listConsents({ id: alice.id }))
      .find((c) => c.clientId === clientId)
      ?.grantedClientScopes.sort();
  let state;
  async function request(scope = 'openid', prompt) {
    state = randomUUID();
    await page.goto(
      oidc +
        '/auth?' +
        new URLSearchParams({
          client_id: clientId,
          redirect_uri,
          scope,
          response_type: 'code',
          state,
          ...(prompt ? { prompt } : {}),
        }),
    );
  }
  async function callback(error = null) {
    await page.waitForURL(redirect_uri + '?*');
    const query = new URL(page.url()).searchParams;
    assert.equal(query.get('state'), state);
    assert.equal(query.get('error'), error);
    if (error) {
      assert.ok(!query.has('code'));
      return;
    }
    assert.ok(query.get('code'));
    return query.get('code');
  }
  const token = (fields) => post(oidc + '/token', { client_id: clientId, client_secret: secret, ...fields });
  async function accept() {
    await page.locator('[name=accept]').click();
    const code = await callback();
    const response = await token({ grant_type: 'authorization_code', code, redirect_uri });
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.ok(result.refresh_token);
    return result;
  }
  try {
    await request();
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(alice.password);
    await page.locator('#kc-login').click();
    await page.locator('[name=accept]').waitFor();
    const body = page.locator('body');
    const initial = await body.innerText();
    assert.match(initial, /Photo Album/);
    assert.match(initial, /Email address/);
    assert.doesNotMatch(initial, /Read photos/);
    assert.equal(await grants(), undefined);
    await accept();
    assert.deepEqual(await grants(), ['email', 'profile', 'roles']);
    await request('openid', 'none');
    await callback();
    await request('openid gallery', 'none');
    await callback('interaction_required');
    await request('openid gallery');
    await page.locator('[name=accept]').waitFor();
    const extra = await body.innerText();
    assert.match(extra, /Read photos/);
    assert.doesNotMatch(extra, /Email address/);
    const { refresh_token, scope } = await accept();
    assert.ok(scope.split(' ').includes('gallery'));
    const accepted = ['email', 'gallery', 'profile', 'roles'];
    assert.deepEqual(await grants(), accepted);
    await request('openid', 'consent');
    await page.locator('[name=cancel]').click();
    await callback('access_denied');
    assert.deepEqual(await grants(), accepted);
    await admin.users.revokeConsent({ id: alice.id, clientId });
    assert.equal(await grants(), undefined);
    const revoked = await token({ grant_type: 'refresh_token', refresh_token });
    assert.equal(revoked.status, 400);
    assert.equal((await revoked.json()).error, 'invalid_grant');
    console.log('Browser approval, silent consent checks, incremental grants, denial and revocation passed');
    await page.context().clearCookies();
    await request('openid offline_access');
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(alice.password);
    await page.locator('#kc-login').click();
    await page.locator('[name=accept]').waitFor();
    assert.match(await body.innerText(), /Offline Access/);
    const offline = await accept();
    assert.ok(offline.scope.split(' ').includes('offline_access'));
    assert.deepEqual(await grants(), ['email', 'offline_access', 'profile', 'roles']);
    const record = (await admin.users.listConsents({ id: alice.id })).find((r) => r.clientId === clientId);
    assert.deepEqual(record.additionalGrants, [{ key: 'Offline Token', client: id }]);
    const endState = randomUUID();
    await page.goto(
      oidc +
        '/logout?' +
        new URLSearchParams({
          id_token_hint: offline.id_token,
          post_logout_redirect_uri: redirect_uri,
          state: endState,
        }),
    );
    await page.waitForURL(redirect_uri + '?*');
    assert.equal(new URL(page.url()).searchParams.get('state'), endState);
    await request('openid', 'none');
    await callback('login_required');
    const renewal = await token({ grant_type: 'refresh_token', refresh_token: offline.refresh_token });
    assert.equal(renewal.status, 200);
    const fresh = await renewal.json();
    assert.equal(fresh.session_state, offline.session_state);
    await admin.users.revokeConsent({ id: alice.id, clientId });
    assert.equal(
      (await token({ grant_type: 'refresh_token', refresh_token: fresh.refresh_token })).status,
      400,
    );
    console.log('Offline permission, end-session redirect, renewal after logout and revocation passed');
  } finally {
    await page.close();
  }
}
