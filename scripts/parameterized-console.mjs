import { createServer } from 'node:http';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { photoClient } from '../test/consent-contract.mjs';
import { chromium } from 'playwright-core';
import { decodeJwt } from 'jose';
import { post, tenant } from '../test/fixture.mjs';

export async function parameterConsole(admin, { username, password }) {
  const realm = 'scope-' + randomUUID(),
    baseUrl = admin.baseUrl;
  const alice = await tenant(admin, realm);
  const callbackServer = createServer((_req, res) => res.end('OK'));
  let browser;
  try {
    await new Promise((resolve) => callbackServer.listen(0, '127.0.0.1', resolve));
    const redirect_uri = 'http://127.0.0.1:' + callbackServer.address().port + '/callback';
    browser = await chromium.launch({
      executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
      headless: true,
    });
    const { id, clientId, secret } = await photoClient(admin, redirect_uri);
    const { id: scopeId } = await admin.clientScopes.create({
      name: 'project',
      protocol: 'openid-connect',
      attributes: {
        'is.parameterized.scope': 'true',
        'parameterized.scope.type': 'string',
        'consent.screen.text': 'Read project {0}',
        'display.on.consent.screen': 'true',
        'include.in.token.scope': 'true',
      },
      protocolMappers: [
        {
          name: 'project',
          protocol: 'openid-connect',
          protocolMapper: 'oidc-parameterized-scope-mapper',
          config: { 'claim.name': 'project', 'jsonType.label': 'String', 'access.token.claim': 'true' },
        },
      ],
    });
    await admin.clients.addOptionalClientScope({ id, clientScopeId: scopeId });
    const oidc = baseUrl + '/realms/' + realm + '/protocol/openid-connect';
    const page = await browser.newPage();
    page.setDefaultTimeout(16000);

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
    const token = (fields) =>
      post(oidc + '/token', { client_id: clientId, client_secret: secret, ...fields });
    async function accept() {
      await page.locator('[name=accept]').click();
      const code = await callback();
      const response = await token({ grant_type: 'authorization_code', code, redirect_uri });
      assert.equal(response.status, 200);
      const result = await response.json();
      assert.ok(result.refresh_token);
      return result;
    }

    const body = page.locator('body');
    await request('openid project:blue');
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(alice.password);
    await page.locator('#kc-login').click();
    await page.locator('[name=accept]').waitFor();
    assert.match(await body.innerText(), /Read project blue/);
    const first = await accept();
    assert.deepEqual(decodeJwt(first.access_token).project, ['blue']);
    assert.deepEqual(await grants(), ['email', 'profile', 'project:blue', 'roles']);
    await request('openid project:blue', 'none');
    await callback();
    await request('openid project:red', 'none');
    await callback('interaction_required');
    await request('openid project:blue project:red');
    await page.locator('[name=accept]').waitFor();
    assert.match(await body.innerText(), /Read project red/);
    assert.doesNotMatch(await body.innerText(), /Read project blue/);
    const both = await accept();
    assert.deepEqual(decodeJwt(both.access_token).project.toSorted(), ['blue', 'red']);
    assert.deepEqual(await grants(), ['email', 'profile', 'project:blue', 'project:red', 'roles']);
    const refreshed = await token({ grant_type: 'refresh_token', refresh_token: first.refresh_token });
    assert.equal(refreshed.status, 200);
    assert.deepEqual(decodeJwt((await refreshed.json()).access_token).project, ['blue']);
    const login = await post(oidc + '/token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid',
    });
    const account = await fetch(baseUrl + '/realms/' + realm + '/account/applications/photo/consent', {
      headers: { authorization: 'Bearer ' + (await login.json()).access_token, accept: 'application/json' },
    });
    assert.equal(account.status, 200);
    const entries = (await account.json()).grantedScopes.filter((c) => c.id === scopeId);
    assert.deepEqual(entries.map((c) => c.displayText).sort(), ['Read project blue', 'Read project red']);
    await admin.users.revokeConsent({ id: alice.id, clientId });
    assert.equal(await grants(), undefined);
    const revoked = await token({ grant_type: 'refresh_token', refresh_token: both.refresh_token });
    assert.equal(revoked.status, 400);
    assert.equal((await revoked.json()).error, 'invalid_grant');
    const hashes = (await admin.serverInfo.find()).providers.hash;
    assert.equal(hashes.internal, true);
    assert.deepEqual(Object.keys(hashes.providers).sort(), ['SHA-256', 'SHA-384', 'SHA-512', 'SHAKE256']);
    for (const provider of Object.values(hashes.providers)) assert.equal(provider.order, 0);
    const settings = await browser.newPage();
    settings.setDefaultTimeout(45000);
    await settings.goto(baseUrl + '/admin/master/console/');
    await settings.locator('#username').fill(username);
    await settings.locator('#password').fill(password);
    await settings.locator('#kc-login').click();
    await settings.getByRole('link', { name: 'Client scopes', exact: true }).first().waitFor();
    const root = baseUrl + '/admin/master/console/#/' + realm + '/client-scopes/' + scopeId;
    await settings.goto(root + '/settings');
    await settings.reload();
    for (const text of [
      'Parameterized scope',
      'Parameterized scope settings',
      'Parameter type',
      'String',
      'Repeatable',
    ]) {
      await settings.getByText(text, { exact: true }).first().waitFor();
    }
    await settings.goto(root + '/mappers');
    const row = settings
      .getByRole('row')
      .filter({ has: settings.getByRole('link', { name: 'project', exact: true }) });
    await row.getByText('Parameterized Scope Parameter', { exact: true }).waitFor();
  } finally {
    callbackServer.close();
    await browser?.close();
    await admin.realms.del({ realm });
  }
}
