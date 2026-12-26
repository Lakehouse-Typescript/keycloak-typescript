import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { masterAdmin } from './fixture.mjs';

export async function sessionFrameContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'frame-' + randomUUID();
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  try {
    const issuer = baseUrl + '/realms/' + realm;
    const root = issuer + '/protocol/openid-connect/';
    const path = 'login-status-iframe.html';
    const metadata = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
    assert.equal(metadata.check_session_iframe, root + path);
    const uma = await (await fetch(issuer + '/.well-known/uma2-configuration')).json();
    assert.equal(uma.check_session_iframe, undefined);
    for (const name of [path, '3p-cookies/step1.html', '3p-cookies/step2.html']) {
      const page = await fetch(root + name);
      assert.equal(page.status, 200);
      assert.match(page.headers.get('content-type'), /^text\/html/);
      assert.ok(page.headers.get('cache-control').includes('no-store'));
      assert.equal(page.headers.get('x-frame-options'), null);
      assert.doesNotMatch(page.headers.get('content-security-policy') ?? '', /frame-ancestors/);
      await page.text();
      assert.equal((await fetch(root + name + '?version=invalid-version')).status, 404);
    }
    const clientId = 'portal',
      origin = 'https://portal.example',
      rootUrl = 'https://dashboard.example';
    const options = {
      clientId,
      rootUrl,
      redirectUris: ['/callback', 'https://reports.example/return'],
      webOrigins: [origin, '+'],
    };
    const { id } = await admin.clients.create(options);
    const local = new URL(baseUrl).origin;
    async function check(client_id, origin, status, extra = {}) {
      const url = root + path + '/init?' + new URLSearchParams({ client_id, origin, ...extra });
      const response = await fetch(url);
      assert.equal(response.status, status);
      assert.equal(await response.text(), '');
    }
    await check(clientId, local, 204);
    await check(clientId, origin, 204, { session_state: 'ignored' });
    await check(clientId, 'https://reports.example', 204);
    await check(clientId, rootUrl, 204);
    await check(clientId, 'https://unlisted.example', 403);
    await check(clientId, origin + ':8080', 403);
    await check('missing', local, 403);
    await admin.clients.update({ id }, { ...options, enabled: false });
    await check(clientId, local, 403);
    await check(clientId, origin, 403);
    await admin.clients.update({ id }, { ...options, enabled: true, webOrigins: ['*'] });
    await check(clientId, 'https://unlisted.example', 204);
    await admin.clients.create({ clientId: 'saml-app', protocol: 'saml', webOrigins: [origin] });
    await check('saml-app', origin, 204);
    await admin.realms.update({ realm }, { enabled: false });
    await check(clientId, origin, 204);
    assert.equal((await fetch(root + path)).status, 200);
    return 'Browser session discovery, frame headers and client origin rules passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
