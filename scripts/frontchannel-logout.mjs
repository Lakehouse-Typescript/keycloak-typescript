import { strict as assert } from 'node:assert';
import { policy, profile } from '../test/client-policy-contract.mjs';
import { logoutFixture } from './logout-browser-fixture.mjs';

const notifications = [];
let held;
function receive(req, res) {
  const url = new URL(req.url, 'http://localhost');
  if (!url.pathname.startsWith('/notify/')) return res.end('Returned to application');
  notifications.push({
    method: req.method,
    path: url.pathname,
    params: url.searchParams,
    destination: req.headers['sec-fetch-dest'],
  });
  if (url.pathname === '/notify/one' && held) {
    held.response = res;
    held.ready();
    return;
  }
  res.end('Signed out');
}

await logoutFixture(
  async ({
    admin,
    browser,
    root,
    origin,
    client_secret,
    redirect_uri,
    visit,
    exchange,
    submit,
    cookies,
    sessions,
    logout,
  }) => {
    const issuer = root.split('/protocol/')[0];
    for (const clientId of ['one', 'two', 'three', 'unused']) {
      const front = clientId !== 'three';
      await admin.clients.create({
        clientId,
        name: clientId === 'one' ? 'Portal & reports' : clientId,
        secret: client_secret,
        redirectUris: [redirect_uri],
        frontchannelLogout: front,
        attributes: {
          'post.logout.redirect.uris': '+',
          'frontchannel.logout.url': origin + '/notify/' + clientId + '?source=app&v=2',
          'backchannel.logout.url': origin + '/notify/backend-' + clientId,
          ...(clientId === 'two' ? { 'frontchannel.logout.session.required': 'false' } : {}),
        },
      });
    }
    const page = await browser.newPage();
    await visit(page);
    const one = await submit(page);
    for (const name of ['one', 'two', 'three']) {
      await visit(page, {}, name);
      const other = await exchange(page, name);
      assert.ok(other.session_state === one.session_state);
    }
    const state = 'after /?&=ü';
    const url =
      root +
      'logout?' +
      new URLSearchParams({ id_token_hint: one.id_token, post_logout_redirect_uri: redirect_uri, state });
    const arrived = Promise.withResolvers();
    held = { ready: arrived.resolve };
    try {
      const result = await page.goto(url, { waitUntil: 'domcontentloaded' });
      assert.equal(result.status(), 200);
      await page.locator('#continue').waitFor();
      await Promise.race([
        arrived.promise,
        page.waitForTimeout(5000).then(() => {
          throw Error('Missing logout frame');
        }),
      ]);
      assert.ok(page.url().startsWith(root + 'logout'));
      assert.ok((await page.locator('body').innerText()).includes('Portal & reports'));
      assert.equal(await page.locator('iframe').count(), 2);
      assert.equal((await sessions()).length, 0);
      assert.equal((await cookies(page)).length, 0);
      assert.equal(
        new URL(await page.locator('#continue').getAttribute('href')).searchParams.get('state'),
        state,
      );
    } finally {
      held.response?.end('Done');
      held = undefined;
    }
    await page.waitForURL(redirect_uri + '*');
    assert.equal(new URL(page.url()).searchParams.get('state'), state);
    const paths = notifications.map((row) => row.method + ' ' + row.path).sort();
    assert.deepEqual(paths, ['GET /notify/one', 'GET /notify/two', 'POST /notify/backend-three']);
    const a = notifications.find((r) => r.path === '/notify/one'),
      b = notifications.find((r) => r.path === '/notify/two');
    assert.equal(a.destination, 'iframe');
    assert.equal(b.destination, 'iframe');
    assert.ok(a.params.get('sid') === one.session_state);
    assert.equal(a.params.get('iss'), issuer);
    assert.deepEqual([...a.params.keys()].sort(), ['iss', 'sid', 'source', 'v']);
    assert.deepEqual(
      [...b.params],
      [
        ['source', 'app'],
        ['v', '2'],
      ],
    );
    notifications.length = 0;
    await visit(page);
    await submit(page);
    await logout(page, { client_id: 'one' });
    assert.equal(notifications.length, 0);
    await page.locator('#kc-logout').click();
    await page.waitForLoadState('load');
    assert.equal(await page.locator('#continue').count(), 0);
    assert.ok((await page.locator('body').innerText()).includes('You are logging out from following apps'));
    assert.deepEqual(
      notifications.map((r) => r.path),
      ['/notify/one'],
    );
    notifications.length = 0;
    await visit(page);
    const detached = await submit(page);
    const detachedResult = await fetch(
      root +
        'logout?' +
        new URLSearchParams({ id_token_hint: detached.id_token, post_logout_redirect_uri: redirect_uri }),
      { redirect: 'manual' },
    );
    assert.equal(detachedResult.status, 302);
    assert.equal((await sessions()).length, 0);
    assert.equal(notifications.length, 0);
    await visit(page);
    const withStatus = await submit(page);
    await page.context().clearCookies({ name: 'KEYCLOAK_IDENTITY' });
    await logout(page, { id_token_hint: withStatus.id_token });
    assert.deepEqual(
      notifications.map((r) => r.path),
      ['/notify/one'],
    );
    notifications.length = 0;
    await visit(page);
    const guarded = await submit(page);
    await admin.clientPolicies.createProfiles({ profiles: [profile('Strict', 'secure-logout')] });
    await admin.clientPolicies.updatePolicy({ policies: [policy('Strict', ['Strict'])] });
    const denied = await logout(page, { id_token_hint: guarded.id_token });
    assert.equal(denied.status(), 400);
    assert.ok((await page.locator('body').innerText()).includes('invalid_registration'));
    assert.equal(notifications.length, 0);
    assert.equal((await sessions()).length, 1);
    await logout(page, { client_id: 'one' });
    await page.locator('#kc-logout').click();
    await page.waitForLoadState('load');
    assert.deepEqual(
      notifications.map((r) => r.path),
      ['/notify/one'],
    );
    assert.equal((await sessions()).length, 0);
    console.log('Front-channel notifications, mixed delivery, delayed frames, state and confirmation passed');
  },
  receive,
);
