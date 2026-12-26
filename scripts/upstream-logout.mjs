import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { brokerLogoutFixture } from './broker-logout-fixture.mjs';

const notifications = [];
async function receive(req, res) {
  if (req.method === 'GET') return res.end('Done');
  let body = '';
  for await (const chunk of req) body += chunk;
  const token = new URLSearchParams(body).get('logout_token');
  notifications.push({ path: req.url, sid: decodeJwt(token).sid });
  res.writeHead(204).end();
}

await brokerLogoutFixture(
  async ({
    admin,
    root,
    provider,
    source,
    callback,
    open,
    remoteSessions,
    visit,
    exchange,
    logout,
    redirect_uri,
  }) => {
    const { alias } = provider;
    const endpoint = source + '/protocol/openid-connect/logout';
    const configure = async (options) =>
      admin.identityProviders.update(
        { alias },
        { ...provider, config: { ...provider.config, logoutUrl: endpoint, ...options } },
      );
    const active = async (grant) =>
      (await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + grant.access_token } })).status;
    async function run({ hint = true, client = false, back = false, confirm = false } = {}) {
      const { page, result, sid } = await open();
      await visit(page, {}, 'two');
      const sibling = await exchange(page, 'two');
      const state = randomUUID();
      const visits = [],
        returns = [];
      page.on('request', (request) => {
        const url = new URL(request.url());
        if (url.origin + url.pathname === endpoint) visits.push(url.searchParams);
        if (url.origin + url.pathname === callback) returns.push(url);
      });
      notifications.length = 0;
      await logout(page, {
        client_id: 'two',
        ...(confirm ? {} : { id_token_hint: sibling.id_token }),
        post_logout_redirect_uri: redirect_uri,
        state,
        initiating_idp: alias,
      });
      if (confirm) await page.locator('#kc-logout').click();
      if (!hint) await page.locator('#kc-logout').click();
      await page.waitForURL(redirect_uri + '?state=' + state);
      assert.equal(visits.length, back ? 0 : 1);
      assert.equal(returns.length, back ? 0 : 1);
      if (!back) {
        const q = visits[0];
        assert.equal(q.get('post_logout_redirect_uri'), callback);
        assert.equal(q.has('id_token_hint'), hint);
        if (hint) assert.ok(decodeJwt(q.get('id_token_hint')).sid === sid);
        assert.equal(q.get('client_id'), client ? 'bridge' : null);
        assert.ok(
          q.get('state') &&
            q.get('state') !== state &&
            returns[0].searchParams.get('state') === q.get('state'),
        );
        assert.equal((await page.goto(returns[0].href)).status(), 400);
      }
      assert.equal(await active(result), 401);
      assert.equal(await active(sibling), 401);
      assert.ok(!(await remoteSessions()).includes(sid));
      assert.deepEqual(
        notifications
          .filter((m) => m.sid === result.session_state)
          .map((m) => m.path)
          .sort(),
        ['/one', '/two'],
      );
      await page.close();
    }
    await run();
    console.log('Upstream logout with a verified ID hint and separate return state passed');
    await configure({ sendClientIdOnLogout: 'true', sendIdTokenOnLogout: 'false' });
    await run({ client: true, hint: false, confirm: true });
    console.log('Client ID and browser confirmation at both realms passed');
    await configure({ backchannelSupported: 'true' });
    await run({ back: true });
    console.log('Server-side provider logout passed');
  },
  receive,
);
