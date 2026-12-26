import { strict as assert } from 'node:assert';
import { decodeJwt } from 'jose';
import { post } from '../test/fixture.mjs';
import { brokerLogoutFixture } from './broker-logout-fixture.mjs';

const received = [];
async function receive(req, res) {
  if (req.method === 'GET') return res.end('Done');
  let body = '';
  for await (const chunk of req) body += chunk;
  const claims = decodeJwt(new URLSearchParams(body).get('logout_token'));
  received.push({ path: req.url, sid: claims.sid });
  res.writeHead(204).end();
}
await brokerLogoutFixture(
  async ({ admin, realm, root, provider, open, visit, exchange, remoteSessions, client_secret }) => {
    const configure = async (options) =>
      admin.identityProviders.update(
        { alias: provider.alias },
        {
          ...provider,
          config: { ...provider.config, backchannelSupported: 'true', ...options },
        },
      );
    const active = async (result) =>
      (await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + result.access_token } }))
        .status === 200;
    const verify = async (session, upstream, apps = ['/one']) => {
      const alive = (await remoteSessions()).includes(session.sid);
      assert.equal(alive, !upstream);
      assert.equal(
        received.filter((m) => m.path === '/upstream' && m.sid === session.sid).length,
        upstream ? 1 : 0,
      );
      assert.equal(await active(session.result), false);
      assert.deepEqual(
        received
          .filter((m) => m.sid === session.result.session_state && m.path !== '/upstream')
          .map((m) => m.path)
          .sort(),
        apps,
      );
      await session.page.close();
    };
    const end = async (result, client_id = 'one') => {
      const response = await post(root + 'logout', {
        client_id,
        client_secret,
        refresh_token: result.refresh_token,
      });
      assert.equal(response.status, 204);
    };
    const remove = async (session) =>
      admin.realms.deleteSession({ realm, session: session.result.session_state, isOffline: false });
    const connect = async (session) => {
      await visit(session.page, {}, 'two');
      return exchange(session.page, 'two');
    };
    const regular = await open();
    await remove(regular);
    await verify(regular, false);
    await configure({});
    const first = await open();
    const sibling = await connect(first);
    const other = await open();
    await remove(first);
    await verify(first, true, ['/one', '/two']);
    assert.equal(await active(sibling), false);
    assert.equal(await active(other.result), true);
    assert.ok((await remoteSessions()).includes(other.sid));
    console.log('Single session deletion, linked clients, independent sign-in and opt-in passed');
    const third = await open();
    await admin.users.logout({ id: decodeJwt(third.result.id_token).sub });
    await verify(other, true);
    await verify(third, true);
    console.log('Administrator logout of every sign-in for one user passed');
    const refresh = await open();
    await end(await connect(refresh), 'two');
    await verify(refresh, true, ['/one', '/two']);
    const hint = await open();
    const response = await post(root + 'logout', { id_token_hint: hint.result.id_token });
    assert.equal(response.status, 200);
    await verify(hint, true);
    console.log('Refresh-token and cookie-free ID-token logout passed');
    await configure({ sendIdTokenOnLogout: 'false', sendClientIdOnLogout: 'true' });
    const noHint = await open();
    await remove(noHint);
    await verify(noHint, false);
    await configure({});
    for (const method of ['refresh', 'admin']) {
      const offline = await open();
      await visit(offline.page, { scope: 'openid offline_access' }, 'two');
      const grant = await exchange(offline.page, 'two');
      assert.equal(decodeJwt(grant.refresh_token).typ, 'Offline');
      assert.ok(grant.session_state === offline.result.session_state);
      if (method === 'refresh') await end(grant, 'two');
      else await admin.realms.deleteSession({ realm, session: grant.session_state, isOffline: true });
      await verify(offline, true, ['/two']);
      assert.equal(await active(grant), false);
    }
    console.log('Offline refresh logout and offline session deletion passed');
    const current = await open(),
      target = await open();
    const account = async (suffix = '') =>
      fetch(root.split('/protocol/')[0] + '/account/sessions' + suffix, {
        method: 'DELETE',
        headers: { authorization: 'Bearer ' + current.result.access_token, accept: 'application/json' },
      });
    assert.equal((await account('/' + target.result.session_state)).status, 204);
    await verify(target, true);
    assert.equal((await account('/' + target.result.session_state)).status, 204);
    const extra = await open();
    assert.equal((await account()).status, 204);
    await verify(extra, true);
    assert.equal(await active(current.result), true);
    assert.equal((await account('?current=true')).status, 204);
    await verify(current, true);
    console.log('Account session deletion, other sessions and current session passed');
    const linked = await open();
    await visit(linked.page, { scope: 'openid offline_access' }, 'two');
    const offlineLinked = await exchange(linked.page, 'two');
    const clear = await fetch(root.split('/protocol/')[0] + '/account/sessions', {
      method: 'DELETE',
      headers: { authorization: 'Bearer ' + linked.result.access_token, accept: 'application/json' },
    });
    assert.equal(clear.status, 204);
    assert.equal(await active(offlineLinked), false);
    await verify(linked, true, ['/two']);
    console.log('Account logout of a linked offline session passed');
    const revoked = await open();
    assert.equal(
      (await post(root + 'revoke', { client_id: 'one', client_secret, token: revoked.result.refresh_token }))
        .status,
      200,
    );
    await verify(revoked, false, []);
    const all = await open();
    await admin.realms.logoutAll({ realm });
    await verify(all, false, []);
    console.log('Omitted ID hint, token revocation and realm-wide sign-out passed');
  },
  receive,
);
