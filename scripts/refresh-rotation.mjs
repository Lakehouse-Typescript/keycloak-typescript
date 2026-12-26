import assert from 'node:assert/strict';
import { decodeJwt } from 'jose';
import { logoutFixture } from './logout-browser-fixture.mjs';
import { post } from '../test/fixture.mjs';

await logoutFixture(
  async ({ admin, realm, browser, root, client_secret, redirect_uri, visit, submit, exchange, id }) => {
    await admin.realms.update({ realm }, { revokeRefreshToken: true, refreshTokenMaxReuse: 0 });
    for (const clientId of ['one', 'two'])
      await admin.clients.create({ clientId, secret: client_secret, redirectUris: [redirect_uri] });
    const page = await browser.newPage();
    await visit(page);
    const first = await submit(page);
    const silent = async (client) => {
      await visit(page, { prompt: 'none' }, client);
      return exchange(page, client);
    };
    const second = await silent('two'),
      tab = await silent('one');
    const sid = first.session_state;
    assert.equal(second.session_state, sid);
    assert.equal(tab.session_state, sid);
    const renew = async (source, client_id, status = 200) => {
      const r = await post(root + 'token', {
        client_id,
        client_secret,
        grant_type: 'refresh_token',
        refresh_token: source.refresh_token,
      });
      assert.equal(r.status, status);
      const result = await r.json();
      if (status === 200) {
        assert.equal(result.session_state, sid);
        assert.equal(decodeJwt(result.refresh_token).reuse_id, decodeJwt(source.refresh_token).reuse_id);
      } else assert.equal(result.error, 'invalid_grant');
      return result;
    };
    const family = await renew(first, 'one'),
      other = await renew(tab, 'one');
    assert.notEqual(decodeJwt(family.refresh_token).reuse_id, decodeJwt(other.refresh_token).reuse_id);
    await renew(first, 'one', 400);
    await renew(family, 'one', 400);
    await renew(other, 'one', 400);
    await renew(second, 'two');
    const sessions = await admin.users.listSessions({ id });
    assert.deepEqual(
      sessions.map((s) => Object.values(s.clients)),
      [['two']],
    );
    const fresh = await silent('one');
    assert.equal(fresh.session_state, sid);
    await renew(fresh, 'one');
    console.log('Chrome kept the other application signed in and silently reauthorized the detached client');
  },
);
