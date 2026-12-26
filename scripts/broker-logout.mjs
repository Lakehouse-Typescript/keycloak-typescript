import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { post } from '../test/fixture.mjs';
import { brokerLogoutFixture } from './broker-logout-fixture.mjs';

const upstream = [],
  downstream = [];
let delivery = 204;
async function receive(req, res) {
  if (req.method === 'GET') return res.end('Signed in');
  let body = '';
  for await (const chunk of req) body += chunk;
  const token = new URLSearchParams(body).get('logout_token');
  if (req.url === '/upstream') upstream.push(token);
  else downstream.push({ path: req.url, sid: decodeJwt(token).sid });
  res.writeHead(req.url === '/upstream' ? 204 : delivery).end();
}
await brokerLogoutFixture(
  async ({
    admin,
    sourceAdmin,
    realm,
    root,
    client_secret,
    visit,
    exchange,
    other,
    providerClient,
    ref,
    open,
  }) => {
    const endpoint = root + 'logout/backchannel-logout';
    const notify = async (sid) => {
      await sourceAdmin.realms.deleteSession({ realm: other, session: sid, isOffline: false });
      assert.equal(upstream.length, 1);
      return upstream.shift();
    };
    const apply = async (logout_token, status = 200) => {
      const res = await post(endpoint, { logout_token });
      assert.equal(res.status, status);
      assert.equal(await res.text(), '');
    };
    const info = async (grant) =>
      (await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + grant.access_token } })).status;
    const first = await open();
    await visit(first.page, {}, 'two');
    const sibling = await exchange(first.page, 'two');
    assert.ok(sibling.session_state === first.result.session_state);
    const second = await open();
    const signed = await notify(first.sid);
    assert.ok(decodeJwt(signed).sid === first.sid);
    await apply(signed);
    assert.equal(await info(first.result), 401);
    assert.equal(await info(sibling), 401);
    assert.equal(await info(second.result), 200);
    assert.deepEqual(downstream.map((m) => m.path).sort(), ['/one', '/two']);
    assert.ok(downstream.every((m) => m.sid === first.result.session_state));
    downstream.length = 0;
    await apply(signed);
    assert.equal(downstream.length, 0);
    console.log('Session-specific broker logout and linked client notifications passed');
    delivery = 503;
    await apply(await notify(second.sid), 504);
    assert.equal(await info(second.result), 401);
    delivery = 204;
    downstream.length = 0;
    sourceAdmin.setConfig({ realmName: other });
    await sourceAdmin.clients.update(ref, {
      ...providerClient,
      attributes: { ...providerClient.attributes, 'backchannel.logout.session.required': 'false' },
    });
    admin.setConfig({ realmName: realm });
    const localPassword = randomUUID();
    await admin.users.resetPassword({
      id: decodeJwt(first.result.access_token).sub,
      credential: { type: 'password', value: localPassword, temporary: false },
    });
    const local = await post(root + 'token', {
      client_id: 'one',
      client_secret,
      username: 'river',
      password: localPassword,
      grant_type: 'password',
      scope: 'openid',
    });
    assert.equal(local.status, 200);
    const native = await local.json();
    const third = await open(),
      fourth = await open();
    const all = await notify(third.sid);
    assert.equal(decodeJwt(all).sid, undefined);
    await apply(all);
    assert.equal(await info(third.result), 401);
    assert.equal(await info(fourth.result), 401);
    assert.equal(downstream.length, 2);
    assert.equal(await info(native), 200);
    console.log(
      'Subject-wide broker logout, local sign-in isolation and downstream failure reporting passed',
    );
    const offline = async (session) => {
      await visit(session.page, { scope: 'openid offline_access' }, 'two');
      const token = await exchange(session.page, 'two');
      assert.equal(decodeJwt(token.refresh_token).typ, 'Offline');
      return token;
    };
    const renew = (grant) =>
      post(root + 'token', {
        client_id: 'two',
        client_secret,
        grant_type: 'refresh_token',
        refresh_token: grant.refresh_token,
      });
    const kept = await open();
    const preserved = await offline(kept);
    await apply(await notify(kept.sid));
    const renewed = await renew(preserved);
    assert.equal(renewed.status, 200);
    const prior = await renewed.json();
    sourceAdmin.setConfig({ realmName: other });
    await sourceAdmin.clients.update(ref, {
      ...providerClient,
      attributes: { ...providerClient.attributes, 'backchannel.logout.revoke.offline.tokens': 'true' },
    });
    admin.setConfig({ realmName: realm });
    const removed = await open();
    const revoked = await offline(removed);
    const withRevoke = await notify(removed.sid);
    assert.ok(decodeJwt(withRevoke).sid === removed.sid);
    assert.equal(decodeJwt(withRevoke).events.revoke_offline_access, true);
    await apply(withRevoke);
    assert.equal((await renew(revoked)).status, 400);
    const retained = await renew(prior);
    assert.equal(retained.status, 200);
    const latest = await retained.json();
    sourceAdmin.setConfig({ realmName: other });
    await sourceAdmin.clients.update(ref, {
      ...providerClient,
      attributes: {
        ...providerClient.attributes,
        'backchannel.logout.session.required': 'false',
        'backchannel.logout.revoke.offline.tokens': 'true',
      },
    });
    admin.setConfig({ realmName: realm });
    const last = await open();
    await apply(await notify(last.sid));
    assert.equal((await renew(latest)).status, 400);
    assert.equal(await info(native), 200);
    console.log('Selective and subject-wide broker offline revocation passed');
  },
  receive,
);
