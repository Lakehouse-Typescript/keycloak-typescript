import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { post, tenant } from './fixture.mjs';
export const desktop =
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.58 Safari/537.36',
  firefox = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0',
  mobile =
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1';
export async function deviceActivityContract(admin) {
  const realm = 'activity-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const issuer = admin.baseUrl + '/realms/' + realm;
    await admin.realms.update(
      { realm },
      { ssoSessionIdleTimeout: 720, ssoSessionMaxLifespan: 1800, offlineSessionIdleTimeout: 5000 },
    );
    const client_id = 'photos';
    await admin.clients.create({
      clientId: client_id,
      publicClient: true,
      name: 'My photos',
      directAccessGrantsEnabled: true,
    });
    async function login(ua, scope = 'openid') {
      const r = await post(
        issuer + '/protocol/openid-connect/token',
        { username: 'alice', password: alice.password, client_id, grant_type: 'password', scope },
        { 'user-agent': ua },
      );
      assert.equal(r.status, 200);
      return await r.json();
    }
    const one = await login(desktop),
      two = await login(firefox),
      three = await login(mobile, 'openid offline_access'),
      four = await login('x'.repeat(513)),
      five = await login('node');
    const all = [one, two, three, four, five];
    async function get(path, grant = one) {
      const r = await fetch(issuer + '/account/sessions' + path, {
        headers: { accept: 'application/json', authorization: 'Bearer ' + grant.access_token },
      });
      assert.equal(r.status, 200);
      assert.match(r.headers.get('cache-control'), /no-cache/);
      return r.json();
    }
    const byGrant = (items, grant) => items.find((s) => s.id === grant.session_state);
    const check = (entry, index, current) => {
      assert.equal(entry.id, all[index].session_state);
      assert.equal(entry.ipAddress, '127.0.0.1');
      assert.ok(entry.started > 0 && entry.lastAccess >= entry.started);
      assert.equal(entry.expires - entry.started, index === 2 ? 5000 : 1800);
      assert.equal(entry.current, current ? true : undefined);
      assert.equal(
        entry.browser,
        ['Chrome/130.0.6723', 'Firefox/135.0', 'Mobile Safari/18.2', undefined, 'Other/Unknown'][index],
      );
      assert.deepEqual(entry.clients, [
        {
          clientId: client_id,
          clientName: 'My photos',
          userConsentRequired: false,
          inUse: false,
          offlineAccess: false,
        },
      ]);
    };
    const list = await get('');
    assert.equal(list.length, 4);
    for (const i of [0, 1, 3, 4]) check(byGrant(list, all[i]), i, i === 0);
    assert.equal(byGrant(list, three), undefined);
    for (const current of [one, three]) {
      const groups = await get('/devices', current);
      assert.equal(groups.length, 3);
      for (const [os, version, device, mobile, indices] of [
        ['Windows', '10', 'Other', false, [0, 1]],
        ['iOS', '18.2', 'iPhone', true, [2]],
        ['Other', 'Unknown', 'Other', false, [3, 4]],
      ]) {
        const group = groups.find((row) => row.os === os);
        assert.deepEqual([group.osVersion, group.device, group.mobile], [version, device, mobile]);
        assert.equal(group.current, indices.includes(all.indexOf(current)) ? true : undefined);
        assert.equal(group.lastAccess, Math.max(...group.sessions.map((s) => s.lastAccess)));
        assert.equal(group.sessions.length, indices.length);
        for (const i of indices) check(byGrant(group.sessions, all[i]), i, all[i] === current);
      }
    }
    const refreshed = await post(
      issuer + '/protocol/openid-connect/token',
      { client_id, grant_type: 'refresh_token', refresh_token: one.refresh_token },
      { 'user-agent': mobile },
    );
    assert.equal(refreshed.status, 200);
    const updated = await refreshed.json();
    check(byGrant(await get('', updated), one), 0, true);
    const remove = await fetch(issuer + '/account/sessions/' + three.session_state, {
      method: 'DELETE',
      headers: { accept: 'application/json', authorization: 'Bearer ' + updated.access_token },
    });
    assert.equal(remove.status, 204);
    assert.equal((await get('/devices', updated)).length, 2);
    assert.equal((await get('', updated)).length, 4);
    console.log(
      'Online sessions, grouped devices, browser and OS versions, offline lifetime, refresh and sign-out passed.',
    );
  } finally {
    await admin.realms.del({ realm });
  }
}
