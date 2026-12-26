import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { masterAdmin, tenant } from './fixture.mjs';
import { offlineClient } from './offline-contract.mjs';

export async function accountLogoutContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'account-logout-' + randomUUID(),
    alice = await tenant(admin, realm);
  try {
    const { issuer, login, info, token, refresh } = await offlineClient(admin, baseUrl, realm, alice);
    const otherPassword = randomUUID();
    await admin.users.create({
      username: 'river',
      enabled: true,
      firstName: 'River',
      lastName: 'Dale',
      email: 'river@example.com',
      emailVerified: true,
      credentials: [{ type: 'password', value: otherPassword, temporary: false }],
    });
    const other = await token({
      grant_type: 'password',
      scope: 'openid',
      username: 'river',
      password: otherPassword,
    });
    await admin.realms.updateConfigEvents({ realm }, { eventsEnabled: true, enabledEventTypes: ['LOGOUT'] });
    const current = await login('openid'),
      selected = await login('openid'),
      offline = await login();
    const remove = async (path = '', status = 204) => {
      const res = await fetch(issuer + '/account/sessions' + path, {
        method: 'DELETE',
        headers: { accept: 'application/json', authorization: 'Bearer ' + current.access_token },
      });
      assert.equal(res.status, status);
    };
    await remove('/' + other.session_state);
    await remove('/' + randomUUID());
    assert.equal(await info(other), 200);
    await remove('/' + selected.session_state);
    await remove('/' + selected.session_state);
    assert.equal(await info(selected), 401);
    assert.equal(await info(current), 200);
    assert.equal(await info(offline), 200);
    const second = await login('openid');
    await remove();
    assert.equal(await info(second), 401);
    assert.equal(await info(offline), 401);
    await refresh(offline, 400);
    assert.equal(await info(current), 200);
    await remove('?current=true');
    assert.equal(await info(current), 401);
    await remove('', 401);
    assert.equal(await info(other), 200);
    const events = await admin.realms.findEvents({ realm, type: ['LOGOUT'] });
    assert.ok(events.every((e) => e.userId === alice.id));
    assert.deepEqual(
      events.map((e) => e.sessionId).sort(),
      [selected, second, offline, current].map((g) => g.session_state).sort(),
    );
    return 'Account session logout, isolation, online and offline removal and event history passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
