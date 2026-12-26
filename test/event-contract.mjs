import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post } from './fixture.mjs';

export async function eventContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'history-' + randomUUID();
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  const root = baseUrl + '/admin/realms/' + realm;
  async function read(path, status = 200) {
    const result = await fetch(root + path, {
      headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) },
    });
    assert.equal(result.status, status, path);
    if (result.ok) return result.json();
  }
  try {
    const defaults = await admin.realms.getConfigEvents({ realm });
    assert.equal(defaults.adminEventsEnabled, false);
    assert.equal(defaults.eventsEnabled, false);
    assert.ok(defaults.enabledEventTypes.includes('LOGIN'));
    const enabledEventTypes = ['LOGIN', 'REFRESH_TOKEN', 'LOGOUT'];
    await admin.realms.updateConfigEvents(
      { realm },
      {
        adminEventsEnabled: true,
        adminEventsDetailsEnabled: true,
        eventsEnabled: true,
        eventsExpiration: 120,
        enabledEventTypes,
      },
    );
    const config = await admin.realms.getConfigEvents({ realm });
    assert.deepEqual(config.enabledEventTypes.sort(), enabledEventTypes.sort());
    assert.equal(config.eventsExpiration, 120);
    const userPassword = randomUUID(),
      clientSecret = randomUUID();
    const { id: user } = await admin.users.create({
      username: 'morgan',
      firstName: 'Morgan',
      lastName: 'Smith',
      email: 'morgan@example.org',
      enabled: true,
      credentials: [{ type: 'password', value: userPassword, temporary: false }],
    });
    await admin.users.update({ id: user }, { firstName: 'Mo' });
    const { id: client } = await admin.clients.create({
      clientId: 'ledger',
      directAccessGrantsEnabled: true,
      secret: clientSecret,
    });
    const records = await admin.realms.findAdminEvents({ realm });
    assert.ok(!JSON.stringify(records).includes(userPassword));
    assert.ok(!JSON.stringify(records).includes(clientSecret));
    assert.ok(
      records.some(
        (e) =>
          e.operationType === 'CREATE' &&
          e.resourceType === 'CLIENT' &&
          e.resourcePath === 'clients/' + client,
      ),
    );
    const created = records.find((e) => e.resourceType === 'USER' && e.operationType === 'CREATE');
    assert.equal(created.resourcePath, 'users/' + user);
    assert.equal(JSON.parse(created.representation).username, 'morgan');
    assert.ok(created.authDetails.userId);
    assert.notEqual(created.authDetails.realmId, created.realmId);
    const filtered = await read(
      '/admin-events?resourceTypes=USER&operationTypes=CREATE&operationTypes=UPDATE&resourcePath=users/*&direction=asc',
    );
    assert.deepEqual(
      filtered.map((e) => e.operationType),
      ['CREATE', 'UPDATE'],
    );
    assert.equal((await read('/admin-events?authUser=' + created.authDetails.userId + '&max=1')).length, 1);
    const url = baseUrl + '/realms/' + realm + '/protocol/openid-connect/';
    const auth = { client_id: 'ledger', client_secret: clientSecret };
    const login = await post(url + 'token', {
      ...auth,
      grant_type: 'password',
      username: 'morgan',
      password: userPassword,
    });
    assert.equal(login.status, 200);
    const first = await login.json();
    const refresh = await post(url + 'token', {
      ...auth,
      grant_type: 'refresh_token',
      refresh_token: first.refresh_token,
    });
    assert.equal(refresh.status, 200);
    const second = await refresh.json();
    assert.equal((await post(url + 'logout', { ...auth, refresh_token: second.refresh_token })).status, 204);
    const events = await admin.realms.findEvents({ realm, client: 'ledger', user });
    assert.deepEqual(
      events.map((e) => e.type),
      ['LOGOUT', 'REFRESH_TOKEN', 'LOGIN'],
    );
    for (const e of events) {
      assert.equal(e.userId, user);
      assert.equal(e.clientId, 'ledger');
      assert.equal(e.sessionId, first.session_state);
      assert.ok(e.time > 0);
    }
    assert.ok(!JSON.stringify(events).includes(second.refresh_token));
    assert.deepEqual(
      (await read('/events?type=LOGIN&type=LOGOUT&direction=asc')).map((e) => e.type),
      ['LOGIN', 'LOGOUT'],
    );
    assert.equal((await read('/events?dateFrom=2000-01-01&max=1&first=1'))[0].type, 'REFRESH_TOKEN');
    assert.deepEqual(await read('/events?dateTo=2000-01-01'), []);
    await read('/events?direction=invalid', 400);
    await admin.realms.clearEvents({ realm });
    assert.deepEqual(await admin.realms.findEvents({ realm }), []);
    assert.ok((await admin.realms.findAdminEvents({ realm })).length > 0);
    await admin.realms.clearAdminEvents({ realm });
    assert.deepEqual(await admin.realms.findAdminEvents({ realm }), []);
    return 'Login, refresh, logout, admin history, filters and redaction passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
