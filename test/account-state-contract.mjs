import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { setTimeout as wait } from 'node:timers/promises';
import { masterAdmin, tenant } from './fixture.mjs';
import { offlineClient } from './offline-contract.mjs';

export async function accountStateContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'state-' + randomUUID(),
    alice = await tenant(admin, realm),
    user = { id: alice.id };
  try {
    const { form, login, info, id, refresh } = await offlineClient(admin, baseUrl, realm, alice);
    await admin.realms.updateConfigEvents(
      { realm },
      {
        adminEventsEnabled: true,
        adminEventsDetailsEnabled: true,
        eventsEnabled: true,
        enabledEventTypes: ['LOGIN_ERROR', 'REFRESH_TOKEN_ERROR'],
      },
    );
    const set = (enabled) => admin.users.update(user, { enabled });
    const grants = [await login('openid'), await login()];
    const counts = async () => [
      (await admin.users.listSessions(user)).length,
      (await admin.users.listOfflineSessions({ ...user, clientId: id })).length,
    ];
    async function inspect(state) {
      const usable = state === 'enabled';
      const sessions = await admin.users.listSessions(user);
      const offline = await admin.users.listOfflineSessions({ ...user, clientId: id });
      for (const [index, grant] of grants.entries()) {
        const listed = index === 0 ? sessions : offline;
        assert.deepEqual(
          listed.map((s) => s.id),
          state === 'removed' ? [] : [grant.session_state],
        );
        const active = await (
          await form('token/introspect', { token: grant.refresh_token, token_type_hint: 'refresh_token' })
        ).json();
        assert.equal(active.active, usable);
        assert.equal(await info(grant), usable ? 200 : 401);
        const value = await refresh(grant, usable ? 200 : 400);
        if (usable) {
          assert.equal(value.session_state, grant.session_state);
          Object.assign(grant, value);
        } else {
          assert.equal(value.error, 'invalid_grant');
          assert.equal(
            value.error_description,
            state === 'disabled'
              ? 'User disabled'
              : index === 0
                ? 'Session not active'
                : 'Offline user session not found',
          );
        }
      }
    }
    await inspect('enabled');
    await set(false);
    await set(false);
    await inspect('disabled');
    const rejected = await login('openid', 400);
    assert.equal(rejected.error, 'invalid_grant');
    assert.equal(rejected.error_description, 'Account disabled');
    await set(true);
    await inspect('enabled');
    const events = await admin.realms.findAdminEvents({ realm });
    const disabled = { previous_enabled: 'true', updated_enabled: 'false' };
    const enabled = { previous_enabled: 'false', updated_enabled: 'true' };
    assert.deepEqual(
      events.filter((e) => e.resourceType === 'USER').map((e) => [e.operationType, e.details]),
      [
        ['UPDATE', enabled],
        ['UPDATE', undefined],
        ['UPDATE', disabled],
      ],
    );
    const errors = await admin.realms.findEvents({ realm });
    assert.deepEqual(
      errors.map((e) => [e.type, e.error, e.userId === user.id, e.details?.reason]),
      [
        ['LOGIN_ERROR', 'user_disabled', true, undefined],
        ['REFRESH_TOKEN_ERROR', 'invalid_token', false, 'User disabled'],
        ['REFRESH_TOKEN_ERROR', 'invalid_token', false, 'User disabled'],
      ],
    );
    await admin.realms.updateConfigEvents(
      { realm },
      { adminEventsEnabled: true, adminEventsDetailsEnabled: false },
    );
    await set(false);
    const [last] = await admin.realms.findAdminEvents({ realm });
    assert.deepEqual(last.details, disabled);
    assert.equal(last.representation, undefined);
    await admin.users.logout(user);
    await set(true);
    await inspect('removed');
    const before = await login('openid');
    const wf = await admin.workflows.create({ name: 'Suspend', steps: [{ uses: 'disable-user' }] });
    const activate = await fetch(
      baseUrl + '/admin/realms/' + realm + '/workflows/' + wf.id + '/activate/USERS/' + user.id,
      { method: 'POST', headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
    );
    assert.equal(activate.status, 204);
    const end = Date.now() + 12000;
    while ((await admin.users.findOne(user)).enabled && Date.now() < end) await wait(100);
    assert.equal((await admin.users.findOne(user)).enabled, false);
    assert.deepEqual(await counts(), [1, 0]);
    assert.equal(await info(before), 401);
    await set(true);
    assert.equal(await info(before), 200);
    return 'Account suspension, workflows, audit history and explicit online and offline session revocation passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
