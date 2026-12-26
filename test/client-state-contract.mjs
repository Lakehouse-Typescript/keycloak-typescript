import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { setTimeout as wait } from 'node:timers/promises';
import { decodeJwt } from 'jose';
import { masterAdmin, tenant, post } from './fixture.mjs';
import { offlineClient } from './offline-contract.mjs';

export async function clientStateContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'client-state-' + randomUUID(),
    alice = await tenant(admin, realm);
  try {
    const { id, clientId, issuer, form, login, info, refresh } = await offlineClient(
      admin,
      baseUrl,
      realm,
      alice,
    );
    const endpoint = issuer + '/protocol/openid-connect/';
    const redirect_uri = 'https://app.example/cb';
    const authUrl =
      endpoint +
      'auth?' +
      new URLSearchParams({ client_id: clientId, redirect_uri, response_type: 'code', scope: 'openid' });
    const target = { id },
      user = { id: alice.id };
    await admin.clients.update(target, { redirectUris: [redirect_uri] });
    const set = (enabled) => admin.clients.update(target, { enabled });
    const setRealm = (enabled) => admin.realms.update({ realm }, { enabled });
    await admin.realms.updateConfigEvents(
      { realm },
      {
        adminEventsEnabled: true,
        adminEventsDetailsEnabled: true,
        eventsEnabled: true,
        enabledEventTypes: [
          'CLIENT_LOGIN_ERROR',
          'LOGIN_ERROR',
          'REFRESH_TOKEN_ERROR',
          'USER_INFO_REQUEST_ERROR',
          'INTROSPECT_TOKEN_ERROR',
          'REVOKE_GRANT_ERROR',
          'LOGOUT_ERROR',
          'USER_INFO_REQUEST',
          'INTROSPECT_TOKEN',
        ],
      },
    );
    const online = await login('openid'),
      offline = await login();
    const headers = { accept: 'application/json', authorization: 'Bearer ' + online.access_token };
    async function rejectClient(response) {
      assert.equal(response.status, 401);
      const data = await response.json();
      assert.equal(data.error, 'invalid_client');
      assert.equal(data.error_description, 'Invalid client or Invalid client credentials');
    }
    async function inspect(state) {
      const clientDisabled = state === 'client',
        active = state === 'active';
      assert.equal((await admin.clients.findOne(target)).enabled, !clientDisabled);
      assert.equal((await admin.clients.getSessionCount(target)).count, 1);
      assert.equal((await admin.clients.getOfflineSessionCount(target)).count, 1);
      const sessions = await admin.users.listSessions(user);
      assert.deepEqual(
        sessions.map((s) => s.id),
        [online.session_state],
      );
      assert.equal(sessions[0].clients[id], clientId);
      assert.deepEqual(
        (await admin.clients.listOfflineSessions(target)).map((s) => s.id),
        [offline.session_state],
      );
      const entry = (await admin.realms.getClientSessionStats({ realm })).find((e) => e.id === id);
      assert.deepEqual([entry.active, entry.offline], ['1', '1']);
      const auth = await fetch(authUrl, { redirect: 'manual' });
      assert.equal(auth.status, active ? 200 : 400);
      await auth.body?.cancel();
      const account = await fetch(issuer + '/account/sessions/devices', { headers });
      assert.equal(account.status, clientDisabled ? 401 : 200);
      await account.body?.cancel();
      const posted = await post(endpoint + 'userinfo', { access_token: online.access_token });
      assert.equal(posted.status, clientDisabled ? 401 : 200);
      await posted.body?.cancel();
      for (const grant of [online, offline]) {
        const result = await form('token/introspect', {
          token: grant.refresh_token,
          token_type_hint: 'refresh_token',
        });
        const r = await form('token', { grant_type: 'refresh_token', refresh_token: grant.refresh_token });
        assert.equal(await info(grant), clientDisabled ? 401 : 200);
        if (clientDisabled) {
          await rejectClient(result);
          await rejectClient(r);
        } else if (!active) {
          for (const response of [result, r]) {
            assert.equal(response.status, 403);
            const data = await response.json();
            assert.equal(data.error, 'access_denied');
            assert.equal(data.error_description, 'Realm not enabled');
          }
        } else {
          assert.equal(result.status, 200);
          assert.equal((await result.json()).active, true);
          assert.equal(r.status, 200);
          const value = await r.json();
          assert.equal(value.session_state, grant.session_state);
          Object.assign(grant, value);
        }
      }
    }
    const initial = [online, offline].map((g) => decodeJwt(g.refresh_token).jti);
    await inspect('active');
    const success = await admin.realms.findEvents({ realm });
    const introspected = success.filter((e) => e.type === 'INTROSPECT_TOKEN');
    assert.deepEqual(introspected.map((e) => e.details.token_id).sort(), initial.sort());
    for (const event of success) {
      assert.equal(event.clientId, clientId);
      assert.equal(event.userId, user.id);
      assert.ok([online.session_state, offline.session_state].includes(event.sessionId));
      if (event.type === 'USER_INFO_REQUEST') {
        assert.equal(event.details.auth_method, 'validate_access_token');
        assert.equal(event.details.signature_required, 'false');
        assert.equal(event.details.username, 'alice');
      } else {
        assert.ok(['Refresh', 'Offline'].includes(event.details.token_type));
        assert.equal(event.details.token_issued_for, clientId);
      }
    }
    await set(false);
    await inspect('client');
    await rejectClient(await form('token', { grant_type: 'client_credentials' }));
    await rejectClient(
      await form('token', { grant_type: 'password', username: 'alice', password: alice.password }),
    );
    await rejectClient(await form('logout', { refresh_token: online.refresh_token }));
    await rejectClient(await form('revoke', { token: online.refresh_token }));
    const errors = (await admin.realms.findEvents({ realm })).filter((e) => e.error);
    assert.deepEqual(
      errors
        .filter((e) => e.type !== 'USER_INFO_REQUEST_ERROR')
        .map((e) => e.type)
        .sort(),
      [
        'LOGIN',
        'CLIENT_LOGIN',
        'LOGIN',
        'LOGOUT',
        'REVOKE_GRANT',
        'REFRESH_TOKEN',
        'REFRESH_TOKEN',
        'INTROSPECT_TOKEN',
        'INTROSPECT_TOKEN',
      ]
        .map((t) => t + '_ERROR')
        .sort(),
    );
    assert.equal(errors.filter((e) => e.type === 'USER_INFO_REQUEST_ERROR').length, 3);
    for (const e of errors) {
      if (e.type === 'USER_INFO_REQUEST_ERROR') {
        assert.equal(e.error, 'invalid_token');
        assert.equal(e.details.auth_method, 'validate_access_token');
      } else {
        assert.equal(e.error, 'client_disabled');
        assert.equal(e.clientId, clientId);
        if (e.type !== 'LOGIN_ERROR' || e.details?.grant_type)
          assert.equal(e.details.client_auth_method, 'client-secret');
      }
    }
    await set(true);
    await inspect('active');
    const wf = await admin.workflows.create({ name: 'Suspend', steps: [{ uses: 'disable-client' }] });
    const activate = await fetch(
      baseUrl + '/admin/realms/' + realm + '/workflows/' + wf.id + '/activate/CLIENTS/' + id,
      { method: 'POST', headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
    );
    assert.equal(activate.status, 204);
    const end = Date.now() + 12000;
    while ((await admin.clients.findOne(target)).enabled && Date.now() < end) await wait(100);
    await inspect('client');
    await set(true);
    await inspect('active');
    await setRealm(false);
    await inspect('realm');
    for (const path of [
      '',
      '/.well-known/openid-configuration',
      '/.well-known/uma2-configuration',
      '/protocol/openid-connect/certs',
      '/protocol/saml/descriptor',
    ]) {
      const res = await fetch(issuer + path, { redirect: 'manual' });
      assert.equal(res.status, 200, path);
      if (path.endsWith('configuration')) assert.equal((await res.json()).issuer, issuer);
      else await res.body?.cancel();
    }
    assert.equal((await form('logout', { refresh_token: online.refresh_token })).status, 204);
    assert.equal((await form('revoke', { token: offline.refresh_token })).status, 403);
    assert.ok(
      (await admin.realms.findEvents({ realm })).some(
        (e) => e.type === 'LOGIN_ERROR' && e.error === 'realm_disabled',
      ),
    );
    await setRealm(true);
    assert.equal((await admin.clients.getSessionCount(target)).count, 0);
    assert.equal((await refresh(online, 400)).error, 'invalid_grant');
    assert.equal((await refresh(offline)).session_state, offline.session_state);
    await set(false);
    await admin.users.logout(user);
    await set(true);
    assert.equal((await admin.clients.getOfflineSessionCount(target)).count, 0);
    assert.equal((await refresh(offline, 400)).error, 'invalid_grant');
    return 'Client and realm suspension, retained grants, explicit logout and access events passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
