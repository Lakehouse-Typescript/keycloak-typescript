import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, post, tenant } from './fixture.mjs';

export async function offlineClient(admin, baseUrl, realm, alice) {
  const clientId = 'sync',
    secret = randomUUID(),
    issuer = baseUrl + '/realms/' + realm,
    endpoint = issuer + '/protocol/openid-connect/';
  const { id } = await admin.clients.create({
    clientId,
    secret,
    publicClient: false,
    serviceAccountsEnabled: true,
    directAccessGrantsEnabled: true,
    name: 'Photo Sync',
  });
  const form = (path, fields) =>
    post(endpoint + path, { client_id: clientId, client_secret: secret, ...fields });
  async function token(fields, status = 200) {
    const result = await form('token', fields);
    const data = await result.json();
    assert.equal(result.status, status, data.error_description ?? fields.grant_type);
    return data;
  }
  const login = (scope = 'openid offline_access', status) =>
    token({ grant_type: 'password', username: 'alice', password: alice.password, scope }, status);
  const refresh = (r, status) =>
    token({ grant_type: 'refresh_token', refresh_token: r.refresh_token }, status);
  const info = async (r) =>
    (await fetch(endpoint + 'userinfo', { headers: { authorization: 'Bearer ' + r.access_token } })).status;
  return { clientId, id, issuer, form, token, login, refresh, info };
}
export async function offlineContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'offline-' + randomUUID(),
    alice = await tenant(admin, realm);
  try {
    const cfg = await admin.realms.findOne({ realm });
    assert.equal(cfg.offlineSessionIdleTimeout, 2592000);
    assert.equal(cfg.offlineSessionMaxLifespanEnabled, false);
    assert.equal(cfg.offlineSessionMaxLifespan, 5184000);
    assert.equal(cfg.clientOfflineSessionIdleTimeout, 0);
    assert.equal(cfg.clientOfflineSessionMaxLifespan, 0);
    const { id, clientId, issuer, form, token, login, refresh, info } = await offlineClient(
      admin,
      baseUrl,
      realm,
      alice,
    );
    const api = admin.clients,
      scope = (await api.listOptionalClientScopes({ id })).find((s) => s.name === 'offline_access');
    assert.ok(scope);
    const stats = async () =>
      (await admin.realms.getClientSessionStats({ realm })).find((row) => row.id === id);
    const revoke = () => admin.users.revokeConsent({ id: alice.id, clientId });
    const records = () => admin.users.listConsents({ id: alice.id });
    const check = async (active, offline) => {
      assert.equal((await api.getSessionCount({ id })).count, active);
      assert.equal((await api.getOfflineSessionCount({ id })).count, offline);
      const row = await stats();
      if (!active && !offline) assert.equal(row, undefined);
      else assert.deepEqual(row, { id, clientId, active: String(active), offline: String(offline) });
    };
    await check(0, 0);
    const grant = await login();
    const payload = decodeJwt(grant.refresh_token);
    assert.equal(payload.typ, 'Offline');
    assert.equal(payload.sid, grant.session_state);
    assert.equal(payload.aud, issuer);
    assert.equal(payload.sub, alice.id);
    assert.equal(payload.exp - payload.iat, 2592000);
    assert.ok(grant.scope.split(' ').includes('offline_access'));
    assert.equal(await info(grant), 200);
    await check(0, 1);
    const online = await login('openid');
    assert.equal(decodeJwt(online.refresh_token).typ, 'Refresh');
    await check(1, 1);
    const [session] = await api.listOfflineSessions({ id, first: 0, max: 1 });
    assert.equal(session.id, grant.session_state);
    assert.equal(session.userId, alice.id);
    assert.equal(session.username, 'alice');
    assert.deepEqual(session.clients, { [id]: clientId });
    assert.ok(session.start > 0 && session.lastAccess >= session.start);
    assert.equal(session.rememberMe, false);
    assert.ok(session.ipAddress);
    assert.equal((await api.listOfflineSessions({ id, first: 1, max: 1 })).length, 0);
    const [userSession] = await admin.users.listOfflineSessions({ id: alice.id, clientId: id });
    assert.equal(userSession.id, session.id);
    assert.deepEqual(
      (await admin.users.listSessions({ id: alice.id })).map((s) => s.id),
      [online.session_state],
    );
    assert.deepEqual(await records(), [
      { clientId, grantedClientScopes: [], additionalGrants: [{ key: 'Offline Token', client: id }] },
    ]);
    for (const [r, type] of [
      [grant, 'Offline'],
      [online, 'Refresh'],
    ]) {
      const result = await (
        await form('token/introspect', { token: r.refresh_token, token_type_hint: 'refresh_token' })
      ).json();
      assert.equal(result.active, true);
      assert.equal(result.token_type, type);
      assert.equal(result.client_id, clientId);
    }
    const renewed = await refresh(grant);
    assert.equal(renewed.session_state, grant.session_state);
    assert.equal(decodeJwt(renewed.refresh_token).typ, 'Offline');
    await admin.realms.deleteSession({ realm, session: session.id, isOffline: true });
    await check(1, 0);
    assert.equal((await refresh(renewed, 400)).error, 'invalid_grant');
    assert.equal(await info(grant), 401);
    assert.equal(await info(online), 200);
    const second = await login();
    await revoke();
    await check(1, 0);
    assert.deepEqual(await records(), []);
    assert.equal((await refresh(second, 400)).error, 'invalid_grant');
    const third = await login();
    assert.equal((await form('revoke', { token: third.refresh_token })).status, 200);
    await check(1, 0);
    const fourth = await login();
    await admin.users.logout({ id: alice.id });
    await check(0, 0);
    assert.equal((await refresh(fourth, 400)).error, 'invalid_grant');
    await admin.realms.update(
      { realm },
      {
        offlineSessionIdleTimeout: 900,
        clientOfflineSessionIdleTimeout: 500,
        offlineSessionMaxLifespan: 360,
        offlineSessionMaxLifespanEnabled: true,
        clientOfflineSessionMaxLifespan: 240,
        ssoSessionMaxLifespan: 30,
      },
    );
    const capped = await login();
    assert.ok(capped.refresh_expires_in >= 235 && capped.refresh_expires_in <= 240);
    assert.ok(capped.expires_in >= 235 && capped.expires_in <= 240);
    const client = await api.findOne({ id });
    await api.update(
      { id },
      {
        ...client,
        fullScopeAllowed: false,
        attributes: {
          ...client.attributes,
          'client.offline.session.idle.timeout': '80',
          'client.offline.session.max.lifespan': '100',
        },
      },
    );
    const custom = await login();
    assert.ok(custom.refresh_expires_in >= 75 && custom.refresh_expires_in <= 80);
    assert.ok(custom.expires_in >= 95 && custom.expires_in <= 100);
    await api.delOptionalClientScope({ id, clientScopeId: scope.id });
    assert.equal((await refresh(custom, 400)).error, 'invalid_grant');
    await api.addOptionalClientScope({ id, clientScopeId: scope.id });
    await admin.realms.logoutAll({ realm });
    await check(0, 0);
    const service = () => token({ grant_type: 'client_credentials', scope: 'openid offline_access' });
    assert.ok(!(await service()).refresh_token);
    await api.update(
      { id },
      { ...client, attributes: { ...client.attributes, 'client_credentials.use_refresh_token': 'true' } },
    );
    const enabled = await service();
    assert.equal(decodeJwt(enabled.refresh_token).typ, 'Offline');
    assert.equal(decodeJwt((await refresh(enabled)).refresh_token).typ, 'Offline');
    return 'Offline access, lifetime policies, session statistics, scoped revocation and service account refresh passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
