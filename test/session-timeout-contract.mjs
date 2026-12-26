import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, tenant } from './fixture.mjs';
import { offlineClient } from './offline-contract.mjs';

export async function sessionTimeoutContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'timeouts-' + randomUUID(),
    alice = await tenant(admin, realm);
  try {
    const cfg = await admin.realms.findOne({ realm });
    assert.equal(cfg.clientSessionIdleTimeout, 0);
    assert.equal(cfg.clientSessionMaxLifespan, 0);
    const { id, login, refresh, token } = await offlineClient(admin, baseUrl, realm, alice);
    const settings = (clientSessionIdleTimeout, clientSessionMaxLifespan) =>
      admin.realms.update(
        { realm },
        {
          ssoSessionIdleTimeout: 240,
          ssoSessionMaxLifespan: 600,
          accessTokenLifespan: 300,
          clientSessionIdleTimeout,
          clientSessionMaxLifespan,
        },
      );
    const overrides = (idle, max, lifetime, offline = 0) =>
      admin.clients.update(
        { id },
        {
          attributes: {
            'client.session.idle.timeout': String(idle),
            'client.session.max.lifespan': String(max),
            'access.token.lifespan': String(lifetime),
            'client.offline.session.max.lifespan': String(offline),
          },
        },
      );
    function check(result, access, renewal) {
      const token = decodeJwt(result.access_token);
      const identity = decodeJwt(result.id_token);
      const lifetime = token.exp - token.iat;
      assert.ok(lifetime <= access && lifetime >= access - 5);
      // Java assigns a fresh issue time to the ID token and copies the access token's exact deadline.
      assert.equal(identity.exp, token.exp);
      assert.ok(identity.iat >= token.iat && identity.iat <= token.iat + 1);
      const refresh = result.refresh_token && decodeJwt(result.refresh_token);
      const remaining = refresh ? refresh.exp - refresh.iat : 0;
      if (renewal) assert.ok(remaining <= renewal && remaining >= renewal - 5);
      else assert.ok(!refresh);
      assert.ok(Math.abs(result.expires_in - lifetime) <= 1);
      assert.ok(Math.abs(result.refresh_expires_in - remaining) <= 1);
    }
    await settings(0, 0);
    check(await login('openid'), 300, 240);
    for (const [idle, max, message] of [
      [241, 0, 'Client Session Idle Timeout cannot be greater than Realm SSO Idle Timeout.'],
      [0, 601, 'Client session max lifespan cannot exceed realm SSO session max lifespan.'],
    ])
      await assert.rejects(
        settings(idle, max),
        (e) => e.response?.status === 400 && e.responseData?.errorMessage === message,
      );
    await settings(90, 180);
    const initial = await login('openid');
    check(initial, 180, 90);
    check(await refresh(initial), 180, 90);
    await overrides(40, 140, 80);
    check(await login('openid'), 80, 40);
    check(await token({ grant_type: 'client_credentials', scope: 'openid' }), 80, 0);
    await assert.rejects(
      overrides(241, 601, 80),
      (e) =>
        e.response?.status === 400 &&
        e.responseData?.error === 'invalid_input' &&
        e.responseData.error_description.includes('Client session max lifespan') &&
        e.responseData.error_description.includes('Client session idle timeout'),
    );
    for (const kind of ['access', 'id']) {
      const preview = await fetch(
        baseUrl +
          '/admin/realms/' +
          realm +
          '/clients/' +
          id +
          '/evaluate-scopes/generate-example-' +
          kind +
          '-token?userId=' +
          alice.id,
        { headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
      );
      assert.equal(preview.status, 200);
      const body = await preview.json();
      assert.equal(body.exp - body.iat, 80);
    }
    await overrides(240, 600, -1);
    check(await login('openid'), 600, 240);
    await overrides(0, 0, -1, 115);
    check(await login('openid'), 180, 90);
    check(await login(), 115, 115);
    await overrides(0, 0, 0);
    check(await login('openid'), 0, 90);
    return 'Online client deadlines, token lifetimes, previews and offline client maximum passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
