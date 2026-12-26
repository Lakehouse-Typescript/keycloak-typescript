import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, post } from './fixture.mjs';
import { claimsFixture, mapper } from './requested-claims-contract.mjs';
import { light, allowInfo } from './lightweight-contract.mjs';

export async function sessionMapperContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'session-mappers-' + randomUUID();
  const audience = baseUrl + '/admin/realms/' + realm;
  const on = {
    'access.token.claim': 'true',
    'lightweight.claim': 'true',
    'introspection.token.claim': 'true',
  };
  const mappers = [
    mapper('session-state', { ...on, 'id.token.claim': 'true', 'userinfo.token.claim': 'true' }),
    mapper('nonce-backwards-compatible', {}),
    mapper('admin-api-audience', on),
    mapper('audience', { ...on, 'included.client.audience': 'dashboard' }),
  ];
  try {
    const { app, issuer, login, renew, info, alice } = await claimsFixture(admin, realm, mappers);
    const { id } = app;
    const params = { id, userId: alice.id, scope: 'openid' };
    const access = await admin.clients.evaluateGenerateAccessToken(params);
    assert.equal(access.session_state, access.sid);
    assert.ok(access.aud.includes(audience));
    const identity = await admin.clients.evaluateGenerateIdToken(params);
    assert.ok(identity.sid && identity.session_state === identity.sid);
    assert.equal(identity.aud, 'dashboard');
    assert.ok((await admin.clients.evaluateGenerateUserInfo(params)).session_state);
    for (const lightweight of [false, true]) {
      if (lightweight)
        await admin.clients.update({ id }, { attributes: { [light]: 'true', [allowInfo]: 'true' } });
      const nonce = randomUUID();
      const { tokens } = await login(undefined, app, '', { nonce });
      for (const grant of [tokens, await renew(tokens)]) {
        const access = decodeJwt(grant.access_token);
        const idToken = decodeJwt(grant.id_token);
        const refresh = decodeJwt(grant.refresh_token);
        const introspected = await (
          await post(issuer + '/protocol/openid-connect/token/introspect', {
            ...app.credentials,
            token: grant.access_token,
          })
        ).json();
        assert.equal(introspected.active, true);
        for (const claims of [access, idToken, introspected]) {
          assert.equal(claims.nonce, nonce);
          assert.equal(claims.session_state, grant.session_state);
          assert.equal(claims.sid, grant.session_state);
        }
        for (const claims of [access, introspected])
          assert.deepEqual(new Set(claims.aud), new Set(['dashboard', audience]));
        assert.equal(idToken.aud, 'dashboard');
        assert.equal(refresh.nonce, nonce);
        assert.equal(refresh.session_state, undefined);
        const details = await info(grant);
        assert.equal(details.session_state, grant.session_state);
        assert.equal(details.nonce, undefined);
      }
    }
    for (const { id: mapperId } of await admin.clients.listProtocolMappers({ id }))
      await admin.clients.delProtocolMapper({ id, mapperId });
    const nonce = randomUUID();
    const { tokens } = await login(undefined, app, '', { nonce });
    assert.equal(decodeJwt(tokens.id_token).nonce, nonce);
    assert.equal(decodeJwt(tokens.refresh_token).nonce, undefined);
    assert.equal(decodeJwt(tokens.access_token).nonce, undefined);
    assert.equal(decodeJwt(tokens.access_token).session_state, undefined);
    assert.equal(decodeJwt(tokens.access_token).aud, undefined);
    assert.equal(decodeJwt((await renew(tokens)).id_token).nonce, undefined);
    return 'Session state, legacy nonce, Admin API audience, previews and lightweight refresh passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
