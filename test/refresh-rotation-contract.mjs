import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { fixture, masterAdmin, post } from './fixture.mjs';
import { sharingFixture } from './sharing-contract.mjs';
import { grant_type } from './authorization-contract.mjs';

export async function rotationFixture(admin, realm, limit = 0) {
  const data = await sharingFixture(admin, realm);
  const { root, bobpass, resource, update, share } = data;
  await update(true);
  assert.equal((await share(['view', 'edit']))[0], 204);
  const configure = async (max) =>
    admin.realms.update({ realm }, { revokeRefreshToken: true, refreshTokenMaxReuse: max });
  await configure(limit);
  const url = new URL(root + 'token');
  const send = async (fields, bearer, status = 200, origin = url.origin) => {
    const r = await post(origin + url.pathname, fields, bearer ? { authorization: 'Bearer ' + bearer } : {});
    const body = await r.json();
    assert.equal(r.status, status, body.error_description);
    if (status === 200) {
      assert.ok(body.refresh_token);
      assert.ok(body.access_token);
    } else assert.equal(body.error, 'invalid_grant');
    return body;
  };
  const login = (scope = 'openid') =>
    send({ client_id: 'portal', grant_type: 'password', username: 'bob', password: bobpass, scope });
  const grant = (source, scopes = 'view', extra = {}) =>
    send(
      { grant_type, audience: 'reports', permission: resource + '#' + scopes, ...extra },
      source.access_token,
    );
  const renew = (source, status, origin) =>
    send(
      { client_id: 'portal', grant_type: 'refresh_token', refresh_token: source.refresh_token },
      undefined,
      status,
      origin,
    );
  return { ...data, configure, login, grant, renew };
}
function inspect(grant, issuer, scope) {
  const access = decodeJwt(grant.access_token),
    refresh = decodeJwt(grant.refresh_token);
  assert.equal(refresh.aud, issuer);
  assert.equal(refresh.typ, 'Refresh');
  assert.equal(refresh.azp, 'portal');
  assert.equal(refresh.sid, access.sid);
  assert.ok(refresh.reuse_id);
  assert.equal(access.reuse_id, undefined);
  if (scope) {
    assert.deepEqual(access.authorization.permissions[0].scopes, [scope]);
    assert.deepEqual(refresh.authorization, access.authorization);
    assert.equal(grant.id_token, undefined);
  } else {
    assert.equal(access.authorization, undefined);
    assert.equal(refresh.authorization, undefined);
  }
  return refresh.reuse_id;
}

export async function rotationContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'rotation-' + randomUUID();
  try {
    const { issuer, login, grant, renew, configure } = await rotationFixture(admin, realm);
    const main = await login(),
      view = await grant(main),
      edit = await grant(main, 'edit'),
      nested = await grant(view, 'edit');
    const ids = [
      inspect(main, issuer),
      inspect(view, issuer, 'view'),
      inspect(edit, issuer, 'edit'),
      inspect(nested, issuer, 'edit'),
    ];
    assert.equal(new Set(ids).size, 4);
    const next = await renew(view);
    assert.equal(inspect(next, issuer, 'view'), ids[1]);
    assert.equal(inspect(await renew(main), issuer), ids[0]);
    assert.equal(inspect(await renew(edit), issuer, 'edit'), ids[2]);
    assert.equal(inspect(await renew(nested), issuer, 'edit'), ids[3]);
    const twice = await renew(next);
    assert.equal(inspect(twice, issuer, 'view'), ids[1]);
    assert.equal((await renew(view, 400)).error_description, 'Stale token');
    await renew(twice, 400);
    await configure(1);
    const other = await login(),
      first = await grant(other);
    const one = await renew(first),
      two = await renew(first);
    assert.equal(inspect(one, issuer, 'view'), inspect(two, issuer, 'view'));
    assert.notEqual(decodeJwt(one.refresh_token).jti, decodeJwt(two.refresh_token).jti);
    assert.equal((await renew(first, 400)).error_description, 'Maximum allowed refresh token reuse exceeded');
    await renew(other, 400);
    await renew(two, 400);
    await configure(0);
    for (const scope of ['openid', 'openid offline_access']) {
      const initial = await login(scope),
        replacement = await renew(initial);
      const original = decodeJwt(initial.refresh_token);
      assert.equal(original.typ, scope.includes('offline') ? 'Offline' : 'Refresh');
      assert.ok(original.reuse_id);
      assert.equal(decodeJwt(replacement.refresh_token).reuse_id, original.reuse_id);
      assert.equal(
        (await renew(initial, 400)).error_description,
        'Maximum allowed refresh token reuse exceeded',
      );
      await renew(replacement, 400);
    }
    return 'Independent permission grants, refresh rotation, reuse limits and client session removal passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function concurrentRotation(storage, bootstrapAdmin) {
  const first = await fixture(null, { storage, bootstrapAdmin });
  const realm = 'rotation-' + randomUUID();
  let second;
  try {
    second = await fixture(null, { storage, bootstrapAdmin: first.bootstrapAdmin, hostname: first.baseUrl });
    const { login, grant, renew } = await rotationFixture(first.admin, realm, 1);
    const source = await login(),
      rpt = await grant(source);
    const results = await Promise.all([renew(rpt), renew(rpt, 200, second.baseUrl)]);
    assert.equal(decodeJwt(results[0].refresh_token).reuse_id, decodeJwt(results[1].refresh_token).reuse_id);
    assert.equal(
      (await renew(rpt, 400, second.baseUrl)).error_description,
      'Maximum allowed refresh token reuse exceeded',
    );
    await renew(source, 400);
    const main = await login(),
      view = await grant(main),
      edit = await grant(main, 'edit');
    const [read, write] = await Promise.all([renew(view), renew(edit, 200, second.baseUrl)]);
    assert.deepEqual(decodeJwt(read.access_token).authorization.permissions[0].scopes, ['view']);
    assert.deepEqual(decodeJwt(write.access_token).authorization.permissions[0].scopes, ['edit']);
    await renew(main);
    return 'Two servers serialized one permission family and independently renewed separate grants';
  } finally {
    try {
      if (first.admin.realmName === realm) await first.admin.realms.del({ realm });
    } finally {
      await second?.server.close();
      await first.server.close();
    }
  }
}
