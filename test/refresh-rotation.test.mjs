import { audienceMapper } from './exchange.mjs';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeJwt } from 'jose';
import Database from 'better-sqlite3';
import { fixture, post } from './fixture.mjs';
import { concurrentRotation, rotationFixture } from './refresh-rotation-contract.mjs';
import { signer } from './dpop-contract.mjs';
import { grant_type } from './authorization-contract.mjs';

async function file(t) {
  const folder = await mkdtemp(join(tmpdir(), 'rotation-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(folder, 'realm.db') };
}
test('Two independent workers share one permission rotation history', async (t) => {
  await concurrentRotation(await file(t), { username: 'admin', password: randomUUID() });
});

test('Rotation history survives restart and ends with its issuing session', async (t) => {
  const storage = await file(t);
  const { server, bootstrapAdmin, baseUrl, admin } = await fixture(null, { storage });
  let main, rpt, first, renew, root;
  try {
    const api = await rotationFixture(admin, 'teams', 1);
    ({ renew, root } = api);
    main = await api.login();
    rpt = await api.grant(main);
    first = await renew(rpt);
  } finally {
    await server.close();
  }
  await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) });
  const db = new Database(storage.filename, { readonly: true });
  try {
    const row = db.prepare('select * from uma_refresh').get();
    assert.equal(row.refresh_uses, 1);
    assert.equal(row.reuse_id, decodeJwt(rpt.refresh_token).reuse_id);
    assert.notEqual(row.refresh, first.refresh_token);
    const second = await renew(rpt);
    assert.equal(db.prepare('select refresh_uses from uma_refresh').get().refresh_uses, 2);
    await renew(main);
    const current = await renew(second);
    const logout = await post(root + 'logout', { client_id: 'portal', refresh_token: current.refresh_token });
    assert.equal(logout.status, 204);
    assert.equal(db.prepare('select count(*) as n from uma_refresh').get().n, 0);
    await renew(current, 400);
  } finally {
    db.close();
  }
});

test('Existing grants can start rotating after the permission history migration', async (t) => {
  const storage = await file(t);
  const { server, bootstrapAdmin, baseUrl, admin } = await fixture(null, { storage });
  let main, rpt, renew;
  try {
    const api = await rotationFixture(admin, 'teams');
    await admin.realms.update({ realm: 'teams' }, { revokeRefreshToken: false });
    main = await api.login();
    rpt = await api.grant(main);
    assert.equal(decodeJwt(rpt.refresh_token).reuse_id, undefined);
    renew = api.renew;
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec("DROP TABLE uma_refresh; DELETE FROM knex_migrations WHERE name='049-uma-refresh'");
  } finally {
    db.close();
  }
  const next = await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) });
  next.admin.setConfig({ realmName: 'teams' });
  await next.admin.realms.update({ realm: 'teams' }, { revokeRefreshToken: true });
  const first = await renew(rpt);
  const second = await renew(first);
  assert.equal(decodeJwt(first.refresh_token).reuse_id, decodeJwt(second.refresh_token).reuse_id);
  assert.ok(decodeJwt((await renew(main)).refresh_token).reuse_id);
  assert.equal((await renew(rpt, 400)).error_description, 'Stale token');
  await renew(second, 400);
});

test('Revocation is checked on every rotation and failed authorization keeps the current grant', async (t) => {
  const { admin } = await fixture(t);
  const { login, grant, renew, share, resource, root, client_id, client_secret } = await rotationFixture(
    admin,
    'teams',
  );
  const [portal] = await admin.clients.find({ clientId: 'portal' });
  await admin.clients.addProtocolMapper({ id: portal.id }, audienceMapper(client_id));
  const source = await login(),
    rpt = await grant(source, 'view,edit');
  await share(['edit']);
  const partial = await renew(rpt);
  const permissions = [{ rsid: resource, rsname: 'Report', scopes: ['edit'] }];
  assert.deepEqual(decodeJwt(partial.access_token).authorization.permissions, permissions);
  const inspect = await (
    await post(root + 'token/introspect', {
      client_id,
      client_secret,
      token: partial.access_token,
      token_type_hint: 'requesting_party_token',
    })
  ).json();
  assert.equal(inspect.active, true);
  assert.deepEqual(inspect.permissions[0].scopes, ['edit']);
  await share([]);
  assert.equal((await renew(partial, 400)).error_description, 'Permission no longer granted');
  await share(['view', 'edit']);
  assert.deepEqual(decodeJwt((await renew(partial)).access_token).authorization.permissions, permissions);
  await renew(source);
});
test('Proof-bound permission refresh retains its key across renewal', async (t) => {
  const { admin } = await fixture(t);
  const { root, bobpass, resource } = await rotationFixture(admin, 'teams');
  const token = root + 'token',
    key = await signer();
  const issue = async (fields, access) => {
    const result = await post(token, fields, {
      DPoP: await key.proof(token, 'POST', access),
      ...(access ? { authorization: 'DPoP ' + access } : {}),
    });
    assert.equal(result.status, 200);
    return result.json();
  };
  const source = await issue({
    client_id: 'portal',
    grant_type: 'password',
    username: 'bob',
    password: bobpass,
  });
  const grant = await issue(
    { grant_type, audience: 'reports', permission: resource + '#view' },
    source.access_token,
  );
  const renewed = await issue({
    client_id: 'portal',
    grant_type: 'refresh_token',
    refresh_token: grant.refresh_token,
  });
  for (const pair of [source, grant, renewed]) {
    assert.equal(decodeJwt(pair.access_token).cnf.jkt, key.thumbprint);
    assert.equal(decodeJwt(pair.refresh_token).cnf.jkt, key.thumbprint);
  }
});

test('Permission refresh introspection observes the reuse limit without ending an active session', async (t) => {
  const { admin } = await fixture(t);
  const { root, bobpass, grant } = await rotationFixture(admin, 'teams');
  const secret = randomUUID();
  const [portal] = await admin.clients.find({ clientId: 'portal' });
  await admin.clients.update({ id: portal.id }, { publicClient: false, secret: secret });
  const request = async (fields) =>
    (await post(root + 'token', { client_id: 'portal', client_secret: secret, ...fields })).json();

  const original = await request({ grant_type: 'password', username: 'bob', password: bobpass });
  const rpt = await grant(original);
  const next = await request({ grant_type: 'refresh_token', refresh_token: rpt.refresh_token });
  assert.ok(next.refresh_token);
  const check = async (token) =>
    (
      await (
        await post(root + 'token/introspect', { client_id: 'portal', client_secret: secret, token })
      ).json()
    ).active;
  assert.equal(await check(rpt.refresh_token), false);
  assert.equal(await check(next.refresh_token), true);
  assert.ok(
    (await request({ grant_type: 'refresh_token', refresh_token: next.refresh_token })).refresh_token,
  );
});
