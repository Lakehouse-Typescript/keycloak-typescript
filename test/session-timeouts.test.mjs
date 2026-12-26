import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { decodeJwt } from 'jose';
import { fixture } from './fixture.mjs';
import { setup, realm, success } from './session-fixture.mjs';
import { limits } from './session-count.mjs';

test('online refresh slides idle time while preserving client and SSO maxima', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { admin, login, refresh, sessions, clients } = await setup(t);
  await admin.realms.update(
    { realm },
    {
      ssoSessionIdleTimeout: 80,
      ssoSessionMaxLifespan: 100,
      clientSessionIdleTimeout: 20,
      clientSessionMaxLifespan: 50,
    },
  );
  const first = await login('one');
  assert.equal(first.tokens.expires_in, 50);
  assert.equal(first.tokens.refresh_expires_in, 20);
  t.mock.timers.tick(15000);
  const renewed = await success(await refresh('one', first.tokens));
  assert.equal(renewed.refresh_expires_in, 20);
  assert.equal(renewed.expires_in, 35);
  t.mock.timers.tick(15000);
  const second = await login('two', first.identity);
  assert.equal(second.tokens.expires_in, 50);
  assert.equal(second.tokens.session_state, first.tokens.session_state);
  const repeated = await login('one', first.identity);
  assert.equal(repeated.tokens.expires_in, 20);
  t.mock.timers.tick(13000);
  const last = await success(await refresh('one', repeated.tokens));
  assert.equal(last.expires_in, 7);
  assert.equal(last.refresh_expires_in, 7);
  const sibling = await success(await refresh('two', second.tokens));
  t.mock.timers.tick(7000);
  assert.equal((await refresh('one', last)).status, 400);
  assert.deepEqual((await sessions())[0].clients, { [clients.two]: 'two' });
  await success(await refresh('two', sibling));
  t.mock.timers.tick(15000);
  const again = await login('one', first.identity);
  assert.equal(again.tokens.expires_in, 35);
  assert.equal(again.tokens.session_state, first.tokens.session_state);
  t.mock.timers.tick(35000);
  assert.deepEqual(await sessions(), []);
});

test('shortening a timeout retires existing client access and frees a client slot independently of SSO', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { admin, clients, grant, refresh, direct, sessions, issuer } = await setup(t);
  await direct(limits(2, 1));
  const first = await success(await grant());
  const info = async () =>
    (
      await fetch(issuer + '/protocol/openid-connect/userinfo', {
        headers: { authorization: 'Bearer ' + first.access_token },
      })
    ).status;
  assert.equal(await info(), 200);
  t.mock.timers.tick(17000);
  await admin.clients.update({ id: clients.one }, { attributes: { 'client.session.idle.timeout': '16' } });
  assert.equal(await info(), 401);
  assert.deepEqual((await sessions())[0].clients, {});
  await admin.clients.update({ id: clients.one }, { attributes: { 'client.session.idle.timeout': '0' } });
  assert.equal((await refresh('one', first)).status, 400);
  const second = await success(await grant());
  t.mock.timers.tick(11000);
  await admin.realms.update({ realm }, { clientSessionMaxLifespan: 10 });
  await admin.realms.update({ realm }, { clientSessionMaxLifespan: 0 });
  assert.equal((await refresh('one', second)).status, 400);
  assert.equal((await grant()).status, 403);
});

test('legacy rows keep their deadlines through migration and client limits survive restart', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'timeouts-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'db.sqlite') };
  const app = await setup(null, { storage }, () => ({ attributes: { 'client.session.max.lifespan': '45' } }));
  let grant, offline;
  try {
    grant = await success(await app.grant());
    offline = await success(await app.grant('one', 'openid offline_access'));
  } finally {
    await app.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      "ALTER TABLE sessions DROP COLUMN client_started; ALTER TABLE sessions DROP COLUMN client_expires; DELETE FROM knex_migrations WHERE name='043-client-session-timeouts'",
    );
  } finally {
    db.close();
  }
  t.mock.timers.enable({ apis: ['Date'], now: (decodeJwt(grant.access_token).iat + 20) * 1000 });
  const options = { storage, bootstrapAdmin: app.bootstrapAdmin, port: Number(new URL(app.baseUrl).port) };
  const after = await fixture(null, options);
  let renewed;
  try {
    renewed = await success(await app.refresh('one', grant));
    assert.equal(renewed.expires_in, 25);
    assert.equal(renewed.session_state, grant.session_state);
  } finally {
    await after.server.close();
  }
  t.mock.timers.tick(26000);
  await fixture(t, options);
  assert.equal((await app.refresh('one', renewed)).status, 400);
  await success(await app.refresh('one', offline));
});
