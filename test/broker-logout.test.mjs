import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { brokerKey } from '../dist/broker/broker-client.js';
import { connect } from '../dist/database.js';
import { Directory, realmByName } from '../dist/model.js';
import { Tokens } from '../dist/oidc/tokens.js';
import { fixture, post } from './fixture.mjs';
import { realm, setup } from './session-fixture.mjs';
import { testProvider, logoutEvent } from './broker-logout-contract.mjs';

const endpoint = (issuer) => issuer + '/protocol/openid-connect/logout/backchannel-logout';
async function store(t) {
  const folder = await mkdtemp(join(tmpdir(), 'broker-logout-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(folder, 'test.db') };
}

test('durable broker bindings isolate sign-ins, handle simultaneous delivery and survive restart', async (t) => {
  const storage = await store(t);
  const app = await setup(null, { storage });
  const { issuer, admin, clients, bootstrapAdmin } = app;
  const notify = (logout_token) => post(endpoint(issuer), { logout_token });
  const opts = { storage, bootstrapAdmin, port: Number(new URL(app.baseUrl).port) };
  let sign, provider, native;
  try {
    ({ sign } = await testProvider(admin, realm));
    provider = await admin.identityProviders.findOne({ alias: 'source' });
    await admin.realms.updateConfigEvents(
      { realm },
      { eventsEnabled: true, enabledEventTypes: ['LOGOUT', 'LOGOUT_ERROR'] },
    );
    native = await app.login('one');
  } finally {
    await app.server.close();
  }
  async function add(session, subject = 'member') {
    const db = await connect(storage);
    try {
      const dir = new Directory(db, await realmByName(db, realm));
      const service = new Tokens(dir, issuer);
      return await service.create(
        await dir.get('client', clients.one),
        await dir.get('user', app.id),
        'openid',
        {
          broker: {
            session: brokerKey(provider, 'sid', session),
            subject: brokerKey(provider, 'sub', subject),
          },
        },
      );
    } finally {
      await db.destroy();
    }
  }
  const first = await add('upstream'),
    other = await add('sibling'),
    another = await add('third', 'another');
  const firstApp = await fixture(null, opts);
  const all = await sign({ sid: undefined });
  try {
    const current = firstApp.admin;
    current.setConfig({ realmName: realm });
    const active = async () =>
      new Set((await current.users.listSessions({ id: app.id })).map((row) => row.id));
    assert.equal((await notify(await sign({ sub: 'different' }))).status, 200);
    assert.equal((await active()).size, 4);
    const token = await sign({ sub: undefined });
    const results = await Promise.all([notify(token), notify(token)]);
    assert.deepEqual(
      results.map((r) => r.status),
      [200, 200],
    );
    const ids = await active();
    assert.ok(
      !ids.has(first.id) && ids.has(other.id) && ids.has(another.id) && ids.has(native.tokens.session_state),
    );
    assert.equal((await notify(all)).status, 200);
    assert.equal((await active()).size, 2);
    const events = await current.realms.findEvents({ realm, type: ['LOGOUT'] });
    assert.equal(events.length, 2);
    assert.ok(events.every((e) => e.userId === app.id && e.details.identity_provider === 'source'));
    assert.ok(!JSON.stringify(events).includes(token));
  } finally {
    await firstApp.server.close();
  }
  const after = await add('later');
  const next = await fixture(t, opts);
  next.admin.setConfig({ realmName: realm });
  assert.equal((await notify(all)).status, 200);
  const rows = await next.admin.users.listSessions({ id: app.id });
  assert.ok(rows.some((s) => s.id === after.id));
  assert.equal(rows.length, 3);
  const db = new Database(storage.filename, { readonly: true });
  try {
    const row = db.prepare('select broker_sid,broker_sub,notes from sessions where id=?').get(after.id);
    assert.ok(row.broker_sid && row.broker_sid !== 'later');
    assert.ok(row.broker_sub && row.broker_sub !== 'member');
    assert.equal(row.notes, null);
    assert.ok(
      !JSON.stringify(db.prepare("select * from tickets where kind='broker-logout'").all()).includes(all),
    );
  } finally {
    db.close();
  }
});

test('legacy sessions stay accessible and unbound after migration', async (t) => {
  const storage = await store(t);
  const app = await setup(null, { storage });
  let native;
  try {
    native = await app.login('one');
  } finally {
    await app.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      "DROP INDEX sessions_broker_sid; DROP INDEX sessions_broker_sub; ALTER TABLE sessions DROP COLUMN broker_sid; ALTER TABLE sessions DROP COLUMN broker_sub; ALTER TABLE sessions DROP COLUMN broker_logout; DELETE FROM knex_migrations WHERE name IN ('045-broker-logout','046-upstream-logout')",
    );
  } finally {
    db.close();
  }
  const upgraded = await fixture(t, {
    storage,
    port: Number(new URL(app.baseUrl).port),
    bootstrapAdmin: app.bootstrapAdmin,
  });
  upgraded.admin.setConfig({ realmName: realm });
  const { sign } = await testProvider(upgraded.admin, realm);
  const result = await post(endpoint(app.issuer), { logout_token: await sign({ sid: undefined }) });
  assert.equal(result.status, 200);
  assert.equal((await app.refresh('one', native.tokens)).status, 200);
});

test('provider JWKS rotation and signature checks work with an approved external issuer', async (t) => {
  let jwk,
    requests = 0;
  const remote = createServer((req, res) => {
    requests++;
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ keys: [jwk] }));
  });
  remote.listen(0, '127.0.0.1');
  await once(remote, 'listening');
  t.after(() => new Promise((resolve) => remote.close(resolve)));
  const origin = 'http://127.0.0.1:' + remote.address().port;
  const { admin, baseUrl } = await fixture(t, { identityProviderOrigins: [origin] });
  const config = {
    issuer: origin,
    clientId: 'bridge',
    validateSignature: 'false',
    useJwksUrl: 'true',
    jwksUrl: origin + '/keys',
  };
  await admin.identityProviders.create({
    alias: 'remote',
    providerId: 'keycloak-oidc',
    enabled: true,
    config,
  });
  const notify = (token) => post(endpoint(baseUrl + '/realms/master'), { logout_token: token });
  const rotate = async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256');
    const kid = randomUUID();
    jwk = { ...(await exportJWK(publicKey)), kid, alg: 'RS256', use: 'sig' };
    return async () =>
      new SignJWT({ iss: origin, aud: 'bridge', events: { [logoutEvent]: {} }, sid: 'remote' })
        .setProtectedHeader({ alg: 'RS256', typ: 'logout+jwt', kid })
        .setIssuedAt()
        .setExpirationTime('2m')
        .setJti(randomUUID())
        .sign(privateKey);
  };
  const first = await rotate();
  assert.equal((await notify(await first())).status, 200);
  assert.equal((await notify(await first())).status, 200);
  assert.equal(requests, 1);
  const second = await rotate();
  assert.equal((await notify(await second())).status, 200);
  assert.equal(requests, 2);
  assert.equal((await notify(await first())).status, 400);
});

test('broker logout verifies the configured key even when login signature validation is disabled', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { provider, sign } = await testProvider(admin, 'master');
  const url = endpoint(baseUrl + '/realms/master');
  const token = await sign();
  assert.equal((await post(url, { logout_token: token })).status, 200);
  const { provider: replacement } = await testProvider((await fixture(t)).admin, 'master');
  await admin.identityProviders.update(
    { alias: provider.alias },
    {
      ...provider,
      config: {
        ...provider.config,
        validateSignature: 'false',
        publicKeySignatureVerifier: replacement.config.publicKeySignatureVerifier,
      },
    },
  );
  assert.equal((await post(url, { logout_token: token })).status, 400);
  const bad = await post(
    url,
    new URLSearchParams([
      ['logout_token', token],
      ['logout_token', token],
    ]),
  );
  assert.equal(bad.status, 400);
});
