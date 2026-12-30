import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LogoutBatch } from '../dist/sessions/backchannel-logout.js';
import { brokerKey } from '../dist/broker/broker-client.js';
import { saveConsent } from '../dist/account/consent.js';
import { connect } from '../dist/database.js';
import { Directory, realmByName } from '../dist/model.js';
import { Tokens } from '../dist/oidc/tokens.js';
import { sealLogout } from '../dist/broker/upstream-logout.js';
import { testProvider } from './broker-logout-contract.mjs';
import { post } from './fixture.mjs';
import { setup, realm, redirect_uri, success } from './session-fixture.mjs';

async function receiver(t) {
  const folder = await mkdtemp(join(tmpdir(), 'provider-backchannel-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'db.sqlite') };
  const db = await connect(storage);
  t.after(() => db.destroy());
  const errors = [],
    seen = [];
  let status = 204;
  const http = createServer(async (req, res) => {
    const url = new URL(req.url, origin);
    const remaining = await db('sessions')
      .where({ sign_in: url.searchParams.get('state') })
      .orWhere({ id: url.searchParams.get('state') })
      .first('id');
    seen.push({
      path: url.pathname,
      method: req.method,
      fields: url.searchParams,
      remaining: !!remaining,
      cookie: req.headers.cookie,
    });
    if (status === 302) res.setHeader('location', origin + '/unexpected');
    res.writeHead(status).end();
  });
  http.listen(0, '127.0.0.1');
  await once(http, 'listening');
  t.after(() => new Promise((resolve) => http.close(resolve)));
  const origin = 'http://127.0.0.1:' + http.address().port;
  const app = await setup(t, {
    storage,
    identityProviderOrigins: [origin],
    onError: (e) => errors.push(e.message),
  });
  const { admin, issuer, clients, id } = app;
  const { provider, sign } = await testProvider(admin, realm);
  const source = origin + '/source',
    logoutUrl = source + '/logout';
  const update = async (options) =>
    admin.identityProviders.update(
      { alias: provider.alias },
      {
        ...provider,
        config: {
          ...provider.config,
          issuer: source,
          authorizationUrl: source + '/auth',
          tokenUrl: source + '/token',
          logoutUrl,
          backchannelSupported: 'true',
          sendClientIdOnLogout: 'true',
          ...options,
        },
      },
    );
  await update({});
  const dir = new Directory(db, await realmByName(db, realm));
  const origins = new Set([origin]);
  const tokens = new Tokens(dir, issuer, undefined, origins);
  const attach = async (both = false) => {
    const p = await admin.identityProviders.findOne({ alias: provider.alias });
    const hint = randomUUID();
    const subject = brokerKey(p, 'sub', 'member');
    const broker = {
      subject,
      session: brokerKey(p, 'sid', 'upstream'),
      logout: await sealLogout(tokens, p, subject, hint),
    };
    const sso = randomUUID();
    const user = await dir.get('user', id);
    const primary = await tokens.create(await dir.get('client', clients.one), user, 'openid', {
      broker,
      sso,
    });
    if (both)
      await tokens.create(await dir.get('client', clients.two), user, 'openid', {
        existingSession: primary.id,
        sso,
      });
    return { sid: primary.id, hint };
  };
  const incoming = async () =>
    post(issuer + '/protocol/openid-connect/logout/backchannel-logout', {
      logout_token: await sign({ iss: source }),
    });
  return {
    ...app,
    db,
    seen,
    errors,
    attach,
    update,
    origins,
    incoming,
    logoutUrl,
    respond: (code) => {
      status = code;
    },
    logout: () => admin.users.logout({ id }),
  };
}

test('concurrent administrator logout sends one provider GET per committed sign-in without application origins', async (t) => {
  const app = await receiver(t);
  const sessions = [await app.attach(true), await app.attach()];
  await Promise.all([app.logout(), app.logout()]);
  assert.equal(app.seen.length, 2);
  for (const { sid, hint } of sessions) {
    const m = app.seen.find((m) => m.fields.get('state') === sid);
    assert.ok(m && !m.remaining && m.cookie === undefined);
    assert.equal(m.method, 'GET');
    assert.equal(m.path, '/source/logout');
    assert.deepEqual([...m.fields.keys()].sort(), ['client_id', 'id_token_hint', 'state']);
    assert.equal(m.fields.get('client_id'), 'bridge');
    assert.ok(m.fields.get('id_token_hint') === hint);
  }
  assert.deepEqual(app.errors, []);
});

test('a rollback leaves upstream logout unsent and a later configuration change invalidates the staged destination', async (t) => {
  const app = await receiver(t);
  const { db, id } = app;
  const batch = new LogoutBatch(db, app.baseUrl, new Set(), undefined, app.origins);
  await app.attach();
  const remove = async (tx) => new Directory(tx, await realmByName(tx, realm), batch).logout(id, true);
  await assert.rejects(
    db.transaction(async (tx) => {
      await remove(tx);
      throw Error('rollback');
    }),
    /rollback/,
  );
  await batch.send();
  assert.equal(app.seen.length, 0);
  assert.equal((await app.sessions()).length, 1);
  await db.transaction(remove);
  await app.update({ logoutUrl: app.logoutUrl + '/other' });
  await batch.send();
  assert.equal(app.seen.length, 0);
  assert.equal((await app.sessions()).length, 0);
});

test('inbound provider logout and application revocation do not send a logout back to the provider', async (t) => {
  const app = await receiver(t);
  await app.attach(true);
  assert.equal((await app.incoming()).status, 200);
  assert.equal((await app.sessions()).length, 0);
  assert.equal(app.seen.length, 0);
  await app.attach(true);
  const dir = new Directory(app.db, await realmByName(app.db, realm));
  await saveConsent(dir, await dir.get('user', app.id), await dir.get('client', app.clients.one), []);
  await app.admin.users.revokeConsent({ id: app.id, clientId: 'one' });
  assert.equal((await app.sessions()).length, 1);
  assert.equal(app.seen.length, 0);
  await app.logout();
  assert.equal(app.seen.length, 1);
});

test('delivery failures keep local logout successful, redact the hint and never follow provider redirects', async (t) => {
  const app = await receiver(t);
  for (const code of [302, 500]) {
    app.respond(code);
    await app.attach();
    await app.logout();
    assert.equal((await app.sessions()).length, 0);
  }
  assert.deepEqual(
    app.seen.map((m) => m.path),
    ['/source/logout', '/source/logout'],
  );
  assert.deepEqual(app.errors, ['Upstream provider logout delivery failed']);
});

test('offline grants reuse the sign-in ID across renewal and close only the associated online sign-in', async (t) => {
  const app = await setup(t);
  const first = await app.login('one'),
    independent = await app.login('one');
  const { admin, clients, issuer } = app;
  async function offline(client_id) {
    const auth = await fetch(
      issuer +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({
          scope: 'openid offline_access',
          response_type: 'code',
          client_id,
          redirect_uri,
        }),
      { headers: { cookie: first.identity }, redirect: 'manual' },
    );
    const code = new URL(auth.headers.get('location')).searchParams.get('code');
    return success(await app.token(client_id, { grant_type: 'authorization_code', code, redirect_uri }));
  }
  const a = await offline('one'),
    b = await offline('two');
  const sid = first.tokens.session_state;
  assert.ok(a.session_state === sid && b.session_state === sid);
  const next = await success(await app.refresh('one', a));
  assert.ok(next.session_state === sid);
  const stats = (await admin.realms.getClientSessionStats({ realm })).find((c) => c.id === clients.one);
  assert.equal(stats.active, '2');
  assert.equal(stats.offline, '1');
  await admin.realms.deleteSession({ realm, session: sid, isOffline: true });
  for (const [client, grant] of [
    ['one', next],
    ['two', b],
    ['one', first.tokens],
  ])
    assert.equal((await app.refresh(client, grant)).status, 400);
  await success(await app.refresh('one', independent.tokens));
});
