import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { connect } from '../dist/database.js';
import { realmByName, Directory } from '../dist/model.js';
import { LogoutBatch } from '../dist/sessions/backchannel-logout.js';
import { submit } from './forms.mjs';
import { setup, realm, redirect_uri, success } from './session-fixture.mjs';

async function receiver(t, { allow = true, options = {}, settings = () => ({}), respond } = {}) {
  const received = [],
    errors = [];
  const server = createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    const token = new URLSearchParams(body).get('logout_token');
    received.push({ path: req.url, token });
    if (respond) await respond(req, res, app);
    else res.writeHead(204).end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const origin = 'http://127.0.0.1:' + server.address().port;
  const app = await setup(
    t,
    {
      workflowIntervalMs: 0,
      clientAdminOrigins: allow ? [origin] : [],
      identityProviderOrigins: [origin],
      onError: (e) => errors.push(e.message),
      ...options,
    },
    (client) => {
      const { url = '/' + client, frontchannelLogout = false } = settings(client, origin);
      return {
        rootUrl: origin,
        frontchannelLogout,
        attributes: { 'backchannel.logout.url': url, 'backchannel.logout.session.required': 'true' },
      };
    },
  );
  const keys = createLocalJWKSet(await (await fetch(app.issuer + '/protocol/openid-connect/certs')).json());
  async function check(audience, sid, path = '/' + audience) {
    const message = received.shift();
    assert.equal(message?.path, path);
    const { payload } = await jwtVerify(message.token, keys, {
      issuer: app.issuer,
      audience,
      algorithms: ['RS256'],
      typ: 'logout+jwt',
    });
    assert.equal(payload.sub, app.id);
    assert.equal(payload.sid, sid);
    assert.deepEqual(payload.events, { 'http://schemas.openid.net/event/backchannel-logout': {} });
    assert.equal(received.length, 0);
  }
  return { ...app, origin, received, errors, check, logout: () => app.admin.users.logout({ id: app.id }) };
}

test('concurrent logout sends one signed notification after committing the session deletion', async (t) => {
  const counts = [];
  const app = await receiver(t, {
    settings: () => ({ url: '/one?app=portal' }),
    respond: async (_, res, app) => {
      counts.push((await app.sessions()).length);
      res.writeHead(200).end();
    },
  });
  const grant = await success(await app.grant());
  await Promise.all([app.logout(), app.logout()]);
  await app.check('one', grant.session_state, '/one?app=portal');
  assert.deepEqual(counts, [0]);
  assert.deepEqual(app.errors, []);
});

test('external identity provider approval alone does not authorize logout destinations', async (t) => {
  const app = await receiver(t, { allow: false });
  await success(await app.grant());
  await app.logout();
  assert.equal(app.received.length, 0);
  assert.deepEqual(await app.sessions(), []);
});

test('front-channel clients, credentials, fragments and unapproved origins are skipped', async (t) => {
  const app = await receiver(t, {
    settings: (name, origin) =>
      name === 'one' ? { frontchannelLogout: true } : { url: origin + '/two#ignored' },
  });
  for (const client of ['one', 'two']) await success(await app.grant(client));
  await app.logout();
  const urls = [
    app.origin.replace('://', '://user@') + '/one',
    app.origin.replace('127.0.0.1', 'localhost') + '/two',
  ];
  for (const name of ['one', 'two']) {
    const ref = { id: app.clients[name] };
    const c = await app.admin.clients.findOne(ref);
    await app.admin.clients.update(ref, {
      ...c,
      frontchannelLogout: false,
      attributes: { ...c.attributes, 'backchannel.logout.url': urls.shift() },
    });
    await success(await app.grant(name));
  }
  await app.logout();
  assert.equal(app.received.length, 0);
  assert.deepEqual(app.errors, []);
});

test('redirects and delivery errors leave local logout intact and keep diagnostics private', async (t) => {
  const messages = [];
  const app = await receiver(t, {
    settings: (name) => ({ url: '/' + name + '?private=hidden' }),
    options: {
      onError: (e) => {
        messages.push(e.message);
        throw Error('diagnostic service unavailable');
      },
    },
    respond: (req, res) => {
      if (req.url.startsWith('/one')) res.writeHead(302, { location: '/forwarded' }).end();
      else res.writeHead(500).end('unavailable');
    },
  });
  const first = await success(await app.grant());
  await success(await app.grant('two'));
  await app.logout();
  assert.deepEqual(app.received.map((m) => m.path).sort(), ['/one?private=hidden', '/two?private=hidden']);
  assert.deepEqual(
    messages.sort(),
    ['one', 'two'].map((c) => 'Back-channel logout delivery failed for client ' + c),
  );
  assert.equal((await app.refresh('one', first)).status, 400);
  assert.deepEqual(await app.sessions(), []);
});

test('rollback discards staged logout callbacks and retains the session', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'logout-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'realm.sqlite') };
  const app = await receiver(t, { options: { storage } });
  const grant = await success(await app.grant());
  const db = await connect(storage);
  t.after(() => db.destroy());
  const batch = new LogoutBatch(db, app.baseUrl, new Set([app.origin]));
  await assert.rejects(
    db.transaction(async (tx) => {
      const dir = new Directory(tx, await realmByName(tx, realm), batch);
      await dir.logout(app.id);
      assert.equal((await tx('sessions').where({ user_id: app.id })).length, 0);
      throw Error('cancel transaction');
    }),
    /cancel transaction/,
  );
  await batch.send();
  assert.equal(app.received.length, 0);
  await success(await app.refresh('one', grant));
  await app.logout();
  await app.check('one', grant.session_state);
});

test('shared browser grants rotate independently and app logout preserves the remaining sign-in', async (t) => {
  const app = await receiver(t);
  await app.admin.realms.update(
    { realm },
    {
      revokeRefreshToken: true,
      refreshTokenMaxReuse: 0,
      eventsEnabled: true,
      enabledEventTypes: ['REFRESH_TOKEN'],
    },
  );
  const first = await app.login('one'),
    second = await app.login('two', first.identity),
    again = await app.login('one', first.identity);
  const sid = first.tokens.session_state;
  for (const item of [first, second, again]) assert.equal(item.tokens.session_state, sid);
  const a = await success(await app.refresh('one', first.tokens));
  const b = await success(await app.refresh('two', second.tokens));
  const c = await success(await app.refresh('one', again.tokens));
  const close = await fetch(app.issuer + '/account/applications/one/sessions', {
    method: 'DELETE',
    headers: { authorization: 'Bearer ' + b.access_token, accept: 'application/json' },
  });
  assert.equal(close.status, 204);
  await app.check('one', sid);
  for (const grant of [a, c]) assert.equal((await app.refresh('one', grant)).status, 400);
  const renewed = await success(await app.refresh('two', b));
  assert.equal(renewed.session_state, sid);
  const events = await app.admin.realms.findEvents({ realm, type: ['REFRESH_TOKEN'] });
  assert.equal(events.length, 4);
  assert.ok(events.every((e) => e.userId === app.id && e.sessionId === sid));
  await app.admin.realms.deleteSession({ realm, session: sid, isOffline: false });
  await app.check('two', sid);
  assert.equal((await app.refresh('two', renewed)).status, 400);
});

test('workflow suspension retains the grant until an explicit logout notifies the application', async (t) => {
  const app = await receiver(t);
  await app.admin.workflows.create({
    name: 'Disable',
    on: 'user-authenticated',
    steps: [{ uses: 'disable-user' }],
  });
  const login = await success(await app.grant());
  assert.equal(app.received.length, 0);
  assert.equal(await app.server.runWorkflows(), 1);
  assert.equal(app.received.length, 0);
  assert.equal((await app.admin.users.findOne({ id: app.id })).enabled, false);
  assert.equal((await app.refresh('one', login)).status, 400);
  assert.equal((await app.sessions()).length, 1);
  await app.logout();
  await app.check('one', login.session_state);
  await app.admin.users.update({ id: app.id }, { enabled: true });
  assert.equal((await app.refresh('one', login)).status, 400);
});

test('browser confirmation dispatches a signed logout only after approval', async (t) => {
  const app = await receiver(t);
  const { identity, tokens } = await app.login('one');
  const page = await fetch(app.issuer + '/protocol/openid-connect/logout?client_id=one', {
    headers: { cookie: identity },
  });
  assert.equal(page.status, 200);
  assert.equal(app.received.length, 0);
  assert.equal((await submit(page, {}, identity)).status, 200);
  await app.check('one', tokens.session_state);
  assert.equal((await submit(page, {}, identity)).status, 400);
  assert.equal(app.received.length, 0);
});

test('Account deletion commits before delivering the signed logout to a connected application', async (t) => {
  const observations = [];
  const app = await receiver(t, {
    respond: async (_, res, { admin, id }) => {
      observations.push((await admin.users.findOne({ id })) === null);
      res.writeHead(204).end();
    },
  });
  const { admin, id, password, issuer } = app;
  const { tokens } = await app.login('one');
  const api = admin.authenticationManagement,
    alias = 'delete_account';
  await api.updateRequiredAction(
    { alias },
    { ...(await api.getRequiredActionForAlias({ alias })), enabled: true },
  );
  const [account] = await admin.clients.find({ clientId: 'account' });
  const role = await admin.clients.findRole({ id: account.id, roleName: 'delete-account' });
  await admin.users.addClientRoleMappings({ id, clientUniqueId: account.id, roles: [role] });
  const page = await fetch(
    issuer +
      '/protocol/openid-connect/auth?' +
      new URLSearchParams({
        client_id: 'two',
        redirect_uri,
        response_type: 'code',
        scope: 'openid',
        kc_action: alias,
      }),
  );
  const confirmation = await submit(page, { username: 'alice', password });
  const done = await submit(confirmation, { confirm: 'true' });
  assert.equal(done.status, 200);
  await app.check('one', tokens.session_state);
  assert.deepEqual(observations, [true]);
  assert.equal((await app.refresh('one', tokens)).status, 400);
  assert.deepEqual(app.errors, []);
});
