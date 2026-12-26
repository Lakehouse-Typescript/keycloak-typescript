import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { decodeJwt } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';
import { providerType } from './key-contract.mjs';
import { setup, realm, redirect_uri, success } from './session-fixture.mjs';
import { participant, hidden } from './saml-frontchannel-contract.mjs';
import { cookie, submit } from './forms.mjs';

const alias = 'campus';
const get = (url, binding = '') => fetch(url, { redirect: 'manual', headers: { cookie: binding } });
async function example(t, storage) {
  const app = await setup(t, { storage });
  const { admin, baseUrl, issuer, token } = app;
  const source = baseUrl + '/realms/source',
    target = issuer + '/broker/' + alias + '/endpoint';
  const callback = target + '/logout_response';
  const root = issuer + '/protocol/openid-connect/';
  await tenant(admin, 'source');
  const password = randomUUID();
  await admin.users.create({
    username: 'river',
    email: 'river@example.com',
    firstName: 'River',
    lastName: 'Dale',
    emailVerified: true,
    enabled: true,
    credentials: [{ type: 'password', value: password, temporary: false }],
  });
  await admin.clients.create({
    clientId: 'bridge',
    publicClient: true,
    redirectUris: [target],
    attributes: { 'post.logout.redirect.uris': callback },
  });
  admin.setConfig({ realmName: realm });
  const logoutUrl = source + '/protocol/openid-connect/logout';
  const provider = {
    alias,
    enabled: true,
    trustEmail: true,
    providerId: 'oidc',
    config: { clientId: 'bridge', issuer: source, logoutUrl },
  };
  await admin.identityProviders.create(provider);
  const configure = async (config) =>
    admin.identityProviders.update({ alias }, { ...provider, config: { ...provider.config, ...config } });
  async function open() {
    const first = await get(
      root +
        'auth?' +
        new URLSearchParams({
          client_id: 'one',
          scope: 'openid',
          response_type: 'code',
          redirect_uri,
          kc_idp_hint: alias,
        }),
    );
    const remote = await submit(await fetch(first.headers.get('location')), { username: 'river', password });
    const local = await get(remote.headers.get('location'), cookie(first));
    assert.equal(local.status, 302);
    const code = new URL(local.headers.get('location')).searchParams.get('code');
    const result = await success(
      await token('one', { grant_type: 'authorization_code', code, redirect_uri }),
    );
    const identity = cookie(local);
    const end = (binding = identity) =>
      post(
        root + 'logout',
        { id_token_hint: result.id_token, post_logout_redirect_uri: redirect_uri, state: 'return to app' },
        { cookie: binding },
      );
    return { end, identity, result };
  }
  async function leave() {
    const { end, result } = await open();
    const res = await end();
    assert.equal(res.status, 302);
    const upstream = new URL(res.headers.get('location'));
    assert.equal(upstream.origin + upstream.pathname, logoutUrl);
    const q = upstream.searchParams;
    assert.equal(q.get('post_logout_redirect_uri'), callback);
    assert.ok(q.get('state') && q.get('state') !== 'return to app');
    const url = callback + '?state=' + q.get('state');
    const binding = cookie(res);
    return { url, binding, resume: () => get(url, binding), q, result };
  }
  return { ...app, callback, configure, open, leave, logoutUrl, root };
}

test('provider returns require this browser, provider and live single-use state even after a second sign-in', async (t) => {
  const { leave, callback, login, refresh } = await example(t);
  const { url, binding, resume } = await leave();
  const fresh = await login('two');
  for (const [request, value] of [
    [url, ''],
    [url, binding + '; ' + fresh.identity],
    [callback, binding],
    [url.replace('/campus/', '/other/'), binding],
    [url + '&error=cancelled', binding],
    [url + '&state=other', binding],
  ]) {
    const res = await get(request, value);
    assert.equal(res.status, 400);
    assert.equal(res.headers.has('location'), false);
    assert.equal(res.headers.has('set-cookie'), false);
  }
  assert.equal((await refresh('two', fresh.tokens)).status, 200);
  const responses = await Promise.all([resume(), resume()]);
  assert.deepEqual(responses.map((r) => r.status).sort(), [302, 400]);
  assert.equal(
    responses.find((r) => r.status === 302).headers.get('location'),
    redirect_uri + '?state=return+to+app',
  );
  assert.equal((await resume()).status, 400);
});

test('logout rechecks both clients, skips changed provider destinations and protects cookie-free requests', async (t) => {
  const { open, leave, configure, admin, clients, logoutUrl } = await example(t);
  const first = await open();
  await configure({ logoutUrl: logoutUrl + '/changed' });
  const local = redirect_uri + '?state=return+to+app';
  assert.equal((await first.end()).headers.get('location'), local);
  await configure({});
  assert.equal((await (await open()).end('')).headers.get('location'), local);
  const valid = await leave();
  await configure({ logoutUrl: logoutUrl + '/changed' });
  assert.equal((await valid.resume()).status, 400);
  await configure({});
  await admin.clients.update({ id: clients.one }, { attributes: { 'post.logout.redirect.uris': '-' } });
  assert.equal((await valid.resume()).status, 400);
});

test('upstream returns rebuild front-channel frames from the current registered app', async (t) => {
  const { admin, clients, leave } = await example(t);
  const change = (path) =>
    admin.clients.update(
      { id: clients.one },
      { frontchannelLogout: true, attributes: { 'frontchannel.logout.url': 'https://app.example/' + path } },
    );
  await change('before');
  const { resume, result } = await leave();
  await change('after');
  const response = await resume();
  assert.equal(response.status, 200);
  const html = await response.text();
  assert.ok(html.includes('https://app.example/after?sid=' + result.session_state));
  assert.ok(!html.includes('/before'));
  assert.ok(html.includes(redirect_uri + '?state=return+to+app'));
});

test('browser-only logout keeps hints out of offline grants and return tickets', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'upstream-logout-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'test.db') };
  const { open, token, root, configure, admin } = await example(t, storage);
  const db = new Database(storage.filename);
  t.after(() => db.close());
  const { identity, result, end } = await open();
  const row = db.prepare('select * from sessions where id=?').get(result.session_state);
  assert.equal(row.broker_logout.split('.').length, 5);
  assert.deepEqual(JSON.parse(row.notes), { identity_provider: alias, identity_provider_identity: 'river' });
  assert.ok(
    !JSON.stringify(await admin.users.listSessions({ id: decodeJwt(result.id_token).sub })).includes(
      row.broker_logout,
    ),
  );
  const offline = await get(
    root +
      'auth?' +
      new URLSearchParams({
        client_id: 'two',
        response_type: 'code',
        redirect_uri,
        scope: 'openid offline_access',
      }),
    identity,
  );
  const code = new URL(offline.headers.get('location')).searchParams.get('code');
  await success(await token('two', { grant_type: 'authorization_code', code, redirect_uri }));
  const grant = db.prepare('select * from sessions where offline_scope_id is not null').get();
  assert.equal(grant.broker_logout, null);
  assert.equal(grant.broker_sub, row.broker_sub);
  const response = await end();
  const hint = new URL(response.headers.get('location')).searchParams.get('id_token_hint');
  assert.ok(hint && !row.broker_logout.includes(hint));
  const tickets = JSON.stringify(db.prepare('select payload from tickets').all());
  assert.ok(
    !tickets.includes(hint) && !tickets.includes(row.broker_logout) && !tickets.includes(result.id_token),
  );
  db.prepare("update tickets set expires=0 where kind='logout-return'").run();
  const upstream = new URL(response.headers.get('location')).searchParams;
  assert.equal(
    (
      await get(
        upstream.get('post_logout_redirect_uri') + '?state=' + upstream.get('state'),
        cookie(response),
      )
    ).status,
    400,
  );
  await configure({ sendIdTokenOnLogout: 'false', sendClientIdOnLogout: 'true' });
  const noHint = await open();
  await configure({ sendIdTokenOnLogout: 'true', sendClientIdOnLogout: 'true' });
  const q = new URL((await noHint.end()).headers.get('location')).searchParams;
  assert.equal(q.get('client_id'), 'bridge');
  assert.equal(q.has('id_token_hint'), false);
});

test('restart preserves logout, including a pending return, while a retired AES key falls back to local logout', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'provider-return-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'test.db') };
  const app = await example(null, storage);
  const options = { storage, port: Number(new URL(app.baseUrl).port), bootstrapAdmin: app.bootstrapAdmin };
  let first, second, rotated;
  try {
    first = await app.leave();
    second = await app.open();
    const { id: parentId } = await app.admin.realms.findOne({ realm });
    const key = await app.admin.components.create({
      providerType,
      providerId: 'aes-generated',
      name: 'new-aes',
      parentId,
      config: { priority: ['200'], secretSize: ['24'] },
    });
    rotated = await app.open();
    await app.admin.components.del(key);
  } finally {
    await app.server.close();
  }
  await fixture(t, options);
  const local = redirect_uri + '?state=return+to+app';
  assert.equal((await first.resume()).headers.get('location'), local);
  const upstream = new URL((await second.end()).headers.get('location'));
  assert.ok(upstream.searchParams.get('id_token_hint'));
  assert.equal((await rotated.end()).headers.get('location'), local);
});

test('provider browser logout is restricted to approved destinations at sign-in and sign-out', async (t) => {
  const { open, configure, logoutUrl } = await example(t);
  for (const url of [
    'https://other.example.org/logout',
    logoutUrl + '?callback=other',
    logoutUrl + '#fragment',
    logoutUrl.replace('/source/', '/other/'),
    '',
  ]) {
    await configure({ logoutUrl: url });
    const browser = await open();
    await configure({});
    const redirect = await browser.end();
    assert.equal(redirect.headers.get('location'), redirect_uri + '?state=return+to+app');
  }
});

test('A brokered sign-in returns from the upstream provider through SAML logout to either initiating protocol', async (t) => {
  const { admin, issuer, open, callback, logoutUrl } = await example(t);
  const first = await participant(admin, issuer, 'https://portal.example.org', 'orders');
  const other = await participant(admin, issuer, 'https://portal.example.org', 'shipping');
  for (const saml of [true, false]) {
    const { end, identity } = await open();
    const initiator = saml && (await first.login(null, identity));
    const linked = await other.login(null, identity);
    const start = saml
      ? await get(await first.sp.getLogoutUrlAsync(initiator.profile, 'orders state', {}), identity)
      : await end();
    assert.equal(start.status, 302);
    const upstream = new URL(start.headers.get('location'));
    assert.equal(upstream.origin + upstream.pathname, logoutUrl);
    const state = upstream.searchParams.get('state');
    assert.equal(upstream.searchParams.get('post_logout_redirect_uri'), callback);
    const resumed = await get(callback + '?state=' + state, cookie(start));
    assert.equal(resumed.status, 200);
    const request = await other.read(hidden(await resumed.text()), linked.profile);
    const finish = await post(other.entryPoint, other.answer(request), { cookie: cookie(resumed) });
    if (saml) {
      assert.equal(finish.status, 200);
      const data = hidden(await finish.text());
      assert.equal(data.RelayState, 'orders state');
      assert.ok((await first.sp.validatePostResponseAsync(data)).loggedOut);
    } else {
      assert.equal(finish.status, 302);
      assert.equal(finish.headers.get('location'), redirect_uri + '?state=return+to+app');
    }
  }
});
