import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import Database from 'better-sqlite3';
import { post, tenant, fixture } from './fixture.mjs';
import { redirect_uri, realm, setup, success } from './session-fixture.mjs';
import { submit } from './forms.mjs';

const fields = {
  client_id: 'one',
  scope: 'openid email',
  redirect_uri,
  response_type: 'code',
  state: 'expected',
};
const base = (issuer) => issuer + '/protocol/openid-connect/';
const visit = (issuer, values) =>
  fetch(base(issuer) + 'auth?' + new URLSearchParams(values), { redirect: 'manual' });
async function example(t, options) {
  const app = await setup(t, options);
  const secret = (await app.admin.clients.getClientSecret({ id: app.clients.one })).value;
  const push = (values = {}) =>
    post(base(app.issuer) + 'ext/par/request', { ...fields, client_secret: secret, ...values });
  const start = async (values) => {
    const res = await push(values);
    assert.equal(res.status, 201);
    const { request_uri } = await res.json();
    return { client_id: 'one', request_uri };
  };
  const login = (page) => submit(page, { username: 'alice', password: app.password });
  return { ...app, secret, push, start, login };
}
async function store(t) {
  const dir = await mkdtemp(join(tmpdir(), 'par-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(dir, 'par.db') };
}
test('two open forms can compete for one authorization, creating exactly one session and code', async (t) => {
  const app = await example(t);
  const ref = await app.start();
  const pages = await Promise.all([visit(app.issuer, ref), post(base(app.issuer) + 'auth', ref)]);
  assert.deepEqual(
    pages.map((p) => p.status),
    [200, 200],
  );
  const results = await Promise.all(pages.map(app.login));
  assert.deepEqual(results.map((p) => p.status).sort(), [302, 400]);
  const location = new URL(results.find((p) => p.status === 302).headers.get('location'));
  assert.equal(location.searchParams.get('state'), 'expected');
  assert.equal((await app.sessions()).length, 1);
  await success(
    await app.token('one', {
      grant_type: 'authorization_code',
      redirect_uri,
      code: location.searchParams.get('code'),
    }),
  );
  assert.equal((await visit(app.issuer, ref)).status, 400);
});
test('an opened request can finish after the configured deadline while new visits expire', async (t) => {
  const app = await example(t);
  const ref = await app.start();
  const page = await visit(app.issuer, ref);
  const expired = await app.start();
  await app.admin.realms.update({ realm }, { attributes: { parRequestUriLifespan: '1' } });
  const short = await app.start();
  await app.admin.realms.update({ realm }, { attributes: { parRequestUriLifespan: '30' } });
  await delay(1100);
  assert.equal((await visit(app.issuer, short)).status, 400);
  assert.equal((await visit(app.issuer, expired)).status, 200);
  await app.admin.realms.update({ realm }, { attributes: { parRequestUriLifespan: '1' } });
  assert.equal((await visit(app.issuer, ref)).status, 400);
  assert.equal((await app.login(page)).status, 302);
});
test('pushed data stays private across restart and authorization is isolated by realm and client identity', async (t) => {
  const storage = await store(t);
  const app = await example(null, { storage });
  let ref, replace;
  const ignored = randomUUID();
  try {
    assert.equal((await app.push({ client_assertion: ignored })).status, 401);
    ref = await app.start({
      'par.created.time': '0',
      'par.client.id': 'other',

      arbitrary: ignored,
    });
    replace = await app.start();
  } finally {
    await app.server.close();
  }
  const db = new Database(storage.filename, { readonly: true });
  try {
    const raw = JSON.stringify(db.prepare("select * from tickets where kind='par'").all());
    for (const value of [
      ignored,
      app.secret,
      ref.request_uri.split(':').at(-1),
      'client_secret',
      'par.created.time',
    ])
      assert.ok(!raw.includes(value));
  } finally {
    db.close();
  }
  const { admin, baseUrl } = await fixture(t, {
    storage,
    port: Number(new URL(app.baseUrl).port),
    bootstrapAdmin: app.bootstrapAdmin,
  });
  await tenant(admin, 'other');
  await admin.clients.create({ clientId: 'one', redirectUris: [redirect_uri] });
  assert.equal((await visit(baseUrl + '/realms/other', ref)).status, 400);
  admin.setConfig({ realmName: realm });
  assert.equal((await visit(app.issuer, { ...ref, client_id: 'two' })).status, 400);
  assert.equal((await app.login(await visit(app.issuer, ref))).status, 302);
  await admin.clients.del({ id: app.clients.one });
  await admin.clients.create({ clientId: 'one', redirectUris: [redirect_uri] });
  assert.equal((await visit(app.issuer, replace)).status, 400);
});
test('a client and its allowed callback are checked again at the browser and at completion', async (t) => {
  const app = await example(t);
  const ref = await app.start();
  const page = await visit(app.issuer, ref);
  await app.admin.clients.update({ id: app.clients.one }, { redirectUris: ['https://app.example/changed'] });
  assert.equal((await visit(app.issuer, ref)).status, 400);
  assert.equal((await app.login(page)).status, 400);
  assert.equal((await app.sessions()).length, 0);
  await app.admin.clients.update({ id: app.clients.one }, { redirectUris: [redirect_uri] });
  const raw = await visit(app.issuer, fields);
  await app.admin.clients.update(
    { id: app.clients.one },
    { attributes: { 'require.pushed.authorization.requests': 'true' } },
  );
  assert.equal((await app.login(raw)).status, 400);
  assert.equal((await app.login(await visit(app.issuer, ref))).status, 302);
});
test('PAR enforces bounds, protects event details and preserves the URI across failed authentication', async (t) => {
  const app = await example(t);
  await app.admin.realms.updateConfigEvents(
    { realm },
    { eventsEnabled: true, enabledEventTypes: ['PUSHED_AUTHORIZATION_REQUEST_ERROR'] },
  );
  for (const input of [
    { a: 1, b: 2, c: 3, d: 4, e: 5, f: 6 },
    { extra: 'a'.repeat(2001) },
    { request_uri: 'urn:example:x' },
    { request: 'invalid' },
    { dpop_jkt: 'unsupported' },
  ]) {
    const res = await app.push(input);
    assert.equal(res.status, 400);
  }
  const events = await app.admin.realms.findEvents({ realm, type: ['PUSHED_AUTHORIZATION_REQUEST_ERROR'] });
  assert.equal(events.length, 5);
  assert.ok(!JSON.stringify(events).includes(app.secret));
  const ref = await app.start();
  const page = await visit(app.issuer, ref);
  const attempt = await submit(page, { username: 'alice', password: randomUUID() });
  assert.equal(attempt.status, 200);
  assert.equal((await visit(app.issuer, ref)).status, 200);
  assert.equal((await app.login(attempt)).status, 302);
});
