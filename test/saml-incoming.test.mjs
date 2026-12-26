import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { fixture, tenant, post } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { hidden } from './saml-frontchannel-contract.mjs';
import {
  artifactReceiver,
  authentication,
  incomingContract,
  logoutMessage,
  signMessage,
} from './saml-incoming-contract.mjs';

async function start(t, approved = true) {
  const receiver = await artifactReceiver();
  t.after(async () => {
    await receiver.close();
    assert.deepEqual(receiver.errors, []);
  });
  const server = await fixture(t, { clientRequestOrigins: approved ? [receiver.origin] : [] });
  return { receiver, ...server };
}
async function setup(t, approved = true) {
  const ctx = await start(t, approved);
  const alice = await tenant(ctx.admin);
  const issuer = ctx.baseUrl + '/realms/teams';
  const app = await ctx.receiver.register(ctx.admin, issuer);
  return { ...ctx, issuer, app, alice };
}

test('Application-issued artifacts interoperate with GET, signed POST, and signed logout', async (t) => {
  const ctx = await start(t);
  await incomingContract(ctx.receiver, ctx);
});

test('Artifact selection requires an approved resolver, one binding and the registered source', async (t) => {
  const { receiver, app } = await setup(t, false);
  const SAMLart = receiver.offer(app, signMessage(authentication(app), app));
  assert.equal((await post(app.entryPoint, { SAMLart })).status, 400);
  assert.equal(receiver.received.length, 0);
  const approved = await setup(t);
  const valid = approved.receiver.offer(approved.app, authentication(approved.app));
  const bad = Buffer.from(valid, 'base64');
  bad[1] = 3;
  for (const fields of [
    { SAMLart },
    { SAMLart: 'AA==' },
    { SAMLart: bad.toString('base64') },
    { SAMLart: valid, SAMLRequest: 'Zm9v' },
    { SAMLart: valid, SAMLResponse: 'Zm9v' },
    { SAMLart: valid, Signature: 'Zm9v' },
    { SAMLart: valid, RelayState: 'é'.repeat(41) },
  ])
    assert.equal((await post(approved.app.entryPoint, fields)).status, 400);
  assert.equal(approved.receiver.received.length, 0);
});

test('Resolver response correlation, timestamps, issuer and both message signatures are enforced', async (t) => {
  const { receiver, app, admin } = await setup(t);
  const xml = authentication(app);
  const signed = signMessage(xml, app);
  for (const [body, mode] of [
    [signed, 'issuer'],
    [signed, 'correlation'],
    [signed, 'stale'],
    [signed, 'denied'],
    [signed, 'changed'],
    [xml, 'unsigned'],
    [xml],
    [''],
    [signed + signMessage(authentication(app), app)],
    [signMessage(xml.replace(app.entity + '</saml:Issuer>', 'other</saml:Issuer>'), app)],
    [signed.replace('HTTP-POST', 'HTTP-Redirect')],
  ]) {
    const SAMLart = receiver.offer(app, body, mode);
    assert.equal((await post(app.entryPoint, { SAMLart })).status, 400, mode);
  }
  const SAMLart = receiver.offer(app, signed, 'normal', async () =>
    admin.clients.update(app.ref, { ...app.provider, enabled: false }),
  );
  assert.equal((await post(app.entryPoint, { SAMLart })).status, 400);
});

test('Artifact redemption and the resolved request ID each have a single winner', async (t) => {
  const { receiver, app } = await setup(t);
  const signed = signMessage(authentication(app), app);
  const SAMLart = receiver.offer(app, signed);
  const url = app.entryPoint + '?' + new URLSearchParams({ SAMLart });
  const results = await Promise.all([fetch(url), fetch(url)]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 400]);
  assert.equal(receiver.received.length, 1);
  assert.equal((await post(app.entryPoint, { SAMLart: receiver.offer(app, signed) })).status, 400);
});

test('A browser POST restores its cookie before redeeming a logout response from a second application', async (t) => {
  const { receiver, app, admin, issuer, alice } = await setup(t);
  const shipping = await receiver.register(admin, issuer, 'shipping');
  const a = await app.login(alice);
  const b = await shipping.login(alice, a.cookie);
  const logout = await post(
    app.entryPoint,
    { SAMLart: receiver.offer(app, logoutMessage(app, a.profile)), RelayState: 'orders' },
    { cookie: a.cookie },
  );
  assert.equal(logout.status, 200);
  const request = await shipping.read(hidden(await logout.text()), b.profile);
  const answer = Buffer.from(shipping.answer(request).SAMLResponse, 'base64').toString();
  const SAMLart = receiver.offer(shipping, answer);
  const fields = { SAMLart };
  const browser = await post(app.entryPoint, fields, { accept: 'text/html' });
  assert.equal(browser.status, 200);
  const step = hidden(await browser.text());
  assert.deepEqual(step, { SAMLart, kc_continue: '1' });
  assert.equal(receiver.received.length, 1);
  const headers = { cookie: cookie(logout), accept: 'text/html' };
  const result = await post(app.entryPoint, step, headers);
  assert.equal(result.status, 200);
  const final = hidden(await result.text());
  assert.equal(final.RelayState, 'orders');
  assert.ok((await app.sp.validatePostResponseAsync(final)).loggedOut);
  assert.equal((await post(app.entryPoint, step, headers)).status, 400);
  assert.equal(receiver.received.length, 2);
  assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
});

test('Migration preserves an open sign-in and maintains the source across rename and deletion', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'saml-source-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'server.sqlite') };
  const receiver = await artifactReceiver();
  t.after(receiver.close);
  const options = { storage, clientRequestOrigins: [receiver.origin] };
  const first = await fixture(null, options);
  const db = new Database(storage.filename);
  t.after(() => db.close());
  let app, alice, page;
  try {
    alice = await tenant(first.admin);
    app = await receiver.register(first.admin, first.baseUrl + '/realms/teams');
    const row = db.prepare('SELECT data FROM entities WHERE id=?').get(app.ref.id);
    const old = JSON.parse(row.data);
    delete old.attributes['saml.artifact.binding.identifier'];
    db.prepare('UPDATE entities SET data=? WHERE id=?').run(JSON.stringify(old), app.ref.id);
    page = await fetch(await app.sp.getAuthorizeUrlAsync('login', {}));
    assert.equal(page.status, 200);
    await page.clone().text();
  } finally {
    await first.server.close();
  }
  db.exec("DROP TABLE saml_sources; DELETE FROM knex_migrations WHERE name='054-saml-artifact-sources'");
  const { admin } = await fixture(t, {
    ...options,
    bootstrapAdmin: first.bootstrapAdmin,
    port: Number(new URL(first.baseUrl).port),
  });
  admin.setConfig({ realmName: 'teams' });
  const login = await submit(page, { username: 'alice', password: alice.password });
  assert.equal(login.status, 200);
  assert.equal((await app.authenticate(hidden(await login.text()))).nameID, 'alice@example.org');
  const indexed = () =>
    db.prepare('SELECT source FROM saml_sources WHERE client_id=?').get(app.ref.id)?.source;
  const original = indexed();
  assert.equal(original.length, 40);
  assert.equal(
    (await admin.clients.findOne(app.ref)).attributes['saml.artifact.binding.identifier'],
    Buffer.from(original, 'hex').toString('base64'),
  );
  const check = async () =>
    post(app.entryPoint, { SAMLart: receiver.offer(app, signMessage(authentication(app), app)) });
  assert.equal((await check()).status, 200);
  const clientId = app.entity + '/new';
  await admin.clients.update(app.ref, { ...app.provider, clientId });
  assert.notEqual(indexed(), original);
  assert.equal((await check()).status, 400);
  app.entity = clientId;
  assert.equal((await check()).status, 200);
  await admin.clients.del(app.ref);
  assert.equal(indexed(), undefined);
  assert.equal((await check()).status, 400);
  assert.equal(receiver.received.length, 2);
  assert.deepEqual(receiver.errors, []);
});
