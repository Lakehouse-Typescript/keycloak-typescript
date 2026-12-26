import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { fixture } from './fixture.mjs';
import { receiver, samlBackchannelContract } from './saml-backchannel-contract.mjs';

async function setup(t, options = {}) {
  const app = await receiver();
  t.after(app.close);
  const errors = [];
  const server = await fixture(t, {
    clientAdminOrigins: [app.origin],
    onError: (e) => errors.push(e.message),
    ...options,
  });
  return { app, server, errors };
}
test('Signed SOAP logout uses the original NameID and prefers SOAP over the legacy POST endpoint', async (t) => {
  const { app, server, errors } = await setup(t);
  await samlBackchannelContract(app, server);
  assert.deepEqual(errors, []);
});
test('Concurrent sign-out sends one SOAP notification per SessionIndex after the transaction commits', async (t) => {
  const { app, server, errors } = await setup(t);
  const { login, alice, logout, check } = await app.setup(server, 'teams');
  const sessions = () => server.admin.users.listSessions({ id: alice.id });
  const first = await login(),
    second = await login(first.cookie);
  const counts = [];
  app.respond = async () => counts.push((await sessions()).length);
  await Promise.all([logout(), logout()]);
  assert.deepEqual(counts, [0, 0]);
  assert.notEqual(first.sessionIndex, second.sessionIndex);
  const next = app.received[0].request.getElementsByTagNameNS(
    'urn:oasis:names:tc:SAML:2.0:protocol',
    'SessionIndex',
  )[0].textContent;
  for (const item of next === first.sessionIndex ? [first, second] : [second, first]) check(item);
  assert.deepEqual(errors, []);
});
test('A signed service provider logout only notifies other applications in the same sign-in', async (t) => {
  const { app, server, errors } = await setup(t);
  app.responseEntity = app.origin + '/second';
  const { login, sp, alice, provider } = await app.setup(server, 'teams');
  const first = await login();
  await server.admin.clients.create({
    ...provider,
    clientId: app.responseEntity,
    attributes: {
      ...provider.attributes,
      saml_idp_initiated_sso_url_name: 'second',
      saml_single_logout_service_url_soap: app.origin + '/soap',
    },
  });
  const page = await fetch(server.baseUrl + '/realms/teams/protocol/saml/clients/second', {
    headers: { cookie: first.cookie },
  });
  assert.equal(page.status, 200);
  assert.match(await page.text(), /name="SAMLResponse"/);
  const logout = await sp.getLogoutUrlAsync(first, 'finish', {});
  const result = await fetch(logout, { headers: { cookie: first.cookie }, redirect: 'manual' });
  assert.equal(result.status, 200);
  assert.match(await result.text(), /name="SAMLResponse"/);
  assert.equal(app.received.length, 1);
  assert.equal(app.received[0].path, '/soap');
  assert.notEqual(
    app.received[0].request.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:protocol', 'SessionIndex')[0]
      .textContent,
    first.sessionIndex,
  );
  assert.deepEqual(await server.admin.users.listSessions({ id: alice.id }), []);
  assert.deepEqual(errors, []);
});
test('SOAP errors and redirects leave local logout committed and never trigger a fallback POST', async (t) => {
  const { app, server, errors } = await setup(t);
  const { login, logout, check, alice } = await app.setup(server, 'teams');
  for (const mode of ['unsigned', 'correlation', 'issuer', 'denied', 'redirect']) {
    app.mode = mode;
    const session = await login();
    await logout();
    check(session);
    assert.equal(app.received.length, 0);
    assert.deepEqual(errors.splice(0), ['Back-channel logout delivery failed for client ' + app.entity]);
    assert.deepEqual(await server.admin.users.listSessions({ id: alice.id }), []);
  }
});
test('Unapproved origins, newly configured destinations and front-channel clients skip server callbacks', async (t) => {
  const { app, server, errors } = await setup(t);
  const { login, logout, ref } = await app.setup(server, 'teams');
  const update = (url, frontchannelLogout = false) =>
    server.admin.clients.update(ref, {
      frontchannelLogout,
      attributes: { saml_single_logout_service_url_soap: url },
    });
  await login();
  await update(app.origin + '/other');
  await logout();
  await update(app.origin.replace('127.0.0.1', 'localhost') + '/soap');
  await login();
  await logout();
  await update(app.origin + '/soap', true);
  await login();
  await logout();
  assert.deepEqual(app.received, []);
  assert.deepEqual(errors, []);
});
test('An encrypted logout binding survives restart and pre-migration sessions still close locally', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'saml-logout-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const app = await receiver();
  t.after(app.close);
  const storage = { type: 'sqlite', filename: join(dir, 'realm.sqlite') };
  const options = { storage, clientAdminOrigins: [app.origin] };
  const first = await fixture(null, options);
  let ctx;
  try {
    ctx = await app.setup(first, 'teams');
    await ctx.login();
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  t.after(() => db.close());
  db.exec(
    "ALTER TABLE saml_sessions DROP COLUMN logout_binding; DELETE FROM knex_migrations WHERE name='053-saml-logout'",
  );
  Object.assign(options, { bootstrapAdmin: first.bootstrapAdmin, port: Number(new URL(first.baseUrl).port) });
  const second = await fixture(null, options);
  let profile;
  try {
    await ctx.logout();
    assert.equal(app.received.length, 0);
    profile = await ctx.login();
    const row = db.prepare('select * from saml_sessions').get();
    assert.equal(row.logout_binding.split('.').length, 5);
    assert.ok(!JSON.stringify(row).includes(profile.nameID));
  } finally {
    await second.server.close();
  }
  await fixture(t, options);
  await ctx.logout();
  ctx.check(profile);
  assert.equal(db.prepare('select count(*) n from saml_sessions').get().n, 0);
});
