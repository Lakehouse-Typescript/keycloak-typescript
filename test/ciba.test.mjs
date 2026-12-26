import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { fixture } from './fixture.mjs';
import {
  cibaContract,
  cibaConcurrency,
  cibaFixture,
  channelFixture,
  signer,
  attrs,
  ping,
} from './ciba-contract.mjs';

async function local(t, options = {}) {
  const service = await channelFixture();
  t.after(() => service.close());
  const app = await fixture(t, { ...service.options, clientRequestOrigins: [service.origin], ...options });
  return { ...app, service, ...(await cibaFixture(app.admin, 'teams')) };
}
async function storage(t) {
  const dir = await mkdtemp(join(tmpdir(), 'backchannel-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(dir, 'test.sqlite') };
}
test('Backchannel requests, delivery, consent and registration use the Java contract', async (t) => {
  const service = await channelFixture();
  t.after(() => service.close());
  const {
    baseUrl,
    bootstrapAdmin: { username, password },
  } = await fixture(t, service.options);
  await cibaContract(baseUrl, username, password, service);
});
test('One callback, ping and session across two instances', async (t) => {
  await cibaConcurrency(await storage(t));
});
test('The channel, notification endpoints and signed request origins have separate trust settings', async (t) => {
  for (const cibaAuthenticationChannel of [
    'http://example.org/approve',
    'https://a@example.org/approve',
    'https://example.org/#approval',
  ])
    await assert.rejects(fixture(t, { cibaAuthenticationChannel }));
  const { admin, client, service, start } = await local(t, { cibaNotificationOrigins: [] });
  await admin.clients.update(client, { attributes: ping(service) });
  assert.equal((await start({ client_notification_token: randomUUID() })).error, 'invalid_request');
  assert.equal(service.calls.length, 0);
  await admin.clients.update(client, {
    attributes: { ...attrs, 'ciba.backchannel.token.delivery.mode': 'poll' },
  });
  for (const status of [302, 200, 503]) {
    service.status = status;
    assert.equal((await start()).status, 503);
  }
  assert.deepEqual(
    service.calls.map((x) => x.path),
    Array(3).fill('/approve'),
  );
  const noChannel = await local(t, { cibaAuthenticationChannel: undefined });
  assert.equal((await noChannel.start()).status, 503);
});
test('Pending ping data stays encrypted and expires with the approval', async (t) => {
  const db = await storage(t);
  const { admin, client, start, poll, decide, service } = await local(t, { storage: db });
  await admin.clients.update(client, { attributes: ping(service) });
  const client_notification_token = randomUUID();
  const { auth_req_id } = await start({ client_notification_token });
  const entry = service.calls.at(-1);
  assert.ok(auth_req_id);
  assert.equal(entry.body.client_notification_token, undefined);
  const sql = new Database(db.filename, { readonly: true });
  try {
    const row = sql.prepare('SELECT * FROM devices').get();
    assert.ok(row.ciba);
    for (const value of [auth_req_id, entry.bearer.slice(7), client_notification_token])
      assert.equal(JSON.stringify(row).includes(value), false);
  } finally {
    sql.close();
  }
  assert.equal(await decide('SUCCEED', { bearer: 'Bearer ' + auth_req_id }), 403);
  assert.equal(await decide('PENDING', entry), 400);
  assert.equal(await decide('CANCELLED', entry), 200);
  assert.equal((await poll(auth_req_id)).error, 'access_denied');
  const expired = await start({ client_notification_token, requested_expiry: '0' });
  assert.equal(await decide('SUCCEED', service.calls.at(-1)), 403);
  assert.equal((await poll(expired.auth_req_id)).error, 'expired_token');
});
test('Signed request URI, client policy selection and one-time JWT identifiers', async (t) => {
  const flow = await local(t);
  const { admin, service, rules, auth, endpoint, call } = flow;
  const request_uri = service.origin + '/signed';
  const sign = await signer(admin, flow, { 'request.uris': request_uri });
  await rules('secure-ciba-signed-authn-req', 'secure-ciba-session');
  service.signed = await sign();
  const submit = (fields) => call(endpoint, { ...auth, ...fields });
  assert.equal((await submit({ request_uri: request_uri + '?other' })).error, 'invalid_request');
  assert.equal((await submit({ request_uri, request: service.signed })).error, 'invalid_request');
  assert.equal((await submit({ request_uri })).status, 200);
  assert.equal((await submit({ request: service.signed })).error, 'invalid_request');
  for (const params of [
    { aud: 'other' },
    { iss: 'other' },
    { exp: Math.floor(Date.now() / 1000) + 4000 },
    { iat: Math.floor(Date.now() / 1000) + 60 },
  ]) {
    assert.equal((await submit({ request: await sign(params) })).error, 'invalid_request');
  }
  assert.equal(
    (await submit({ request: await sign({ login_hint: undefined }), login_hint: 'alice' })).error,
    'invalid_request',
  );
  assert.equal(
    (await submit({ request: await sign({ login_hint: null }), login_hint: 'alice' })).error,
    'invalid_request',
  );
  assert.equal((await submit({ request: await sign(), custom: 'extra' })).error, 'invalid_request');
  assert.equal(service.calls.length, 1);
});
test('Approval binds the authenticated client, protocol, user and current policy', async (t) => {
  const { admin, client, user, auth, start, service, poll, decide, rules, call, root } = await local(t);
  await admin.clients.create({ clientId: 'other', secret: auth.client_secret, attributes: attrs });
  await admin.clients.update(client, {
    attributes: { ...attrs, 'oauth2.device.authorization.grant.enabled': 'true' },
  });
  const pending = await start();
  assert.equal((await poll(pending.auth_req_id, root, { client_id: 'other' })).error, 'invalid_grant');
  assert.equal(
    (
      await call(root + 'token', {
        ...auth,
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        device_code: pending.auth_req_id,
      })
    ).error,
    'invalid_grant',
  );
  assert.equal(await decide('SUCCEED', service.calls.at(-1)), 200);
  await admin.users.update({ id: user.id }, { enabled: false });
  assert.equal((await poll(pending.auth_req_id)).error, 'invalid_grant');
  await admin.users.update({ id: user.id }, { enabled: true });
  const next = await start();
  assert.equal(await decide('SUCCEED', service.calls.at(-1)), 200);
  await rules('secure-ciba-session');
  assert.equal((await poll(next.auth_req_id)).error, 'invalid_grant');
  const last = await start({ binding_message: 'check' });
  assert.equal(await decide('SUCCEED', service.calls.at(-1)), 200);
  await admin.clients.update(client, { attributes: { 'oidc.ciba.grant.enabled': 'false' } });
  assert.equal((await poll(last.auth_req_id)).error, 'invalid_grant');
  assert.equal((await admin.users.listSessions({ id: user.id })).length, 0);
});

test('Realm ping defaults only require a notification endpoint from participating clients', async (t) => {
  const { admin, client, service, start, decide, poll, user } = await local(t);
  await admin.realms.update({ realm: 'teams' }, { attributes: { cibaBackchannelTokenDeliveryMode: 'ping' } });
  assert.ok((await admin.clients.create({ clientId: 'browser', publicClient: true })).id);
  assert.equal((await start({ client_notification_token: randomUUID() })).error, 'invalid_request');
  await admin.clients.update(client, {
    consentRequired: true,
    attributes: { ...attrs, 'ciba.backchannel.client.notification.endpoint': service.origin + '/notify' },
  });
  const { auth_req_id } = await start({ client_notification_token: randomUUID() });
  const approval = service.calls.at(-1);
  assert.equal(approval.body.is_consent_required, true);
  assert.deepEqual(await admin.users.listConsents({ id: user.id }), []);
  service.notify = 502;
  assert.equal(await decide('SUCCEED', approval), 400);
  assert.equal(await decide('SUCCEED', approval), 403);
  assert.equal(service.calls.length, 2);
  assert.equal((await poll(auth_req_id)).status, 200);
  assert.ok((await admin.users.listConsents({ id: user.id })).some((c) => c.clientId === 'reader'));
});

test('Upgrades retain pending device codes and restarts retain backchannel decisions', async (t) => {
  const db = await storage(t);
  const service = await channelFixture();
  t.after(() => service.close());
  const first = await fixture(null, { storage: db, ...service.options });
  const options = {
    storage: db,
    bootstrapAdmin: first.bootstrapAdmin,
    port: Number(new URL(first.baseUrl).port),
    ...service.options,
  };
  let flow, device;
  try {
    flow = await cibaFixture(first.admin, 'upgrade');
    await first.admin.clients.update(flow.client, {
      attributes: { ...attrs, 'oauth2.device.authorization.grant.enabled': 'true' },
    });
    device = await flow.call(flow.root + 'auth/device', { ...flow.auth, scope: 'openid' });
    assert.ok(device.device_code);
  } finally {
    await first.server.close();
  }
  // Recreate the previous device schema with a real outstanding request.
  const sql = new Database(db.filename);
  try {
    sql.exec("alter table devices drop column ciba; delete from knex_migrations where name='057-ciba'");
  } finally {
    sql.close();
  }
  const upgraded = await fixture(null, options);
  let handle;
  try {
    const result = await flow.call(flow.root + 'token', {
      ...flow.auth,
      device_code: device.device_code,
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    });
    assert.equal(result.error, 'authorization_pending');
    assert.equal((await flow.poll(device.device_code)).error, 'invalid_grant');
    handle = (await flow.start()).auth_req_id;
    assert.ok(handle);
  } finally {
    await upgraded.server.close();
  }
  const pending = await fixture(null, options);
  try {
    assert.equal(await flow.decide('SUCCEED', service.calls.at(-1)), 200);
  } finally {
    await pending.server.close();
  }
  await fixture(t, options);
  assert.equal((await flow.poll(handle)).status, 200);
  assert.equal((await flow.poll(handle)).error, 'invalid_grant');
});
