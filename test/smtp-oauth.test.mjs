import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import test from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { deliver, smtpSettings } from '../dist/mail/mail.js';
import { SmtpTokens } from '../dist/mail/smtp-oauth.js';
import { fixture, tenant } from './fixture.mjs';
import { certificates } from './mtls-fixture.mjs';
import { oauthInbox, smtpOAuthContract, mailManager } from './smtp-oauth-contract.mjs';

async function setup(t, options) {
  const inbox = await oauthInbox(options);
  t.after(() => inbox.close());
  const tokens = new SmtpTokens(new Set([inbox.origin]));
  const realm = { id: randomUUID(), smtpServer: inbox.smtpServer };
  const send = (ca) => deliver(realm, 'bob@example.org', 'Subject', 'Body', '<p>Body</p>', { tokens, ca });
  return { ...inbox, realm, tokens, send };
}
const failed = { status: 500, message: 'Failed to send email' };

test('realm SMTP OAuth settings, cache and retry match the reference server', async (t) => {
  const inbox = await setup(t);
  const { baseUrl, bootstrapAdmin } = await fixture(t, { smtpTokenOrigins: [inbox.origin] });
  await smtpOAuthContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password, inbox);
});

test('implicit TLS and STARTTLS verify the mail relay certificate before XOAUTH2', async (t) => {
  const certs = await certificates();
  t.after(certs.cleanup);
  for (const secure of [true, false]) {
    const { stats, encrypted, send } = await setup(t, { tls: certs.server, secure });
    await assert.rejects(send([certs.second]), failed);
    assert.equal(stats.auth, 0);
    await send([certs.ca]);
    assert.deepEqual(encrypted, [true]);
    assert.deepEqual(stats, { requests: 1, auth: 1, messages: 1 });
  }
  const { send, smtpServer, stats } = await setup(t);
  smtpServer.starttls = 'true';
  await assert.rejects(send(), failed);
  assert.equal(stats.auth, 0);
});

test('a challenge refreshes once, persistent rejection evicts the token and DATA failure is final', async (t) => {
  const { controls, stats, send } = await setup(t);
  controls.challenge = true;
  controls.reject = 1;
  await send();
  assert.deepEqual(stats, { requests: 2, auth: 2, messages: 1 });
  controls.reject = 2;
  await assert.rejects(send(), failed);
  assert.deepEqual(stats, { requests: 3, auth: 4, messages: 1 });
  controls.refuseData = true;
  await assert.rejects(send(), failed);
  assert.deepEqual(stats, { requests: 4, auth: 5, messages: 2 });
  controls.refuseData = false;
  await send();
  assert.deepEqual(stats, { requests: 4, auth: 6, messages: 3 });
});

test('simultaneous deliveries share tokens within one realm and refresh on expiry or rotation', async (t) => {
  const { send, stats, realm, tokens, smtpServer } = await setup(t);
  await Promise.all([send(), send(), send()]);
  assert.deepEqual(stats, { requests: 1, auth: 3, messages: 3 });
  const previous = await tokens.acquire(realm);
  await tokens.acquire({ ...realm, id: randomUUID() });
  assert.equal(stats.requests, 2);
  const now = Date.now();
  const clock = t.mock.method(Date, 'now', () => now + 600001);
  try {
    await Promise.all(Array.from({ length: 8 }, () => tokens.acquire(realm)));
    assert.equal(stats.requests, 3);
    await tokens.reject(realm, previous);
    await tokens.acquire(realm);
    assert.equal(stats.requests, 3);
    smtpServer.authTokenScope = 'other';
    await tokens.acquire(realm);
    smtpServer.authTokenClientSecret = randomUUID();
    await tokens.acquire(realm);
    assert.equal(stats.requests, 5);
  } finally {
    clock.mock.restore();
  }
});

test('SMTP token requests require an approved origin, a direct response and a valid bearer token', async (t) => {
  const { realm, stats, controls, send, origin } = await setup(t);
  await assert.rejects(new SmtpTokens(new Set()).acquire(realm));
  assert.equal(stats.requests, 0);
  const invalid = [
    (res) => res.writeHead(307, { location: origin + '/other' }).end(),
    (res) => res.writeHead(401).end('denied'),
    (res) => res.end('x'.repeat(256 * 1024 + 1)),
    (res) => res.end('{'),
    ...[
      {},
      { access_token: 'a\nb' },
      { access_token: 'abc', expires_in: 0 },
      { access_token: 'abc', expires_in: '1h' },
      { access_token: 'abc', token_type: 'other' },
    ].map((body) => (res) => res.end(JSON.stringify(body))),
  ];
  for (const reply of invalid) {
    controls.reply = reply;
    await assert.rejects(send(), failed);
  }
  assert.deepEqual(stats, { requests: invalid.length, auth: 0, messages: 0 });
  controls.reply = undefined;
  await send();
  assert.equal(stats.messages, 1);
});

test('SMTP export masks secrets, masked updates bind to the connection and account overrides stay separate', async (t) => {
  const { smtpServer, origin, stats } = await setup(t);
  const mail = [];
  const { admin } = await fixture(t, {
    smtpTokenOrigins: [origin],
    sendEmail: (message) => mail.push(message),
  });
  const realm = 'mail';
  const { id, password } = await tenant(admin, realm);
  const manager = await mailManager(admin, realm, id, password);
  await admin.realms.update({ realm }, { smtpServer });
  const saved = (await admin.realms.findOne({ realm })).smtpServer;
  const exported = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true });
  assert.ok(exported.smtpServer.authTokenClientSecret === '**********');
  assert.ok(
    !JSON.stringify([exported, await admin.realms.find()]).includes(smtpServer.authTokenClientSecret),
  );
  for (const fields of [
    { host: 'localhost' },
    { authTokenScope: 'new' },
    { authTokenUrl: origin + '/other' },
    { authTokenClientId: 'other' },
  ]) {
    const changed = { ...saved, ...fields };
    await assert.rejects(
      manager.realms.testSMTPConnection({ realm }, changed),
      (e) => e.response?.status === 400,
    );
    await assert.rejects(
      admin.realms.update({ realm }, { smtpServer: changed }),
      (e) => e.response?.status === 400,
    );
  }
  await admin.users.sendVerifyEmail({ id });
  assert.equal(mail.length, 1);
  assert.ok(!JSON.stringify(mail).includes(smtpServer.authTokenClientSecret));
  assert.equal(stats.requests, 0);
  await manager.realms.testSMTPConnection({ realm }, saved);
  assert.equal(stats.messages, 1);
  assert.equal(mail.length, 1);
  await admin.realms.create({ realm: 'imported', smtpServer: exported.smtpServer });
  assert.equal(
    (await admin.realms.findOne({ realm: 'imported' })).smtpServer.authTokenClientSecret,
    undefined,
  );
});

test('SMTP token settings validate URLs, timeouts, identities and transport', () => {
  const settings = {
    auth: 'true',
    authType: 'TOKEN',
    user: 'mail',
    host: 'smtp.example.org',
    starttls: 'true',
    authTokenUrl: 'https://identity.example.org/token',
  };
  assert.equal(smtpSettings(settings).authType, 'TOKEN');
  for (const fields of [
    { starttls: 'false' },
    { user: '' },
    { user: 'a\x01b' },
    { timeout: '0' },
    { connectionTimeout: 'Infinity' },
    { writeTimeout: '-1' },
    ...[
      'http://example.org/token',
      'https://u@example.org/token',
      'https://example.org/token#secret',
      'invalid',
    ].map((authTokenUrl) => ({ authTokenUrl })),
  ]) {
    assert.throws(() => smtpSettings({ ...settings, ...fields }), { status: 400 });
  }
});

test('CLI approves the token origin and trusts the configured SMTP CA for STARTTLS', async (t) => {
  const certs = await certificates();
  t.after(certs.cleanup);
  const inbox = await setup(t, { tls: certs.server });
  const password = randomUUID();
  const child = spawn(process.execPath, [fileURLToPath(new URL('../dist/cli.js', import.meta.url))], {
    env: {
      ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('KC_'))),
      KC_DB_URL: ':memory:',
      KC_HTTP_PORT: '0',
      KC_BOOTSTRAP_ADMIN_USERNAME: 'admin',
      KC_BOOTSTRAP_ADMIN_PASSWORD: password,
      KC_TRUSTSTORE_PATHS: join(certs.folder, 'ca.pem'),
      KC_SMTP_TOKEN_ORIGINS: 'https://example.org, ' + inbox.origin,
    },
  });
  const exit = once(child, 'exit');
  t.after(async () => {
    child.kill();
    await exit;
  });
  const [data] = await Promise.race([
    once(child.stdout, 'data', { signal: AbortSignal.timeout(30000) }),
    exit.then(() => {
      throw Error('CLI ended before listening');
    }),
  ]);
  const baseUrl = data
    .toString()
    .trim()
    .replace(/^Listening on /, '');
  assert.match(baseUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
  await smtpOAuthContract(baseUrl, 'admin', password, inbox);
  assert.deepEqual(inbox.encrypted, [true, true, true, true]);
});
