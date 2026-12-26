import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { TOTP } from 'otpauth';
import { fixture, tenant } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';

const realm = 'teams',
  flow = 'Recover access',
  normal = 'reset credentials';
const html = (page) => page.clone().text();
const key = async (page) => (await html(page)).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
const newPassword = () => {
  const password = randomUUID();
  return { 'password-new': password, 'password-confirm': password };
};
const invalid = (e) => e.response?.status === 400;

async function setup(t) {
  const messages = [];
  const { admin, baseUrl } = await fixture(t, {
    sendEmail: (m) => {
      messages.push(m);
    },
  });
  const { id, password } = await tenant(admin, realm);
  await admin.realms.update({ realm }, { resetPasswordAllowed: true, eventsEnabled: true });
  const redirect_uri = 'https://app.example.org/auth';
  await admin.clients.create({ clientId: 'portal', redirectUris: [redirect_uri] });
  const start = () =>
    fetch(
      baseUrl +
        '/realms/' +
        realm +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({
          client_id: 'portal',
          redirect_uri,
          response_type: 'code',
          scope: 'openid email',
        }),
    );
  const request = async (username = 'alice') => {
    const initial = await start();
    const url = (await html(initial)).match(/id="kc-reset-password" href="([^"]+)"/)[1];
    const page = await fetch(url, { headers: { cookie: cookie(initial) } });
    const result = await submit(page, { username });
    assert.equal(result.status, 200);
    return { binding: cookie(page), body: await result.text(), url: messages.shift()?.text.split('\n\n')[1] };
  };
  const credentials = () => admin.users.getCredentials({ id });
  const devices = async () => (await credentials()).filter((d) => d.type === 'otp');
  const enroll = async () => {
    await admin.users.update({ id }, { requiredActions: ['CONFIGURE_TOTP'] });
    const form = await submit(await start(), { username: 'alice', password });
    const otp = new TOTP({ secret: await key(form) });
    assert.equal((await submit(form, { otp: otp.generate(), userLabel: 'Phone' })).status, 302);
    return (await devices())[0].id;
  };
  const api = admin.authenticationManagement;
  const configure = async (mode = 'Remove none', requirement = 'CONDITIONAL', force = 'false') => {
    await api.copyFlow({ flow: normal, newName: flow });
    const steps = await api.getExecutions({ flow });
    const step = (provider) => steps.find((s) => s.providerId === provider);
    const branch = steps.find((s) => s.requirement === 'CONDITIONAL');
    if (requirement !== branch.requirement) await api.updateExecution({ flow }, { ...branch, requirement });
    const mail = await api.createConfig({
      id: step('reset-credential-email').id,
      alias: 'Delivery',
      config: { 'force-login': force, emailResendCooldownSeconds: '0' },
    });
    const otp = await api.createConfig({
      id: step('reset-otp').id,
      alias: 'Replacement',
      config: { action_on_otp_reset_flag: mode },
    });
    await admin.realms.update({ realm }, { resetCredentialsFlow: flow });
    return { mail, otp };
  };
  return { id, admin, api, credentials, devices, request, enroll, configure };
}

test('Default recovery uses a 30 second cooldown, a generic inbox and a single password submission', async (t) => {
  const { request, admin, id } = await setup(t);
  const start = Date.now();
  const clock = t.mock.method(Date, 'now', () => start);
  const absent = await request('unknown');
  const first = await request(' Alice@example.org ');
  assert.equal(first.body, absent.body);
  assert.equal(absent.url, undefined);
  clock.mock.mockImplementation(() => start + 29000);
  assert.equal((await request()).url, undefined);
  clock.mock.mockImplementation(() => start + 30000);
  const second = await request();
  assert.ok(second.url);
  const page = await fetch(first.url);
  assert.match(await html(page), /kc-passwd-update-form/);
  const responses = await Promise.all([
    submit(page, newPassword(), first.binding),
    submit(page, newPassword(), first.binding),
  ]);
  assert.deepEqual(responses.map((r) => r.status).sort(), [302, 400]);
  assert.equal((await fetch(second.url)).status, 400);
  assert.equal((await admin.users.listSessions({ id })).length, 1);
});

test('Selecting one device leaves it usable through failed setup and replaces it only after verification', async (t) => {
  const { enroll, devices, credentials, configure, request, admin, id } = await setup(t);
  const original = await enroll();
  await configure('Remove one');
  const { url, binding } = await request();
  const select = await fetch(url);
  assert.match(await html(select), /kc-otp-reset-form/);
  const password = (await credentials()).find((d) => d.type === 'password');
  assert.equal((await submit(select, { selectedCredentialId: password.id })).status, 400);
  const enrollment = await submit(select, { selectedCredentialId: original });
  assert.equal((await fetch(url)).status, 400);
  const secret = await key(enrollment);
  assert.ok(secret);
  const retry = await submit(enrollment, { otp: 'invalid' });
  assert.equal(await key(retry), secret);
  assert.equal((await devices())[0].id, original);
  const update = await submit(retry, { otp: new TOTP({ secret }).generate(), userLabel: 'Phone' });
  assert.match(await html(update), /kc-passwd-update-form/);
  assert.equal((await devices()).length, 1);
  assert.notEqual((await devices())[0].id, original);
  assert.equal((await submit(update, newPassword(), binding)).status, 302);
  for (const type of ['REMOVE_CREDENTIAL', 'UPDATE_TOTP', 'RESET_PASSWORD']) {
    const events = await admin.realms.findEvents({ realm, type: [type] });
    assert.ok(events.some((e) => e.userId === id));
  }
});

test('Recovery honors action priority, mandatory first enrollment and the originating browser', async (t) => {
  const { admin, api, configure, request, id, devices } = await setup(t);
  const alias = 'UPDATE_PASSWORD';
  await api.updateRequiredAction(
    { alias },
    { ...(await api.getRequiredActionForAlias({ alias })), priority: 1 },
  );
  await configure('Remove all', 'REQUIRED');
  const { url } = await request();
  const page = await fetch(url);
  assert.match(await html(page), /kc-passwd-update-form/);
  const form = await submit(page, newPassword());
  const secret = await key(form);
  assert.ok(secret);
  const done = await submit(form, { otp: new TOTP({ secret }).generate() });
  assert.match(await html(done), /Password updated/);
  assert.equal((await devices()).length, 1);
  assert.deepEqual(await admin.users.listSessions({ id }), []);
});

test('Email links follow the active flow and three failed setup attempts leave every credential intact', async (t) => {
  const { request, api, configure, enroll, credentials, admin } = await setup(t);
  await enroll();
  const { otp } = await configure('Remove all');
  const before = await credentials();
  const sent = await request();
  const page = await fetch(sent.url);
  await api.updateConfig({
    id: otp.id,
    alias: 'Replacement',
    config: { action_on_otp_reset_flag: 'Remove none' },
  });
  assert.equal((await submit(page, { otp: 'invalid' })).status, 400);
  const fresh = await request();
  let form = await fetch(fresh.url);
  for (let i = 0; i < 3; i++) form = await submit(form, { otp: 'invalid' });
  assert.equal(form.status, 400);
  assert.equal((await fetch(fresh.url)).status, 400);
  assert.deepEqual(await credentials(), before);
  const last = await request();
  await admin.realms.update({ realm }, { resetPasswordAllowed: false });
  assert.equal((await fetch(last.url)).status, 400);
});

test('Flow copies transfer with separate configuration and reject incompatible bindings', async (t) => {
  const { admin, api, configure } = await setup(t);
  const { mail, otp } = await configure('Remove one', 'CONDITIONAL', 'true');
  await assert.rejects(admin.realms.update({ realm }, { resetCredentialsFlow: 'browser' }), invalid);
  await assert.rejects(admin.realms.update({ realm }, { browserFlow: flow }), invalid);
  await assert.rejects(
    api.updateConfig({ id: mail.id, alias: 'Delivery', config: { emailResendCooldownSeconds: '-1' } }),
    invalid,
  );
  await assert.rejects(
    api.updateConfig({
      id: otp.id,
      alias: 'Replacement',
      config: { action_on_otp_reset_flag: 'unrecognized' },
    }),
    invalid,
  );
  const snapshot = await admin.realms.export({ realm, exportClients: false, exportGroupsAndRoles: false });
  const copy = 'recovery-copy';
  await admin.realms.create({ ...snapshot, realm: copy, enabled: true });
  admin.setConfig({ realmName: copy });
  assert.equal((await admin.realms.findOne({ realm: copy })).resetCredentialsFlow, flow);
  const steps = await api.getExecutions({ flow });
  for (const [provider, source, expected] of [
    ['reset-otp', otp, { action_on_otp_reset_flag: 'Remove one' }],
    ['reset-credential-email', mail, { 'force-login': 'true', emailResendCooldownSeconds: '0' }],
  ]) {
    const id = steps.find((s) => s.providerId === provider).authenticationConfig;
    assert.notEqual(id, source.id);
    assert.deepEqual((await api.getConfig({ id })).config, expected);
  }
});

test('Existing realms retain the previous OTP challenge and mail settings on upgrade', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'reset-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(root, 'realm.sqlite') };
  const first = await fixture(null, { storage });
  try {
    await tenant(first.admin, realm);
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    const row = db
      .prepare('select id,settings,data from realms join realm_authentication on id=realm where name=?')
      .get(realm);
    const state = JSON.parse(row.data),
      settings = JSON.parse(row.settings);
    delete settings.resetCredentialsFlow;
    state.flows = state.flows.filter((f) => f.alias !== normal);
    db.prepare('update realm_authentication set data=? where realm=?').run(JSON.stringify(state), row.id);
    db.prepare('update realms set settings=? where id=?').run(JSON.stringify(settings), row.id);
    assert.equal(
      db.prepare('delete from knex_migrations where name=?').run('063-reset-credentials').changes,
      1,
    );
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  assert.equal((await admin.realms.findOne({ realm: 'master' })).resetCredentialsFlow, normal);
  admin.setConfig({ realmName: realm });
  const api = admin.authenticationManagement;
  const alias = (await admin.realms.findOne({ realm })).resetCredentialsFlow;
  assert.equal(alias, 'Previous password recovery');
  const steps = await api.getExecutions({ flow: alias });
  assert.deepEqual(
    steps.map((s) => s.providerId),
    ['reset-credentials-choose-user', 'reset-credential-email', 'reset-password'],
  );
  assert.deepEqual((await api.getConfig({ id: steps[1].authenticationConfig })).config, {
    'force-login': 'false',
    emailResendCooldownSeconds: '60',
  });
  assert.ok((await api.getExecutions({ flow: normal })).some((s) => s.providerId === 'reset-otp'));
});
