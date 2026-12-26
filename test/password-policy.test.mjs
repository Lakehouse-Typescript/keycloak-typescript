import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { fixture, tenant, post } from './fixture.mjs';
import { submit } from './forms.mjs';

const realm = 'teams',
  day = 86_400_000;
const rejected = (p) => assert.rejects(p, (e) => e.response?.status === 400);
const fields = (value) => ({ 'password-new': value, 'password-confirm': value });
async function setup(t, passwordPolicy, options) {
  const app = await fixture(t, options);
  const { admin, baseUrl, bootstrapAdmin } = app;
  const { id, password } = await tenant(admin);
  const policy = (passwordPolicy) => admin.realms.update({ realm }, { passwordPolicy });
  await policy(passwordPolicy);
  const root = baseUrl + '/realms/teams/protocol/openid-connect/';
  const client_id = 'portal',
    redirect_uri = 'https://app.example/finish',
    client_secret = randomUUID();
  await admin.clients.create({
    clientId: client_id,
    secret: client_secret,
    directAccessGrantsEnabled: true,
    redirectUris: [redirect_uri],
  });
  const grant = (password) =>
    post(root + 'token', { grant_type: 'password', client_id, client_secret, username: 'alice', password });
  const login = async (password) =>
    submit(
      await fetch(
        root +
          'auth?' +
          new URLSearchParams({ client_id, redirect_uri, response_type: 'code', scope: 'openid' }),
      ),
      { username: 'alice', password },
    );
  async function advance(ms) {
    t.mock.timers.tick(ms);
    if (ms >= day - 1000) {
      admin.setConfig({ realmName: 'master' });
      await admin.auth({ ...bootstrapAdmin, clientId: 'admin-cli', grantType: 'password' });
      admin.setConfig({ realmName: realm });
    }
  }
  return {
    ...app,
    id,
    password,
    policy,
    grant,
    login,
    advance,
    reset: (value, temporary = false) =>
      admin.users.resetPassword({ id, credential: { type: 'password', value, temporary } }),
    list: () => admin.users.getCredentials({ id }),
    account: () => admin.users.findOne({ id }),
  };
}
test('history rolls forward and rejected inline changes leave the profile intact', async (t) => {
  const { admin, id, password, account, list, reset, grant, policy } = await setup(t, 'passwordHistory(2)');
  const [initial] = await list();
  await rejected(reset(password));
  const second = randomUUID();
  await reset(second);
  await rejected(
    admin.users.update(
      { id },
      { firstName: 'Changed', credentials: [{ type: 'password', value: password, temporary: true }] },
    ),
  );
  const unchanged = await account();
  assert.equal(unchanged.firstName, 'A');
  assert.deepEqual(unchanged.requiredActions, []);
  assert.equal((await grant(password)).status, 400);
  assert.equal((await grant(second)).status, 200);
  await reset(randomUUID());
  await reset(password);
  const records = await list();
  assert.deepEqual(
    records.map((r) => r.type),
    ['password', 'password-history'],
  );
  assert.equal(initial.id, records[0].id);
  assert.ok(records.every((r) => !r.value && !r.secretData && !JSON.stringify(r).includes('$argon2')));
  await rejected(policy('length(-1)'));
  await rejected(policy('passwordAge(-2)'));
  await rejected(policy('passwordHistory(2147483648)'));
  await policy('passwordAge(-1) and passwordHistory(2)');
  await rejected(reset(password));
  await policy('passwordHistory(-1) and passwordAge(-1) and forceExpiredPasswordChange(-1)');
  await reset(password);
  assert.equal((await list()).length, 1);
});
test('age uses original creation time and count still protects older passwords', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { advance, password, reset, list } = await setup(t, 'passwordAge(1) and passwordHistory(2)');
  const next = randomUUID();
  await reset(next);
  await reset(randomUUID());
  await advance(day - 1);
  await rejected(reset(password));
  await advance(1);
  await rejected(reset(next));
  await reset(password);
  await advance(1000);
  await reset(next);
  assert.equal((await list()).length, 2);
});
test('expiration uses whole seconds and a browser challenge persists only after authentication', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Math.ceil(Date.now() / 1000) * 1000 });
  const { advance, password, grant, account, login } = await setup(t, 'forceExpiredPasswordChange(1)');
  await advance(day + 999);
  assert.equal((await grant(password)).status, 200);
  await advance(1);
  const expired = await grant(password);
  assert.equal(expired.status, 400);
  assert.equal((await expired.json()).error_description, 'Account is not fully set up');
  await login(randomUUID());
  assert.deepEqual((await account()).requiredActions, []);
  const form = await login(password);
  assert.deepEqual((await account()).requiredActions, ['UPDATE_PASSWORD']);
  assert.equal((await submit(form, fields(randomUUID()))).status, 302);
  assert.deepEqual((await account()).requiredActions, []);
});
test('an administrator reset invalidates an outstanding password form while preserving its public ID', async (t) => {
  const { login, reset, grant, list } = await setup(t, 'passwordHistory(3)');
  const temporary = randomUUID(),
    replacement = randomUUID();
  await reset(temporary, true);
  const [before] = await list();
  const form = await login(temporary);
  assert.ok((await form.clone().text()).includes('password-new'));
  await reset(replacement);
  assert.equal((await list())[0].id, before.id);
  assert.equal((await submit(form, fields(randomUUID()))).status, 400);
  assert.equal((await grant(replacement)).status, 200);
});
test('an existing credential keeps its public ID through upgrade, password change and restart', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'password-policy-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'db.sqlite') };
  const first = await setup(null, 'passwordHistory(2)', { storage });
  const { id, password, bootstrapAdmin } = first;
  let initial;
  try {
    [initial] = await first.list();
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      "ALTER TABLE credentials DROP COLUMN password_id; DELETE FROM knex_migrations WHERE name='040-password-identity'",
    );
  } finally {
    db.close();
  }
  const upgraded = await fixture(null, { storage, bootstrapAdmin });
  try {
    upgraded.admin.setConfig({ realmName: realm });
    await upgraded.admin.users.resetPassword({
      id,
      credential: { type: 'password', value: randomUUID(), temporary: false },
    });
  } finally {
    await upgraded.server.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin });
  admin.setConfig({ realmName: realm });
  const records = await admin.users.getCredentials({ id });
  assert.equal(records[0].id, initial.id);
  assert.equal(records[1].type, 'password-history');
  await rejected(
    admin.users.resetPassword({ id, credential: { type: 'password', value: password, temporary: false } }),
  );
});
