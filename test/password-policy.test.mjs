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

test('Password providers, mixed history and sign-in refresh match Keycloak', async (t) => {
  const { hashContract } = await import('./password-hash-contract.mjs');
  await hashContract(await setup(t, ''));
});

test('Unusable provider settings fail before the realm policy changes', async (t) => {
  const { policy, admin } = await setup(t, 'hashIterations(5)');
  for (const rule of [
    'hashAlgorithm(unknown)',
    'hashAlgorithm',
    'hashAlgorithm()',
    'hashAlgorithm(toString)',
    'hashAlgorithm(argon2) and hashAlgorithm(pbkdf2)',
    'hashIterations(5) and hashIterations(7)',
    'hashIterations(-2)',
    'hashIterations(0)',
    'hashIterations(33)',
    'hashAlgorithm(pbkdf2) and hashIterations(10000001)',
    'hashIterations(3.5)',
    'hashIterations(2e3)',
    'hashIterations(5) and length(other)',
  ])
    await rejected(policy(rule));
  assert.equal((await admin.realms.findOne({ realm })).passwordPolicy, 'hashIterations(5)');
  await policy('hashIterations(210000) and hashAlgorithm(pbkdf2-sha512)');
});
test('A concurrent reset or policy edit supersedes an in-flight password refresh', async (t) => {
  const { connect } = await import('../dist/database.js');
  const { refreshPassword, userPassword } = await import('../dist/authentication/credentials.js');
  const { passwordHash } = await import('../dist/account/password-hash.js');
  const { realmByName } = await import('../dist/model.js');
  const dir = await mkdtemp(join(tmpdir(), 'password-refresh-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'state.sqlite') };
  const { policy, reset, id, grant, password } = await setup(t, 'hashIterations(6)', { storage });
  const db = await connect(storage);
  try {
    const original = await userPassword(db, id);
    const oldPolicy = await realmByName(db, realm);
    const refreshed = await passwordHash(password, { algorithm: 'argon2', iterations: 6 });
    await policy('hashIterations(7)');
    assert.equal(await refreshPassword(db, oldPolicy, original, refreshed), false);
    assert.ok((await userPassword(db, id)).secret === original.secret);
    await policy('hashIterations(6)');
    assert.equal(await refreshPassword(db, oldPolicy, original, refreshed), true);
    assert.equal(await refreshPassword(db, oldPolicy, original, refreshed), false);
    const current = await userPassword(db, id);
    assert.equal(current.id, original.id);
    assert.equal(current.created, original.created);
    const next = randomUUID();
    await reset(next);
    assert.equal(await refreshPassword(db, oldPolicy, current, refreshed), false);
    assert.equal((await grant(next)).status, 200);
    assert.equal((await grant(password)).status, 400);
  } finally {
    await db.destroy();
  }
});

test('The metrics describe the verified record on either side of a policy upgrade', async (t) => {
  const { sample } = await import('./observability-contract.mjs');
  const { policy, reset, grant, server } = await setup(t, 'hashAlgorithm(pbkdf2-sha256)', {
    management: { port: 0, metrics: true },
  });
  const next = randomUUID();
  await reset(next);
  await policy('hashAlgorithm(argon2) and hashIterations(6)');
  assert.equal((await grant(randomUUID())).status, 400);
  assert.equal((await grant(next)).status, 200);
  assert.equal((await grant(next)).status, 200);
  const text = await (await fetch(server.managementAddress + '/metrics')).text();
  const counter = 'keycloak_credentials_password_hashing_validations_total';
  for (const outcome of ['valid', 'invalid'])
    assert.equal(
      sample(text, counter, { realm, algorithm: 'pbkdf2-sha256', hashing_strength: '600000', outcome }),
      1,
    );
  assert.equal(
    sample(text, counter, {
      realm,
      algorithm: 'argon2',
      hashing_strength: 'Argon2id-1.3[m=7168,t=6,p=1]',
      outcome: 'valid',
    }),
    1,
  );
  assert.ok(!text.includes(next));
});

test('Offline PBKDF2 records retain historical key sizes until verification and reject invalid parameters atomically', async (t) => {
  const { migrateRealms } = await import('../dist/index.js');
  const { read, write, storage } = await import('./realm-files-contract.mjs');
  const { randomBytes, pbkdf2Sync } = await import('node:crypto');
  const dir = await mkdtemp(join(tmpdir(), 'password-files-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const config = storage(join(dir, 'accounts.sqlite'));
  const file = join(dir, 'realm.json'),
    password = randomUUID(),
    previous = randomUUID();
  const record = (type, raw) => {
    const salt = randomBytes(16);
    return {
      type,
      createdDate: Date.now(),
      credentialData: JSON.stringify({
        algorithm: 'pbkdf2-sha256',
        hashIterations: 600000,
        additionalParameters: {},
      }),
      secretData: JSON.stringify({
        value: pbkdf2Sync(raw, salt, 600000, 64, 'sha256').toString('base64'),
        salt: salt.toString('base64'),
        additionalParameters: {},
      }),
    };
  };
  const active = record('password', password);
  const user = {
    id: randomUUID(),
    username: 'alice',
    enabled: true,
    firstName: 'Test',
    lastName: 'Member',
    email: 'alice@example.org',
    credentials: [active, record('password-history', previous)],
  };
  const model = {
    realm,
    enabled: true,
    passwordPolicy: 'passwordHistory(3) and hashAlgorithm(pbkdf2-sha256)',
    users: [user],
  };
  const restore = async (rep) => {
    await write(file, rep);
    await migrateRealms(config, { action: 'import', options: { file } });
  };
  await restore(model);
  for (const patch of [
    { hashIterations: true },
    { hashIterations: 0 },
    { hashIterations: 10000001 },
    { algorithm: 'unknown' },
  ]) {
    const invalid = structuredClone(model);
    invalid.users[0].credentials[0].credentialData = JSON.stringify({
      ...JSON.parse(active.credentialData),
      ...patch,
    });
    await assert.rejects(() => restore(invalid));
  }
  for (const patch of [{ salt: 'bad' }, { value: 'AQ==' }, { value: '!!!' }]) {
    const invalid = structuredClone(model);
    invalid.users[0].credentials[0].secretData = JSON.stringify({
      ...JSON.parse(active.secretData),
      ...patch,
    });
    await assert.rejects(() => restore(invalid));
  }
  const lengths = async () => {
    await migrateRealms(config, { action: 'export', options: { file, realm } });
    return (await read(file)).users[0].credentials.map(
      (c) => Buffer.from(JSON.parse(c.secretData).value, 'base64').length,
    );
  };
  assert.deepEqual(await lengths(), [64, 64]);
  const { server, admin, baseUrl } = await fixture(null, config);
  try {
    admin.setConfig({ realmName: realm });
    const res = await post(baseUrl + '/realms/' + realm + '/protocol/openid-connect/token', {
      grant_type: 'password',
      client_id: 'admin-cli',
      username: user.username,
      password,
    });
    assert.equal(res.status, 200);
    await rejected(
      admin.users.resetPassword({
        id: user.id,
        credential: { type: 'password', value: previous, temporary: false },
      }),
    );
  } finally {
    await server.close();
  }
  assert.deepEqual(await lengths(), [32, 64]);
});
test('Refreshing an older Argon2id credential keeps its higher memory setting', async (t) => {
  const { hash } = await import('@node-rs/argon2');
  const dir = await mkdtemp(join(tmpdir(), 'password-memory-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'old.sqlite') };
  const { id, password, grant, list } = await setup(t, '', { storage });
  const encoded = await hash(password, { memoryCost: 65536, timeCost: 3, parallelism: 1, outputLen: 32 });
  const db = new Database(storage.filename);
  try {
    db.prepare("update credentials set secret=? where user_id=? and type='password'").run(encoded, id);
  } finally {
    db.close();
  }
  assert.equal((await grant(password)).status, 200);
  const [active] = await list();
  const data = JSON.parse(active.credentialData);
  assert.equal(data.hashIterations, 5);
  assert.deepEqual(data.additionalParameters.memory, ['65536']);
});
