import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { mkdtemp, rm, stat, readdir, mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { isoCBOR } from '@simplewebauthn/server/helpers';
import { TOTP, Secret } from 'otpauth';
import { migrateRealms } from '../dist/index.js';
import { fixture, masterAdmin, post, tenant } from './fixture.mjs';
import { read, write, storage, roundTrip } from './realm-files-contract.mjs';

async function workspace(t) {
  const root = await mkdtemp(join(tmpdir(), 'realm-io-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}
const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const env = (root) => ({
  PATH: process.env.PATH,
  HOME: process.env.HOME,
  KC_DB_URL: join(root, 'db.sqlite'),
  KC_HTTP_PORT: '0',
});
async function run(root, ...args) {
  const out = await promisify(execFile)(process.execPath, [cli, ...args], { cwd: root, env: env(root) });
  assert.ok(!out.stdout.includes('Listening on '));
  return JSON.parse(out.stdout);
}
test('Directory and single-file transfers preserve access, nested organization groups and service accounts', async (t) => {
  await roundTrip(await workspace(t));
});
test('CLI user strategies, file permissions and shard replacement follow the offline layout', async (t) => {
  const root = await workspace(t),
    dir = join(root, 'export');
  const users = Array.from({ length: 51 }, (_, i) => ({
    id: randomUUID(),
    username: 'user' + i,
    enabled: true,
  }));
  await write(join(root, 'source.json'), [
    { realm: 'demo', enabled: true, users },
    { realm: 'another', enabled: true },
  ]);
  assert.deepEqual((await run(root, 'import', '--file=source.json')).realms, ['another', 'demo']);
  await run(root, 'export', '--realm', 'demo', '--dir', 'export');
  for (const [index, count] of [
    [0, 50],
    [1, 1],
  ]) {
    const file = join(dir, 'demo-users-' + index + '.json');
    assert.equal((await stat(file)).mode & 0o777, 0o600);
    const page = await read(file);
    assert.equal(page.realm, 'demo');
    assert.equal(page.users.length, count);
  }
  await write(join(dir, 'unrelated.json'), { keep: true });
  await run(root, 'export', '--dir=export', '--realm=demo', '--users=same_file');
  assert.equal((await read(join(dir, 'demo-users-0.json'))).users.length, 51);
  assert.ok(!(await readdir(dir)).includes('demo-users-1.json'));
  await run(root, 'export', '--dir=export', '--realm=demo', '--users=realm_file');
  assert.deepEqual((await readdir(dir)).sort(), ['demo-realm.json', 'unrelated.json']);
  const inline = await read(join(dir, 'demo-realm.json'));
  assert.deepEqual(inline.users.map((u) => u.id).sort(), users.map((u) => u.id).sort());
  await run(root, 'export', '--dir=export', '--realm=demo', '--users=skip');
  assert.equal((await read(join(dir, 'demo-realm.json'))).users, undefined);
  assert.deepEqual(await read(join(dir, 'unrelated.json')), { keep: true });
  await run(root, 'export', '--file=all.json');
  assert.deepEqual(
    (await read(join(root, 'all.json'))).map((r) => r.realm),
    ['another', 'demo'],
  );
  await run(root, 'export', '--file=one.json', '--realm', 'demo');
  assert.equal((await read(join(root, 'one.json'))).realm, 'demo');
});
test('A bad late page rolls back all realm changes, ignores skipped files and keeps import errors private', async (t) => {
  const root = await workspace(t),
    dir = join(root, 'in');
  await mkdir(dir);
  const config = storage(join(root, 'db.sqlite'));
  const source = join(root, 'seed.json');
  await write(source, { realm: 'team', enabled: true, displayName: 'Original' });
  await migrateRealms(config, { action: 'import', options: { file: source } });
  await write(join(dir, 'team-realm.json'), { realm: 'team', enabled: true, displayName: 'Replacement' });
  await write(join(dir, 'a-realm.json'), { realm: 'a', enabled: true });
  await write(join(dir, 'team-users-0.json'), { realm: 'team', users: [{ username: 'first' }] });
  const late = join(dir, 'team-users-10.json');
  const marker = randomUUID();
  await writeFile(late, '{"realm":"team","users":[' + marker);
  await assert.rejects(
    () => run(root, 'import', '--dir=in'),
    (error) => error.code === 1 && !error.stderr.includes(marker),
  );
  const file = join(root, 'check.json');
  const snapshot = async () => {
    await migrateRealms(config, { action: 'export', options: { file } });
    return read(file);
  };
  const prior = await snapshot();
  assert.equal(prior.length, 1);
  assert.equal(prior[0].displayName, 'Original');
  const skipped = await run(root, 'import', '--dir', 'in', '--override', 'false');
  assert.deepEqual(skipped, { realms: ['a'], skipped: ['team'], users: 0 });
  await write(late, { realm: 'wrong', users: [] });
  await assert.rejects(() => migrateRealms(config, { action: 'import', options: { dir } }), /Realm mismatch/);
  await write(late, { realm: 'team', users: [{ username: 'last' }] });
  await run(root, 'import', '--dir', 'in', '--realm', 'team');
  const team = (await snapshot()).find((r) => r.realm === 'team');
  assert.equal(team.displayName, 'Replacement');
  assert.deepEqual(team.users.map((u) => u.username).sort(), ['first', 'last']);
  await write(join(dir, 'broken-realm.json'), { realm: 'different' });
  await assert.rejects(() => migrateRealms(config, { action: 'import', options: { dir } }), /File name/);
});
test('Startup imports once and restores an existing master administrator without bootstrap settings', async (t) => {
  const root = await workspace(t);
  const source = storage(join(root, 'master.sqlite'));
  const original = await fixture(null, source);
  try {
    await tenant(original.admin, 'existing');
  } finally {
    await original.server.close();
  }
  const input = join(root, 'data/import');
  await migrateRealms(source, { action: 'export', options: { dir: input, usersPerFile: 1 } });
  async function start(display) {
    const proc = spawn(process.execPath, [cli, 'start-dev', '--import-realm'], { cwd: root, env: env(root) });
    const stopped = once(proc, 'exit');
    try {
      const [message] = await Promise.race([
        once(proc.stdout, 'data', { signal: AbortSignal.timeout(45000) }),
        stopped.then(() => {
          throw Error('Startup exited early');
        }),
      ]);
      const baseUrl = message
        .toString()
        .trim()
        .replace(/^Listening on /, '');
      const { username, password } = original.bootstrapAdmin;
      const admin = await masterAdmin(baseUrl, username, password);
      const realm = await admin.realms.findOne({ realm: 'existing' });
      assert.equal(realm.displayName, display);
      await admin.realms.update({ realm: 'existing' }, { displayName: 'Keep me' });
    } finally {
      proc.kill();
      await stopped;
    }
  }
  await start(undefined);
  await start('Keep me');
});
test('Argon2 and OTP credentials retain their behavior and private records stay offline', async (t) => {
  const root = await workspace(t);
  const config = storage(join(root, 'source.sqlite'));
  const original = await fixture(null, config);
  let alice;
  try {
    alice = await tenant(original.admin);
    const issuer = original.baseUrl + '/realms/teams';
    const response = await post(issuer + '/protocol/openid-connect/token', {
      grant_type: 'password',
      client_id: 'admin-cli',
      username: 'alice',
      password: alice.password,
    });
    const { access_token } = await response.json();
    const [credential] = await original.admin.users.getCredentials({ id: alice.id });
    const label = await fetch(issuer + '/account/credentials/' + credential.id + '/label', {
      method: 'PUT',
      headers: { authorization: 'Bearer ' + access_token, 'content-type': 'application/json' },
      body: '""',
    });
    assert.equal(label.status, 204);
  } finally {
    await original.server.close();
  }
  const file = join(root, 'account.json');
  await migrateRealms(config, { action: 'export', options: { file, realm: 'teams' } });
  const data = await read(file);
  const user = data.users.find((u) => u.username === 'alice');
  assert.equal(user.id, alice.id);
  assert.equal(user.credentials[0].userLabel, '');
  assert.ok(!JSON.stringify(data).includes(alice.password));
  const otp = new TOTP({ secret: new Secret({ size: 20 }), algorithm: 'SHA1', digits: 6, period: 30 });
  user.credentials.push({
    type: 'otp',
    credentialData: JSON.stringify({
      subType: 'totp',
      digits: 6,
      period: 30,
      algorithm: 'HmacSHA1',
      secretEncoding: 'BASE32',
    }),
    secretData: JSON.stringify({ value: otp.secret.base32 }),
  });
  await write(file, data);
  const destination = storage(join(root, 'restored.sqlite'));
  await migrateRealms(destination, { action: 'import', options: { file } });
  const { baseUrl, admin } = await fixture(t, destination);
  admin.setConfig({ realmName: 'teams' });
  const records = await admin.users.getCredentials({ id: alice.id });
  assert.equal(records.find((c) => c.type === 'password').userLabel, '');
  assert.ok(!JSON.stringify(records).includes(otp.secret.base32));
  assert.ok(records.every((r) => !r.secretData));
  const login = (fields) =>
    post(baseUrl + '/realms/teams/protocol/openid-connect/token', {
      grant_type: 'password',
      client_id: 'admin-cli',
      username: 'alice',
      password: alice.password,
      ...fields,
    });
  const challenge = await login({});
  assert.equal(challenge.status, 400);
  assert.equal((await challenge.json()).error, 'invalid_grant');
  assert.equal((await login({ totp: otp.generate() })).status, 200);
});
test('Migration validates option combinations before writing any data', async (t) => {
  const root = await workspace(t);
  for (const args of [
    ['export', '--dir=x', '--file=y'],
    ['export', '--file=backup.json', '--users=skip'],
    ['import', '--override=maybe'],
    ['export', '--users-per-file=0'],
    ['export', '--users=all'],
    ['import', '--users=skip'],
  ]) {
    await assert.rejects(
      () => run(root, ...args),
      (e) => e.code === 2,
    );
  }
  assert.deepEqual(await readdir(root), []);
});

test('Overlapping realm names keep independent pages and directory export protects the source database', async (t) => {
  const root = await workspace(t),
    dir = join(root, 'export'),
    file = join(root, 'in.json');
  const original = storage(join(root, 'team-realm.json'));
  const restored = storage(join(root, 'copy.sqlite'));
  await write(
    file,
    ['team', 'team-federated'].map((realm) => ({ realm, users: [{ username: realm + '-user' }] })),
  );
  await migrateRealms(original, { action: 'import', options: { file } });
  const save = (options) => migrateRealms(original, { action: 'export', options });
  await assert.rejects(() => save({ dir: root }), /separate from the database/);
  assert.equal((await save({ dir })).users, 2);
  assert.equal((await migrateRealms(restored, { action: 'import', options: { dir } })).users, 2);
  await save({ dir, realm: 'team', users: 'skip' });
  const page = join(dir, 'team-federated-users-0.json');
  assert.equal((await read(page)).users[0].username, 'team-federated-user');
  await write(page, { realm: 'team', federatedUsers: [{ username: 'external' }] });
  await assert.rejects(() => save({ dir, realm: 'team-federated' }), /Conflicting user file/);
  assert.equal((await read(page)).realm, 'team');
  await assert.rejects(
    () => migrateRealms(restored, { action: 'import', options: { dir } }),
    /External directory/,
  );
});

function sampleKey(type, alg) {
  const bytes = (value) => new Uint8Array(Buffer.from(value, 'base64url'));
  const publicJwk = (...args) => generateKeyPairSync(...args).publicKey.export({ format: 'jwk' });
  let fields;
  if (alg === -257) {
    const { n, e } = publicJwk('rsa', { modulusLength: 2048 });
    fields = [
      [1, 3],
      [3, alg],
      [-1, bytes(n)],
      [-2, bytes(e)],
    ];
  } else if (alg === -8) {
    const { x } = publicJwk('ed25519');
    fields = [
      [1, 1],
      [3, alg],
      [-1, 6],
      [-2, bytes(x)],
    ];
  } else {
    const { x, y } = publicJwk('ec', { namedCurve: 'prime256v1' });
    fields = [
      [1, 2],
      [3, alg],
      [-1, 1],
      [-2, bytes(x)],
      [-3, bytes(y)],
    ];
  }
  return {
    id: randomUUID(),
    type,
    userLabel: 'Personal device',
    createdDate: Date.now(),
    secretData: '{}',
    credentialData: JSON.stringify({
      aaguid: randomUUID(),
      credentialId: randomBytes(32).toString('base64'),
      counter: 38,
      credentialPublicKey: Buffer.from(isoCBOR.encode(new Map(fields))).toString('base64url'),
      attestationStatementFormat: 'none',
      transports: ['usb', 'hybrid'],
    }),
  };
}
test('WebAuthn transfers bind both key types to their RP, keep user handles and expose public metadata', async (t) => {
  const root = await workspace(t),
    file = join(root, 'keys.json'),
    dir = join(root, 'pages');
  const config = storage(join(root, 'keys.sqlite'));
  const credentials = [
    sampleKey('webauthn', -257),
    sampleKey('webauthn-passwordless', -7),
    sampleKey('webauthn-passwordless', -8),
  ];
  const id = randomUUID(),
    realm = 'keys';
  const model = {
    realm,
    enabled: true,
    webAuthnPolicyRpId: 'example.org',
    users: [{ id, username: 'alice', enabled: true, credentials }],
  };
  await write(file, model);
  const restore = (hostname) =>
    migrateRealms({ ...config, hostname }, { action: 'import', options: { file } });
  await assert.rejects(() => restore(), /relying party ID/);
  await assert.rejects(() => restore('https://unrelated.example'), /does not match/);
  await assert.rejects(() => restore('http://login.example.org'), /HTTPS origin/);
  await restore('https://login.example.org');
  await migrateRealms(config, { action: 'export', options: { dir, realm } });
  const policy = await read(join(dir, 'keys-realm.json'));
  assert.equal(policy.webAuthnPolicyRpId, 'example.org');
  assert.equal(policy.webAuthnPolicyPasswordlessRpId, 'login.example.org');
  const [stored] = (await read(join(dir, 'keys-users-0.json'))).users;
  assert.equal(stored.id, id);
  assert.deepEqual(stored.credentials, credentials);
  const target = storage(join(root, 'restored.sqlite'));
  const { admin } = await fixture(t, { ...target, importRealm: { dir } });
  admin.setConfig({ realmName: realm });
  const publicRecords = await admin.users.getCredentials({ id });
  assert.deepEqual(
    publicRecords.map((c) => c.credentialData),
    credentials.map((c) => c.credentialData),
  );
  assert.ok(publicRecords.every((c) => c.secretData === undefined));
  assert.equal(
    (await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true })).users,
    undefined,
  );
});
test('Invalid WebAuthn records leave the original realm and counter intact', async (t) => {
  const root = await workspace(t),
    file = join(root, 'keys.json'),
    realm = 'keys';
  const config = storage(join(root, 'keys.sqlite'));
  const cred = sampleKey('webauthn', -7),
    data = JSON.parse(cred.credentialData);
  const user = { id: randomUUID(), username: 'alice', credentials: [cred] };
  const save = async (account) => {
    await write(file, { realm, webAuthnPolicyRpId: 'localhost', users: [account] });
    return migrateRealms(config, { action: 'import', options: { file } });
  };
  await save(user);
  await assert.rejects(() => save({ ...user, id: undefined }), /original user ID/);
  for (const patch of [
    { credentialId: 'bad!' },
    { aaguid: 'invalid' },
    { counter: -1 },
    { counter: 0x100000000 },
    { credentialPublicKey: 'AQ' },
    { credentialPublicKey: data.credentialPublicKey + 'AAAA' },
    { transports: ['bad transport'] },
  ]) {
    await assert.rejects(
      () =>
        save({ ...user, credentials: [{ ...cred, credentialData: JSON.stringify({ ...data, ...patch }) }] }),
      /WebAuthn|authenticator/,
    );
  }
  await assert.rejects(
    () => save({ ...user, credentials: [{ ...cred, secretData: '{"unexpected":true}' }] }),
    /secret data/,
  );
  await migrateRealms(config, { action: 'export', options: { realm, file } });
  assert.deepEqual((await read(file)).users[0].credentials, [cred]);
});
