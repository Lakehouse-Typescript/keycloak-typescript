import assert from 'node:assert/strict';
import { test } from 'node:test';
import { join } from 'node:path';
import { writeFile, symlink, rm } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fixture, tenant } from './fixture.mjs';
import { passwordLists, listContract, words, bloom } from './password-list-contract.mjs';
import { PasswordBloom } from '../dist/account/password-bloom.js';
import { migrateRealms } from '../dist/index.js';
import { submit } from './forms.mjs';

const realm = 'teams';
const invalid = (fn) => assert.rejects(fn, (e) => e.response?.status === 400);
async function lists(t) {
  const setup = await passwordLists();
  t.after(setup.close);
  return setup.directory;
}
async function app(t, directory, seconds = 60) {
  const { admin, baseUrl } = await fixture(t, {
    passwordBlacklist: { directory, checkIntervalSeconds: seconds },
  });
  const { id } = await tenant(admin);
  const policy = (passwordPolicy) => admin.realms.update({ realm }, { passwordPolicy });
  const set = (value) =>
    admin.users.resetPassword({ id, credential: { type: 'password', value, temporary: false } });
  return { id, admin, baseUrl, policy, set };
}
test('Java-built Bloom filters and case-folded text lists enforce the same password policy', async (t) => {
  const filter = PasswordBloom.read(bloom);
  for (const word of words) assert.equal(filter.check(word.toUpperCase()), true);
  assert.equal(filter.check('a permitted value'), false);
  const { admin, id } = await app(t, await lists(t));
  await listContract(admin, realm, id, true);
});
test('A missing or malformed list and invalid expressions leave the last saved policy intact', async (t) => {
  const directory = await lists(t);
  const { admin, policy, set } = await app(t, directory);
  await symlink(join(directory, 'sample.txt'), join(directory, 'linked.txt'));
  await writeFile(join(directory, 'broken.bloom'), bloom.subarray(0, 18));
  const saved = 'regexPattern((Blue|Red)-[0-9]{4}) and length(8)';
  await policy(saved);
  for (const rule of [
    'passwordBlacklist(../sample.txt)',
    'passwordBlacklist(linked.txt)',
    'passwordBlacklist(broken.bloom)',
    'passwordBlacklist(missing)',
    'passwordBlacklist(.)',
    'passwordBlacklist()',
    'regexPattern([)',
    'regexPattern()',
    'regexPattern((?=literal))',
  ])
    await invalid(policy(rule));
  assert.equal((await admin.realms.findOne({ realm })).passwordPolicy, saved);
  await invalid(set('Red-1234-extra'));
  await set('Blue-5678');
});
test('List reloads keep the last good version and caches are local to each server', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const a = await lists(t),
    b = await lists(t);
  const left = await app(t, a, 1),
    right = await app(t, b, 0);
  const path = (dir) => join(dir, 'current.txt');
  await writeFile(path(a), 'first-value\n');
  await writeFile(path(b), 'other-value\n');
  for (const site of [left, right]) await site.policy('passwordBlacklist(current.txt)');
  await invalid(left.set('FIRST-value'));
  await right.set('FIRST-value');
  await invalid(right.set('OTHER-value'));
  await writeFile(path(a), 'second-value\n');
  await writeFile(path(b), 'third-value\n');
  t.mock.timers.tick(1001);
  await invalid(left.set('SECOND-value'));
  await left.set('first-value');
  await invalid(right.set('other-value'));
  await right.set('third-value');
  await rm(path(a));
  t.mock.timers.tick(1001);
  await invalid(left.set('second-value'));
  await writeFile(path(a), 'fourth-value\n');
  t.mock.timers.tick(1001);
  await left.set('second-value');
  await invalid(left.set('fourth-value'));
});
test('Browser registration checks the complete pattern and configured list before creating the account', async (t) => {
  const { baseUrl, admin } = await app(t, await lists(t));
  const redirect_uri = 'https://portal.example.org/return';
  await admin.clients.create({ clientId: 'portal', enabled: true, redirectUris: [redirect_uri] });
  await admin.realms.update(
    { realm },
    { registrationAllowed: true, passwordPolicy: 'regexPattern(Demo-.*) and passwordBlacklist(sample.txt)' },
  );
  const fields = { username: 'new-user', email: 'new@example.org', firstName: 'New', lastName: 'Member' };
  let page = await fetch(
    baseUrl +
      '/realms/' +
      realm +
      '/protocol/openid-connect/registrations?' +
      new URLSearchParams({ client_id: 'portal', response_type: 'code', scope: 'openid', redirect_uri }),
    { redirect: 'manual' },
  );
  assert.equal(page.status, 200);
  const attempt = (password) => submit(page, { ...fields, password, 'password-confirm': password });
  for (const value of ['Other-123', 'Demo-Ünicode']) {
    page = await attempt(value);
    assert.equal(page.status, 200);
    assert.match(await page.clone().text(), /role="alert"/);
    assert.equal((await admin.users.find({ username: fields.username })).length, 0);
  }
  assert.equal((await attempt('Demo-permitted')).status, 302);
  assert.equal((await admin.users.find({ username: fields.username })).length, 1);
});
test('Offline CLI import and embedded restore resolve list files from server settings', async (t) => {
  const directory = await lists(t),
    file = join(directory, 'config.json'),
    filename = join(directory, 'state.sqlite');
  const seed = {
    realm,
    enabled: true,
    passwordPolicy: 'passwordBlacklist(sample.txt)',
    users: [{ username: 'member', credentials: [{ type: 'password', value: words[1] }] }],
  };
  await writeFile(file, JSON.stringify(seed));
  const options = { storage: { type: 'sqlite', filename }, passwordBlacklist: { directory } };
  await assert.rejects(() => migrateRealms(options, { action: 'import', options: { file } }), /denylist/);
  seed.users[0].credentials[0].value = 'permitted-example';
  await writeFile(file, JSON.stringify(seed));
  const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
  const { stdout } = await promisify(execFile)(process.execPath, [cli, 'import', '--file', file], {
    env: {
      PATH: process.env.PATH,
      KC_DB_URL: filename,
      KC_SPI_PASSWORD_POLICY__PASSWORD_BLACKLIST__BLACKLISTS_PATH: directory,
    },
  });
  assert.equal(JSON.parse(stdout).users, 1);
  await migrateRealms(options, { action: 'export', options: { realm, file } });
  const { admin } = await fixture(t, options);
  admin.setConfig({ realmName: realm });
  assert.equal((await admin.realms.findOne({ realm })).passwordPolicy, seed.passwordPolicy);
});
