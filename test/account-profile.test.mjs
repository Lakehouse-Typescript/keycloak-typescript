import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { fixture, post, tenant } from './fixture.mjs';
import { accountProfileContract } from './account-profile-contract.mjs';

test('Account profile validation and change history follow Java Keycloak', async (t) => {
  await accountProfileContract((await fixture(t)).admin);
});

test('Profile changes and their event commit together and respect event selection', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'profile-audit-'));
  t.after(() => rm(dir, { force: true, recursive: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'profile.sqlite') };
  const errors = [];
  const { admin, baseUrl } = await fixture(t, { storage, onError: (error) => errors.push(error.code) });
  const { id, password } = await tenant(admin);
  const issuer = baseUrl + '/realms/teams';
  const grant = await post(issuer + '/protocol/openid-connect/token', {
    client_id: 'admin-cli',
    grant_type: 'password',
    username: 'alice',
    password,
  });
  const { access_token } = await grant.json();
  const edit = async (firstName) =>
    fetch(issuer + '/account/', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + access_token, 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'alice', firstName, lastName: 'B', email: 'alice@example.org' }),
    });
  const events = () => admin.realms.findEvents({ realm: 'teams' });
  const enable = (enabledEventTypes) =>
    admin.realms.updateConfigEvents({ realm: 'teams' }, { eventsEnabled: true, enabledEventTypes });
  await enable(['UPDATE_PROFILE']);
  const db = new Database(storage.filename);
  t.after(() => db.close());
  db.exec(
    "CREATE TRIGGER fail_profile BEFORE INSERT ON event_log WHEN NEW.event_type='UPDATE_PROFILE' BEGIN SELECT RAISE(ABORT,'event unavailable'); END",
  );
  assert.equal((await edit('Rolled back')).status, 500);
  assert.deepEqual(errors, ['SQLITE_CONSTRAINT_TRIGGER']);
  assert.equal((await admin.users.findOne({ id })).firstName, 'A');
  assert.deepEqual(await events(), []);
  await enable(['LOGIN']);
  assert.equal((await edit('Untracked')).status, 204);
  assert.equal((await admin.users.findOne({ id })).firstName, 'Untracked');
  assert.deepEqual(await events(), []);
  db.exec('DROP TRIGGER fail_profile');
  await enable(['UPDATE_PROFILE']);
  const changes = await Promise.all([edit('East'), edit('West')]);
  assert.deepEqual(
    changes.map((r) => r.status),
    [204, 204],
  );
  const history = await events();
  assert.equal(history.length, 2);
  const last = (await admin.users.findOne({ id })).firstName;
  const middle = last === 'East' ? 'West' : 'East';
  assert.deepEqual(history.map((e) => e.details.previous_first_name).sort(), ['Untracked', middle].sort());
  assert.deepEqual(history.map((e) => e.details.updated_first_name).sort(), ['East', 'West']);
});
