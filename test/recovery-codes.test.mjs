import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { TOTP } from 'otpauth';
import { fixture } from './fixture.mjs';
import { submit } from './forms.mjs';
import { reviewFixture } from './broker-review-contract.mjs';
import { postFlow } from './post-broker-contract.mjs';

import { alias, kind, provider, flow, confirm, setup, loginFor, read, enroll } from './recovery-fixture.mjs';
import { recoveryMigration } from './recovery-migration.mjs';
import { migrateRealms } from '../dist/index.js';
import { createHash } from 'node:crypto';

async function storageFor(t) {
  const directory = await mkdtemp(join(tmpdir(), 'codes-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(directory, 'realm.sqlite') };
}
test('setup requires confirmation, preserves a previous set on cancellation and rotates on success', async (t) => {
  const { login, records, admin, id } = await setup(t);
  const page = await login();
  await read(page);
  assert.equal((await submit(page, {})).status, 400);
  assert.deepEqual(await records(), []);
  assert.equal((await submit(await login(), { ...confirm, generatedAt: '0' })).status, 400);
  assert.deepEqual(await records(), []);
  const first = await enroll(await login());
  const [initial] = await records();
  assert.equal(initial.secretData, undefined);
  assert.equal(initial.userLabel, 'Recovery codes');
  assert.equal(JSON.parse(initial.credentialData).remainingCodes, 12);
  assert.deepEqual((await admin.users.findOne({ id })).requiredActions, []);
  const replace = await submit(await login(alias), { recoveryCodeInput: first[0] });
  await read(replace);
  const cancel = await submit(replace, { 'cancel-aia': 'true' });
  assert.equal(cancel.status, 302);
  assert.equal(new URL(cancel.headers.get('location')).searchParams.get('kc_action_status'), 'cancelled');
  const [kept] = await records();
  assert.equal(kept.id, initial.id);
  assert.equal(JSON.parse(kept.credentialData).remainingCodes, 11);
  const again = await submit(await login(alias), { recoveryCodeInput: first[1] });
  const replacement = await enroll(again);
  assert.ok(first.every((c) => !replacement.includes(c)));
  const rows = await records();
  assert.equal(rows.length, 1);
  assert.notEqual(rows[0].id, initial.id);
});
test('a numbered code advances once across two pending sign-ins, persists after restart and never enters tickets or metadata', async (t) => {
  const storage = await storageFor(t);
  const app = await setup(null, { storage });
  let codes;
  try {
    const page = await app.login();
    codes = await read(page);
    const db = new Database(storage.filename, { readonly: true });
    try {
      const tickets = JSON.stringify(db.prepare('select payload from tickets').all());
      assert.ok(codes.every((c) => !tickets.includes(c.replaceAll('-', ''))));
      assert.equal((await submit(page, confirm)).status, 302);
      const row = db.prepare('select secret,recovery_remaining from credentials where type=?').get(kind);
      assert.equal(row.recovery_remaining, 12);
      assert.ok(codes.every((c) => !row.secret.includes(c.replaceAll('-', ''))));
      const first = await app.login(),
        second = await app.login();
      const both = await Promise.all(
        [first, second].map((form) => submit(form, { recoveryCodeInput: codes[0] })),
      );
      assert.deepEqual(both.map((r) => r.status).sort(), [302, 400]);
      const [record] = await app.records();
      assert.equal(JSON.parse(record.credentialData).remainingCodes, 11);
      assert.ok(!JSON.stringify(record).includes(row.secret));
      const rest = JSON.parse(db.prepare('select secret from credentials where type=?').get(kind).secret);
      assert.equal(rest.length, 11);
      assert.ok(!rest.includes(JSON.parse(row.secret)[0]));
    } finally {
      db.close();
    }
  } finally {
    await app.server.close();
  }
  const restarted = await fixture(t, { storage, bootstrapAdmin: app.bootstrapAdmin });
  const challenge = await loginFor(restarted.baseUrl, app.password)();
  assert.match(await challenge.clone().text(), /Recovery code #2/);
  const retry = await submit(challenge, { recoveryCodeInput: 'incomplete' });
  assert.match(await retry.clone().text(), /Recovery code #2/);
  assert.equal((await submit(retry, { recoveryCodeInput: codes[1].replaceAll('-', '') })).status, 302);
});
test('required recovery verification enrolls an account and replaces the exhausted set before issuing a session', async (t) => {
  const { login, records, admin, id } = await setup(t, {}, { actions: [], requirement: 'REQUIRED' });
  const codes = await enroll(await login());
  for (let i = 0; i < 12; i++) {
    const challenge = await login();
    assert.ok((await challenge.clone().text()).includes('Recovery code #' + (i + 1) + '<'));
    const before = (await admin.users.listSessions({ id })).length;
    const result = await submit(challenge, { recoveryCodeInput: codes[i] });
    if (i < 11) assert.equal(result.status, 302);
    else {
      assert.deepEqual(await records(), []);
      assert.equal((await admin.users.listSessions({ id })).length, before);
      assert.ok((await admin.users.findOne({ id })).requiredActions.includes(alias));
      await enroll(result);
    }
  }
  assert.equal(JSON.parse((await records())[0].credentialData).remainingCodes, 12);
});
test('recovery codes appear alongside OTP and keep their own numbered prompt after switching', async (t) => {
  const { login, api } = await setup(t, {}, { actions: ['CONFIGURE_TOTP', alias] });
  const page = await login();
  const secret = (await page.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  const phone = new TOTP({ secret });
  const codes = await enroll(await submit(page, { otp: phone.generate(), userLabel: 'Phone' }));
  const steps = await api.getExecutions({ flow });
  const select = async (page, kind) => {
    const menu = await submit(page, { tryAnotherWay: 'on' });
    assert.match(await menu.clone().text(), /kc-select-credential-form/);
    return submit(menu, { authenticationExecution: steps.find((e) => e.providerId === kind).id });
  };
  const otp = await login();
  assert.match(await otp.clone().text(), /id="otp"/);
  const recovery = await select(otp, provider);
  assert.match(await recovery.clone().text(), /Recovery code #1/);
  assert.equal((await submit(recovery, { recoveryCodeInput: codes[0] })).status, 302);
  const back = await select(await select(await login(), provider), 'auth-otp-form');
  assert.equal((await submit(back, { otp: phone.generate({ timestamp: Date.now() + 30000 }) })).status, 302);
});
test('external accounts enroll and consume recovery codes using the verified provider link', async (t) => {
  const { admin, begin, find, provider: school } = await reviewFixture(t);
  await postFlow(admin, school, 'School recovery', provider);
  const codes = await enroll(await begin());
  const result = await submit(await begin(), { recoveryCodeInput: codes[0] });
  assert.equal(result.status, 302);
  const { id } = await find('alice');
  const credentials = await admin.users.getCredentials({ id });
  assert.deepEqual(
    credentials.map((c) => c.type),
    [kind],
  );
  assert.equal(JSON.parse(credentials[0].credentialData).remainingCodes, 11);
});
test('disabled actions reject in-progress setup and the warning threshold must be nonnegative', async (t) => {
  const { api, login, records } = await setup(t);
  const pending = await login();
  const action = await api.getRequiredActionForAlias({ alias });
  for (const value of ['-1', '1.5', 'NaN'])
    await assert.rejects(
      api.updateRequiredActionConfig({ alias }, { config: { warning_threshold: value } }),
      (e) => e.response.status === 400,
    );
  await api.updateRequiredAction({ alias }, { ...action, enabled: false });
  assert.equal((await submit(pending, confirm)).status, 400);
  assert.deepEqual(await records(), []);
});
test('an unconfigured alternative is skipped and two overlapping setup pages cannot replace each other', async (t) => {
  const { login, records } = await setup(t, {}, { actions: [] });
  assert.equal((await login()).status, 302);
  const first = await login(alias),
    other = await login(alias);
  await enroll(first);
  const [active] = await records();
  assert.equal((await submit(other, confirm)).status, 400);
  assert.deepEqual(await records(), [active]);
});
test('an existing realm gains the disabled browser step and keeps its custom flows during upgrade', async (t) => {
  const storage = await storageFor(t);
  const first = await fixture(null, { storage });
  const api = first.admin.authenticationManagement;
  let custom;
  try {
    await api.copyFlow({ flow: 'browser', newName: flow });
    custom = await api.getExecutions({ flow });
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    const state = JSON.parse(db.prepare('SELECT data FROM realm_authentication').get().data);
    state.actions = state.actions.filter((a) => a.alias !== alias);
    function strip(f) {
      f.steps = f.steps.filter((s) => s.providerId !== provider);
      for (const step of f.steps) if (step.flow) strip(step.flow);
    }
    strip(state.flows.find((f) => f.alias === 'browser'));
    db.prepare('UPDATE realm_authentication SET data=?').run(JSON.stringify(state));
    db.exec('ALTER TABLE credentials DROP COLUMN recovery_remaining');
    assert.equal(db.prepare('DELETE FROM knex_migrations WHERE name=?').run('037-recovery-codes').changes, 1);
  } finally {
    db.close();
  }
  const next = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  const upgraded = next.admin.authenticationManagement;
  assert.equal((await upgraded.getRequiredActionForAlias({ alias })).enabled, true);
  assert.deepEqual(await upgraded.getExecutions({ flow }), custom);
  const browser = await upgraded.getExecutions({ flow: 'browser' });
  assert.equal(browser.filter((e) => e.providerId === provider).length, 1);
  assert.equal(browser.find((e) => e.providerId === provider).requirement, 'DISABLED');
});
test('independent SQLite workers agree on consumption of a single recovery code', async (t) => {
  const storage = await storageFor(t);
  const app = await setup(t, { storage });
  const codes = await enroll(await app.login());
  const other = await fixture(t, { storage, bootstrapAdmin: app.bootstrapAdmin });
  const second = loginFor(other.baseUrl, app.password);
  const pages = await Promise.all([app.login(), second()]);
  const results = await Promise.all(pages.map((page) => submit(page, { recoveryCodeInput: codes[0] })));
  assert.deepEqual(results.map((r) => r.status).sort(), [302, 400]);
  const [record] = await app.records();
  assert.equal(JSON.parse(record.credentialData).remainingCodes, 11);
});

test('Recovery migration retains the next unused number, hides hashes from HTTP and rolls back malformed sets', async (t) => {
  const storage = await storageFor(t);
  await recoveryMigration(storage, async ({ file, options, codes }) => {
    const { readFile, writeFile } = await import('node:fs/promises');
    const original = await readFile(file, 'utf8');
    assert.ok(codes.every((code) => !original.includes(code.replaceAll('-', ''))));
    for (const patch of ['order', 'count', 'duplicate', 'encoding', 'algorithm', 'two']) {
      const data = JSON.parse(original);
      const user = data.users.find((u) => u.username === 'alice');
      const item = user.credentials.find((c) => c.type === kind);
      const secret = JSON.parse(item.secretData);
      const meta = JSON.parse(item.credentialData);
      if (patch === 'order') secret.codes[0].number = 1;
      if (patch === 'count') meta.remainingCodes = 12;
      if (patch === 'duplicate') secret.codes[1].encodedHashedValue = secret.codes[0].encodedHashedValue;
      if (patch === 'encoding') secret.codes[0].encodedHashedValue = 'invalid';
      if (patch === 'algorithm') meta.algorithm = 'unsupported';
      if (patch === 'two') user.credentials.push(item);
      item.secretData = JSON.stringify(secret);
      item.credentialData = JSON.stringify(meta);
      await writeFile(file, JSON.stringify(data));
      await assert.rejects(
        () => migrateRealms(options, { action: 'import', options: { file } }),
        /recovery code/,
      );
    }
    await writeFile(file, original);
    return { file, codes };
  });
});
test('Existing ID-bound recovery sets work locally and require regeneration for portable exports', async (t) => {
  const storage = await storageFor(t);
  const app = await setup(null, { storage });
  let codes;
  try {
    codes = await enroll(await app.login());
  } finally {
    await app.server.close();
  }
  const db = new Database(storage.filename);
  try {
    const { id } = db.prepare('select id from credentials where type=?').get(kind);
    const hashes = codes.map((c) =>
      createHash('sha512')
        .update(id + '\0' + c.replaceAll('-', ''))
        .digest('base64url'),
    );
    db.prepare('update credentials set secret=? where id=?').run(JSON.stringify(hashes), id);
  } finally {
    db.close();
  }
  await assert.rejects(
    () =>
      migrateRealms(
        { storage },
        { action: 'export', options: { realm: 'teams', file: storage.filename + '.json' } },
      ),
    /Regenerate legacy/,
  );
  const server = await fixture(t, { storage, bootstrapAdmin: app.bootstrapAdmin });
  const page = await loginFor(server.baseUrl, app.password)();
  assert.equal((await submit(page, { recoveryCodeInput: codes[0] })).status, 302);
});
