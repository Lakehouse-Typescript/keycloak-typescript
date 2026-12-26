import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { TOTP } from 'otpauth';
import { fixture, tenant } from './fixture.mjs';
import { submit } from './forms.mjs';
import { reviewFixture } from './broker-review-contract.mjs';
import { postFlow } from './post-broker-contract.mjs';

const alias = 'CONFIGURE_RECOVERY_AUTHN_CODES',
  kind = 'recovery-authn-codes',
  provider = 'auth-recovery-authn-code-form';
const redirect_uri = 'https://portal.example.org/return';
const flow = 'Recovery codes';
const confirm = { kcRecoveryCodesConfirmationCheck: 'on' };
async function setup(t, options = {}, settings = {}) {
  const app = await fixture(t, options);
  const { admin } = app;
  const { id, password } = await tenant(admin);
  const api = admin.authenticationManagement;
  await admin.clients.create({ clientId: 'app', redirectUris: [redirect_uri] });
  await api.copyFlow({ flow: 'browser', newName: flow });
  const steps = await api.getExecutions({ flow });
  const step = steps.find((e) => e.providerId === provider);
  assert.equal(step.requirement, 'DISABLED');
  if (settings.requirement === 'REQUIRED') {
    const parent = steps
      .slice(0, steps.indexOf(step))
      .reverse()
      .find((e) => e.level === step.level - 1 && e.authenticationFlow);
    await api.updateExecution({ flow }, { ...parent, requirement: 'REQUIRED' });
  }
  await api.updateExecution({ flow }, { ...step, requirement: settings.requirement ?? 'ALTERNATIVE' });
  await admin.realms.update({ realm: 'teams' }, { browserFlow: flow });
  await admin.users.update({ id }, { requiredActions: settings.actions ?? [alias] });
  const records = async () => (await admin.users.getCredentials({ id })).filter((c) => c.type === kind);
  return { ...app, id, password, api, records, login: loginFor(app.baseUrl, password) };
}
function loginFor(base, password) {
  return async (action) => {
    const url =
      base +
      '/realms/teams/protocol/openid-connect/auth?' +
      new URLSearchParams({
        client_id: 'app',
        scope: 'openid',
        redirect_uri,
        response_type: 'code',
        ...(action ? { kc_action: action } : {}),
      });
    return submit(await fetch(url), { username: 'alice', password });
  };
}
async function read(page) {
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('cache-control'), 'no-store');
  const html = await page.clone().text();
  const codes = [...html.matchAll(/<li>([A-Z1-9]{4}-[A-Z1-9]{4}-[A-Z1-9]{4})<\/li>/g)].map((m) => m[1]);
  assert.equal(new Set(codes).size, 12);
  return codes;
}
async function enroll(page) {
  const codes = await read(page);
  const result = await submit(page, confirm);
  assert.equal(result.status, 302);
  return codes;
}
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
