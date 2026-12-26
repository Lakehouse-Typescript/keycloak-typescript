import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { TOTP, HOTP } from 'otpauth';
import { fixture, tenant, post } from './fixture.mjs';
import { submit } from './forms.mjs';

const realm = 'teams',
  alias = 'CONFIGURE_TOTP',
  redirect_uri = 'https://example.org/return';
async function setup(t, policy = {}, close = true) {
  const dir = await mkdtemp(join(tmpdir(), 'otp-'));
  t.after(() => rm(dir, { force: true, recursive: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'db.sqlite') };
  const app = await fixture(close ? t : null, { storage });
  const { admin, baseUrl, bootstrapAdmin } = app;
  const { id, password } = await tenant(admin);
  await admin.clients.create({ clientId: 'portal', redirectUris: [redirect_uri] });
  await admin.realms.update({ realm }, policy);
  const root = (base) => base + '/realms/teams/protocol/openid-connect/';
  const login = async (action = false) => {
    const params = new URLSearchParams({
      client_id: 'portal',
      redirect_uri,
      scope: 'openid',
      response_type: 'code',
      ...(action ? { kc_action: alias } : {}),
    });
    const start = await fetch(root(baseUrl) + 'auth?' + params);
    return submit(start, { username: 'alice', password });
  };
  const enroll = async () => {
    await admin.users.update({ id }, { requiredActions: [alias] });
    return login();
  };
  const grant = async (totp, base = baseUrl) => {
    const res = await post(root(base) + 'token', {
      grant_type: 'password',
      client_id: 'admin-cli',
      username: 'alice',
      password,
      totp,
    });
    if (res.status === 400) assert.equal((await res.json()).error, 'invalid_grant');
    return res.status;
  };
  const records = async () => (await admin.users.getCredentials({ id })).filter((c) => c.type === 'otp');
  const worker = () => fixture(t, { storage, bootstrapAdmin });
  return { ...app, storage, login, enroll, records, grant, worker, id };
}
async function key(page) {
  assert.equal(page.status, 200);
  const value = (await page.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(value, 'Authenticator setup key');
  return value;
}

test('counter enrollment resynchronizes forward, survives policy changes and advances once across workers', async (t) => {
  const { admin, storage, enroll, records, worker, grant } = await setup(t, {
    otpPolicyType: 'hotp',
    otpPolicyDigits: 8,
    otpPolicyAlgorithm: 'HmacSHA256',
    otpPolicyInitialCounter: 12,
    otpPolicyLookAheadWindow: 2,
    otpPolicyCodeReusable: true,
  });
  const page = await enroll();
  const secret = await key(page);
  assert.ok((await page.clone().text()).includes('initial counter 12'));
  const phone = new HOTP({ secret, algorithm: 'SHA256', digits: 8 });
  const code = (counter) => phone.generate({ counter });
  const retry = await submit(page, { otp: code(11) });
  assert.equal(retry.status, 200);
  assert.deepEqual(await records(), []);
  assert.equal((await submit(retry, { otp: code(14), userLabel: 'Phone' })).status, 302);
  const [first] = await records();
  assert.equal(JSON.stringify(first).includes(secret), false);
  assert.deepEqual(JSON.parse(first.credentialData), {
    subType: 'hotp',
    counter: 15,
    algorithm: 'HmacSHA256',
    digits: 8,
    period: 30,
  });
  await admin.realms.update(
    { realm },
    { otpPolicyType: 'totp', otpPolicyDigits: 6, otpPolicyAlgorithm: 'HmacSHA1' },
  );
  assert.equal(await grant(code(14)), 400);
  assert.equal(await grant(code(18)), 400);
  const other = await worker();
  assert.deepEqual((await Promise.all([grant(code(17)), grant(code(17), other.baseUrl)])).sort(), [200, 400]);
  assert.equal(await grant(code(16)), 400);
  assert.equal(JSON.parse((await records())[0].credentialData).counter, 18);
  const db = new Database(storage.filename, { readonly: true });
  try {
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM otp_uses').get().n, 0);
  } finally {
    db.close();
  }
});
test('time-based codes are consumed at enrollment and shared across browser and direct grants', async (t) => {
  const { storage, admin, id, login, enroll, grant, worker, records } = await setup(t, {
    otpPolicyDigits: 8,
    otpPolicyPeriod: 120,
  });
  const page = await enroll();
  const phone = new TOTP({ secret: await key(page), digits: 8, period: 120 });
  const first = phone.generate();
  assert.equal((await submit(page, { otp: first })).status, 302);
  const other = await worker();
  assert.equal(await grant(first, other.baseUrl), 400);
  const prompt = await login();
  const next = phone.generate({ timestamp: Date.now() + 120000 });
  const results = await Promise.all([
    submit(prompt, { otp: next }).then((r) => r.status === 302),
    grant(next, other.baseUrl).then((status) => status === 200),
  ]);
  assert.equal(results.filter(Boolean).length, 1);
  assert.equal(await grant(next), 400);
  const db = new Database(storage.filename);
  try {
    const uses = db.prepare('select * from otp_uses').all();
    assert.equal(uses.length, 2);
    assert.ok(
      uses.every(
        (row) =>
          /^[a-f0-9]{64}$/.test(row.fingerprint) && Math.abs(row.expires - Date.now() / 1000 - 360) < 20,
      ),
    );
    db.prepare('UPDATE otp_uses SET expires=0').run();
    assert.equal(await grant(next), 200);
    await admin.realms.update({ realm }, { otpPolicyCodeReusable: true });
    assert.equal(await grant(next), 200);
    await admin.realms.update({ realm }, { otpPolicyCodeReusable: false });
    assert.equal(await grant(next), 400);
    await admin.users.deleteCredential({ id, credentialId: (await records())[0].id });
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM otp_uses').get().n, 0);
  } finally {
    db.close();
  }
});
test('upgrading an existing authenticator preserves its seed, period and digits and defaults to single use', async (t) => {
  const app = await setup(
    t,
    { otpPolicyPeriod: 90, otpPolicyDigits: 8, otpPolicyAlgorithm: 'HmacSHA512' },
    false,
  );
  let phone;
  try {
    const page = await app.enroll();
    phone = new TOTP({ secret: await key(page), period: 90, digits: 8, algorithm: 'SHA512' });
    assert.equal((await submit(page, { otp: phone.generate() })).status, 302);
  } finally {
    await app.server.close();
  }
  const db = new Database(app.storage.filename);
  try {
    db.exec(
      "DROP TABLE otp_uses; ALTER TABLE credentials DROP COLUMN otp_data; DELETE FROM knex_migrations WHERE name='038-otp-policy'",
    );
    const settings = JSON.parse(db.prepare('SELECT settings FROM realms WHERE name=?').get(realm).settings);
    delete settings.otpPolicyCodeReusable;
    delete settings.otpPolicyInitialCounter;
    db.prepare('UPDATE realms SET settings=? WHERE name=?').run(JSON.stringify(settings), realm);
  } finally {
    db.close();
  }
  const next = await app.worker();
  next.admin.setConfig({ realmName: realm });
  assert.equal((await next.admin.realms.findOne({ realm })).otpPolicyCodeReusable, false);
  const record = (await next.admin.users.getCredentials({ id: app.id })).find((c) => c.type === 'otp');
  assert.deepEqual(JSON.parse(record.credentialData), {
    subType: 'totp',
    digits: 8,
    period: 90,
    algorithm: 'HmacSHA512',
    counter: 0,
  });
  const code = phone.generate();
  assert.equal(await app.grant(code, next.baseUrl), 200);
  await next.server.close();
  const restarted = await app.worker();
  assert.equal(await app.grant(code, restarted.baseUrl), 400);
});
test('application setup supports cancellation, device names and optional sign-out of other sessions', async (t) => {
  const { admin, login, records, id } = await setup(t, { otpPolicyCodeReusable: true });
  const old = await login();
  assert.equal(old.status, 302);
  const cancel = await submit(await login(true), { 'cancel-aia': 'true' });
  assert.equal(new URL(cancel.headers.get('location')).searchParams.get('kc_action_status'), 'cancelled');
  assert.deepEqual(await records(), []);
  const page = await login(true);
  const phone = new TOTP({ secret: await key(page) });
  const result = await submit(page, { otp: phone.generate(), userLabel: 'Phone' });
  assert.equal(result.status, 302);
  assert.equal(new URL(result.headers.get('location')).searchParams.get('kc_action_status'), 'success');
  assert.ok((await admin.users.listSessions({ id })).length >= 2);
  const second = await submit(await login(true), { otp: phone.generate() });
  const tablet = new TOTP({ secret: await key(second) });
  const missing = await submit(second, { otp: tablet.generate() });
  assert.ok((await missing.clone().text()).includes('Enter a device name'));
  const duplicate = await submit(missing, { otp: tablet.generate(), userLabel: 'Phone' });
  assert.ok((await duplicate.clone().text()).includes('different device name'));
  assert.equal(
    (await submit(duplicate, { otp: tablet.generate(), userLabel: 'Tablet', 'logout-sessions': 'on' }))
      .status,
    302,
  );
  assert.equal((await admin.users.listSessions({ id })).length, 1);
  assert.deepEqual(
    (await records()).map((c) => c.userLabel),
    ['Phone', 'Tablet'],
  );
});
test('OTP setup enforces current policy and enabled recovery steps', async (t) => {
  const { admin, enroll, records } = await setup(t);
  for (const fields of [
    { otpPolicyType: 'other' },
    { otpPolicyInitialCounter: -1 },
    { otpPolicyInitialCounter: 1.2 },
    { otpPolicyInitialCounter: 2147483648 },
    { otpPolicyCodeReusable: 'false' },
  ])
    await assert.rejects(admin.realms.update({ realm }, fields), (e) => e.response.status === 400);
  const pending = await enroll();
  assert.equal((await submit(pending, { 'cancel-aia': 'true' })).status, 400);
  const first = await enroll();
  await admin.realms.update({ realm }, { otpPolicyType: 'hotp' });
  assert.equal((await submit(first, { otp: new TOTP({ secret: await key(first) }).generate() })).status, 400);
  assert.deepEqual(await records(), []);
  const api = admin.authenticationManagement;
  await api.updateRequiredActionConfig({ alias }, { config: { 'add-recovery-codes': 'true' } });
  const page = await enroll();
  assert.equal((await submit(page, { otp: new HOTP({ secret: await key(page) }).generate() })).status, 302);
});
