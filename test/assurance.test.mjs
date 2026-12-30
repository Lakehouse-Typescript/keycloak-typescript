import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { TOTP } from 'otpauth';
import { decodeJwt } from 'jose';
import { fixture, post } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { contextFixture, stepFlow, essential, levelProvider } from './assurance-contract.mjs';
import { credentialApi } from './account-credentials-contract.mjs';
import { priorLevel } from '../dist/authentication/assurance.js';

const realm = 'step';
const acr = (tokens, expected) => {
  for (const token of [tokens.access_token, tokens.id_token]) assert.equal(decodeJwt(token).acr, expected);
};
async function setup(t, age = 3600, options = {}) {
  const local = await fixture(t, options);
  const { admin } = local;
  const context = await contextFixture(admin, realm);
  await stepFlow(admin, 'Step up', age);
  await admin.realms.update(
    { realm },
    {
      browserFlow: 'Step up',
      otpPolicyCodeReusable: true,
      attributes: { 'acr.loa.map': '{"password":1,"mfa":2}' },
    },
  );
  const password = async () => {
    const r = await context.signIn();
    const first = await context.finish(r);
    acr(first, 'password');
    return { prior: cookie(r), first };
  };
  const challenge = async (prior) => {
    const page = await context.start({ claims: essential('mfa') }, prior);
    const html = await page.clone().text();
    assert.equal(page.status, 200);
    assert.doesNotMatch(html, /id="password"/);
    const secret = html.match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
    assert.ok(secret);
    const phone = new TOTP({ secret });
    return {
      page,
      phone,
      verify: (identity = prior) => submit(page, { otp: phone.generate(), userLabel: 'Mobile' }, identity),
    };
  };
  return { ...local, ...context, password, challenge };
}

test('Step-up keeps the session ID, isolates prior refresh grants and serves the verified level to other applications', async (t) => {
  const { password, challenge, finish, renew, start, issuer, app, admin, register, login } = await setup(t);
  const { prior, first } = await password();
  const { verify } = await challenge(prior);
  const elevated = await finish(await verify());
  acr(elevated, 'mfa');
  assert.equal(elevated.session_state, first.session_state);
  acr(await renew(first), 'password');
  acr(await renew(elevated), 'mfa');
  const check = await post(issuer + '/protocol/openid-connect/token/introspect', {
    ...app.credentials,
    token: elevated.access_token,
  });
  const data = await check.json();
  assert.equal(data.active, true);
  assert.equal(data.acr, 'mfa');
  const sibling = await register('sibling', []);
  await admin.clients.update(
    { id: sibling.id },
    { attributes: { 'acr.loa.map': '{"employee":1,"verified":2}' } },
  );
  const shared = await login(undefined, sibling, prior, { acr_values: 'verified' });
  acr(shared.tokens, 'verified');
  const implicit = await start(
    { prompt: 'none', response_type: 'id_token token', nonce: 'test', acr_values: 'mfa' },
    prior,
  );
  const values = new URLSearchParams(new URL(implicit.headers.get('location')).hash.slice(1));
  acr(Object.fromEntries(values), 'mfa');
  const impossible = await start({ claims: essential('3') }, prior);
  assert.equal(impossible.status, 400);
});

test('Account removal checks the level in each token and commits a single removal', async (t) => {
  const { app, admin, alice, password, challenge, finish, issuer } = await setup(t);
  const roles = (await admin.clientScopes.find()).find((s) => s.name === 'roles');
  await admin.clients.addDefaultClientScope({ id: app.id, clientScopeId: roles.id });
  const { prior, first } = await password();
  const { verify } = await challenge(prior);
  const elevated = await finish(await verify());
  acr(elevated, 'mfa');
  const [otp] = (await admin.users.getCredentials({ id: alice.id })).filter((c) => c.type === 'otp');
  const path = '/' + otp.id;
  const basic = credentialApi(issuer, first.access_token);
  await basic(path, 'DELETE', undefined, 403);
  assert.equal((await basic('?type=otp'))[0].userCredentialMetadatas.length, 1);
  const remove = async () =>
    (
      await fetch(issuer + '/account/credentials' + path, {
        method: 'DELETE',
        headers: { authorization: 'Bearer ' + elevated.access_token },
      })
    ).status;
  assert.deepEqual((await Promise.all([remove(), remove()])).sort(), [204, 404]);
  assert.deepEqual((await basic('?type=otp'))[0].userCredentialMetadatas, []);
});

test('Credential actions use the strongest available method and preserve the current session on removal', async (t) => {
  const { admin, alice, password, start, challenge, finish } = await setup(t);
  const { prior } = await password();
  const configure = { kc_action: 'CONFIGURE_TOTP' };
  const first = await start(configure, prior);
  assert.match(await first.text(), /id="saveTOTPBtn"/);
  const { verify, phone } = await challenge(prior);
  await finish(await verify());
  const otp = (await admin.users.getCredentials({ id: alice.id })).find((c) => c.type === 'otp');
  const remove = { kc_action: 'delete_credential:' + otp.id };
  const fresh = await password();
  for (const action of [configure, remove]) {
    const page = await start(action, fresh.prior);
    assert.match(await page.clone().text(), /id="otp"/);
    assert.doesNotMatch(await page.text(), /id="(kc-accept|saveTOTPBtn|password)"/);
  }
  const signedIn = await submit(await start(remove, fresh.prior), { otp: phone.generate() }, fresh.prior);
  assert.match(await signedIn.clone().text(), /id="kc-accept"/);
  const result = await submit(signedIn, { accept: 'true' }, fresh.prior);
  assert.equal(result.status, 302);
  const tokens = await finish(result);
  assert.equal(tokens.session_state, fresh.first.session_state);
  assert.deepEqual(
    (await admin.users.getCredentials({ id: alice.id })).map((c) => c.type),
    ['password'],
  );
  assert.equal((await admin.users.listSessions({ id: alice.id })).length, 1);
});

test('A zero age level applies to the current grant and requires fresh proof on the next request', async (t) => {
  const { password, challenge, finish, start } = await setup(t, 0);
  const { prior } = await password();
  const { verify } = await challenge(prior);
  acr(await finish(await verify()), 'mfa');
  acr(await finish(await start({ prompt: 'none' }, prior)), 'password');
  const silent = await start({ prompt: 'none', acr_values: 'mfa' }, prior);
  assert.equal(new URL(silent.headers.get('location')).searchParams.get('error'), 'login_required');
  assert.match(await (await start({ acr_values: 'mfa' }, prior)).text(), /id="otp"/);
  assert.match(await (await start({ acr_values: 'mfa', max_age: '0' }, prior)).text(), /id="password"/);
});

test('In-flight step-up requires the original live sign-in and unchanged flow and ACR settings', async (t) => {
  const { admin, app, alice, password, challenge } = await setup(t);
  const { prior } = await password();
  const missing = await challenge(prior);
  assert.equal((await missing.verify('')).status, 400);
  const remapped = await challenge(prior);
  await admin.clients.update({ id: app.id }, { attributes: { 'acr.loa.map': '{"mfa":3}' } });
  assert.equal((await remapped.verify()).status, 400);
  await admin.clients.update({ id: app.id }, { attributes: { 'acr.loa.map': '' } });
  const changed = await challenge(prior);
  const api = admin.authenticationManagement;
  const condition = (await api.getExecutions({ flow: 'Step up level 2' })).find(
    (s) => s.providerId === levelProvider,
  );
  const entry = await api.getConfig({ id: condition.authenticationConfig });
  await api.updateConfig({ ...entry, config: { ...entry.config, 'loa-max-age': '20' } });
  assert.equal((await changed.verify()).status, 400);
  const ended = await challenge(prior);
  await admin.users.logout({ id: alice.id });
  assert.equal((await ended.verify()).status, 400);
  assert.deepEqual(
    (await admin.users.getCredentials({ id: alice.id })).map((c) => c.type),
    ['password'],
  );
  assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
});

test('Level timers include the exact boundary and expiry of a lower proof ends reuse of the higher proof', () => {
  const flow = {
    steps: [1, 2].map((n) => ({ providerId: levelProvider, configId: String(n), requirement: 'REQUIRED' })),
  };
  const state = {
    configs: [1, 2].map((n) => ({
      id: String(n),
      config: { 'loa-condition-level': String(n), 'loa-max-age': String(n * 100) },
    })),
  };
  const age = (times, now) => priorLevel(state, flow, JSON.stringify(times), now);
  assert.equal(age({ 1: 100, 2: 110 }, 200), 2);
  assert.equal(age({ 1: 100, 2: 110 }, 201), -1);
  assert.equal(age({ 1: 250, 2: 100 }, 301), 1);
  assert.equal(age({ 1: 400, 2: 400 }, 399), -1);
  assert.equal(age({ 1: 250, 2: 300, 3: 290 }, 320), 2);
});

test('The assurance migration preserves existing grants and stores new proofs across restarts', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'assurance-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(directory, 'data.sqlite') };
  const app = await setup(null, 3600, { storage });
  const options = { storage, bootstrapAdmin: app.bootstrapAdmin, port: Number(new URL(app.baseUrl).port) };
  let legacy;
  try {
    legacy = await app.password();
  } finally {
    await app.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      "alter table sessions drop column assurance; alter table sessions drop column verified_levels; alter table devices drop column assurance; delete from knex_migrations where name='056-authentication-levels'",
    );
  } finally {
    db.close();
  }
  const after = await fixture(null, options);
  let prior;
  try {
    acr(await app.renew(legacy.first), 'password');
    const silent = await app.start({ prompt: 'none', acr_values: 'mfa' }, legacy.prior);
    assert.equal(new URL(silent.headers.get('location')).searchParams.get('error'), 'login_required');
    ({ prior } = await app.password());
    const { verify } = await app.challenge(prior);
    acr(await app.finish(await verify()), 'mfa');
  } finally {
    await after.server.close();
  }
  await fixture(t, options);
  acr(await app.finish(await app.start({ prompt: 'none', acr_values: 'mfa' }, prior)), 'mfa');
});
