import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { HOTP } from 'otpauth';
import { setup, realm, redirect_uri, success } from './session-fixture.mjs';
import { fixture } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';

function browser(app) {
  const begin = (prior = '', params = {}) =>
    fetch(
      app.issuer +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({
          client_id: 'one',
          scope: 'openid',
          redirect_uri,
          response_type: 'code',
          ...params,
        }),
      { redirect: 'manual', headers: { cookie: prior } },
    );
  const form = (rememberMe = 'on') => ({ username: 'alice', password: app.password, rememberMe });
  const finish = async (response) => {
    assert.equal(response.status, 302);
    const code = new URL(response.headers.get('location')).searchParams.get('code');
    assert.ok(code);
    const tokens = await success(
      await app.token('one', { grant_type: 'authorization_code', redirect_uri, code }),
    );
    return { tokens, identity: cookie(response), headers: response.headers.getSetCookie() };
  };
  const signIn = async (choice, prior = '') => finish(await submit(await begin(prior), form(choice), prior));
  return { begin, signIn, form, finish };
}
const settings = {
  rememberMe: true,
  ssoSessionIdleTimeout: 15,
  ssoSessionMaxLifespan: 40,
  ssoSessionIdleTimeoutRememberMe: 60,
  ssoSessionMaxLifespanRememberMe: 120,
};
test('the opt-in is realm controlled and the saved login name only populates the form', async (t) => {
  const app = await setup(t);
  const { begin, signIn } = browser(app);
  assert.ok(!(await (await begin()).text()).includes('rememberMe'));
  const forged = await signIn('on');
  assert.equal((await app.sessions())[0].rememberMe, false);
  assert.ok(!forged.identity.includes('KEYCLOAK_REMEMBER_ME'));
  await app.admin.realms.update({ realm }, settings);
  const remembered = await signIn('ON');
  const hint = remembered.identity.split('; ').find((c) => c.startsWith('KEYCLOAK_REMEMBER_ME='));
  assert.ok(hint);
  const silent = await begin(hint, { prompt: 'none' });
  assert.equal(new URL(silent.headers.get('location')).searchParams.get('error'), 'login_required');
  const raw = '"><img src=x>';
  for (const [prior, params] of [
    [hint, { login_hint: raw }],
    ['KEYCLOAK_REMEMBER_ME=username:' + encodeURIComponent(raw), {}],
  ]) {
    const html = await (await begin(prior, params)).text();
    assert.ok(html.includes('&quot;&gt;&lt;img src=x&gt;'));
    assert.ok(!html.includes(raw));
  }
  const ordinary = await signIn('true', hint);
  assert.ok(ordinary.headers.some((h) => h.startsWith('KEYCLOAK_REMEMBER_ME=;') && h.includes('Max-Age=0')));
  assert.ok(ordinary.headers.some((h) => h.startsWith('KEYCLOAK_IDENTITY=') && !h.includes('Max-Age')));
  const direct = await success(
    await app.token('one', { grant_type: 'password', scope: 'openid', ...browser(app).form() }),
  );
  assert.ok(direct.refresh_expires_in <= 15);
  assert.equal((await app.sessions()).filter((s) => s.rememberMe).length, 1);
});
test('remembered grants use their own idle and maximum clocks and keep client limits', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const app = await setup(t);
  await app.admin.realms.update({ realm }, settings);
  const { signIn } = browser(app);
  const normal = await signIn('off');
  const remembered = await signIn('on');
  assert.equal(normal.tokens.expires_in, 40);
  assert.equal(remembered.tokens.expires_in, 120);
  assert.equal(remembered.tokens.refresh_expires_in, 60);
  await app.admin.clients.update(
    { id: app.clients.two },
    {
      attributes: {
        'client.session.idle.timeout': '24',
        'client.session.max.lifespan': '55',
        'access.token.lifespan': '-1',
      },
    },
  );
  t.mock.timers.tick(20000);
  assert.equal((await app.refresh('one', normal.tokens)).status, 400);
  const sibling = await app.login('two', remembered.identity);
  assert.equal(sibling.tokens.session_state, remembered.tokens.session_state);
  assert.equal(sibling.tokens.expires_in, 55);
  assert.equal(sibling.tokens.refresh_expires_in, 24);
  await app.admin.realms.update({ realm }, { ssoSessionIdleTimeout: 10, ssoSessionMaxLifespan: 30 });
  t.mock.timers.tick(30000);
  const renewed = await success(await app.refresh('one', remembered.tokens));
  assert.equal(renewed.expires_in, 70);
  assert.equal(renewed.refresh_expires_in, 60);
  await app.admin.realms.update({ realm }, { ssoSessionMaxLifespanRememberMe: 75 });
  t.mock.timers.tick(26000);
  assert.equal((await app.refresh('one', renewed)).status, 400);
  assert.deepEqual(await app.sessions(), []);
});
test('the selection survives an OTP challenge and takes effect only after authentication', async (t) => {
  const app = await setup(t);
  await app.admin.realms.update({ realm }, { ...settings, otpPolicyType: 'hotp' });
  await app.admin.users.update({ id: app.id }, { requiredActions: ['CONFIGURE_TOTP'] });
  const { begin, form, finish } = browser(app);
  const step = await submit(await begin(), form());
  assert.ok(!cookie(step).includes('KEYCLOAK_REMEMBER_ME'));
  const secret = (await step.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  const phone = new HOTP({ secret });
  const grant = await finish(await submit(step, { otp: phone.generate({ counter: 0 }), userLabel: 'Phone' }));
  assert.ok(grant.identity.includes('KEYCLOAK_REMEMBER_ME'));
  const challenge = await submit(await begin(), form());
  assert.equal(challenge.status, 200);
  assert.ok(!cookie(challenge).includes('KEYCLOAK_IDENTITY'));
  const result = await finish(await submit(challenge, { otp: phone.generate({ counter: 1 }) }));
  assert.ok(result.identity.includes('KEYCLOAK_REMEMBER_ME'));
  assert.deepEqual(
    (await app.sessions()).map((s) => s.rememberMe),
    [true, true],
  );
});
test('migration keeps legacy rows ordinary and a remembered sign-in survives server restart', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'remember-'));
  t.after(() => rm(dir, { force: true, recursive: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'app.sqlite') };
  const app = await setup(null, { storage });
  const { signIn } = browser(app);
  let ordinary, remembered;
  try {
    ordinary = await signIn('off');
  } finally {
    await app.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      "alter table sessions drop column remember_me; delete from knex_migrations where name='044-remember-me'",
    );
  } finally {
    db.close();
  }
  const config = { storage, bootstrapAdmin: app.bootstrapAdmin, port: Number(new URL(app.baseUrl).port) };
  const after = await fixture(null, config);
  try {
    await app.admin.realms.update({ realm }, settings);
    assert.equal((await app.sessions())[0].rememberMe, false);
    await success(await app.refresh('one', ordinary.tokens));
    remembered = await signIn('on');
  } finally {
    await after.server.close();
  }
  await fixture(t, config);
  const sibling = await app.login('two', remembered.identity);
  assert.equal(sibling.tokens.session_state, remembered.tokens.session_state);
  assert.ok(sibling.tokens.refresh_expires_in > 50);
  assert.deepEqual((await app.sessions()).map((s) => s.rememberMe).sort(), [false, true]);
});

test('a reauthentication form stays bound to the remembered sign-in it came from', async (t) => {
  const app = await setup(t);
  const { begin, signIn } = browser(app);
  await app.admin.realms.update({ realm }, settings);
  const prior = await signIn();
  const page = await begin(prior.identity, { prompt: 'login' });
  const html = await page.clone().text();
  assert.ok(html.includes('kc-attempted-username'));
  assert.ok(!html.includes('id="rememberMe"'));
  await app.admin.users.logout({ id: app.id });
  const result = await submit(page, { password: app.password }, prior.identity);
  assert.equal(result.status, 400);
  assert.deepEqual(await app.sessions(), []);
});
