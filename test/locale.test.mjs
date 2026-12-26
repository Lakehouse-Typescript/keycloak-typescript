import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { HOTP } from 'otpauth';
import { fixture, tenant, post } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';

const alias = 'update_user_locale',
  realm = 'teams',
  clientId = 'portal',
  redirectUri = 'https://app.example.org/done';
const html = (page) => page.clone().text();
const language = async (page) => (await html(page)).match(/<html lang="([^"]+)"/)?.[1];
const option = async (page, tag) => {
  const value = (await html(page)).match(new RegExp('<option value="([^"]+kc_locale=' + tag + ')"'))?.[1];
  assert.ok(value, 'Language option ' + tag);
  return new URL(value.replaceAll('&amp;', '&'));
};
const select = async (page, tag) =>
  fetch(await option(page, tag), { headers: { cookie: cookie(page) }, redirect: 'manual' });
const person = { username: 'alice', email: 'alice@example.org', firstName: 'A', lastName: 'B' };
async function setup(t, policy = {}, options = {}) {
  const mail = [];
  const { admin, baseUrl } = await fixture(t, {
    ...options,
    sendEmail: (m) => {
      mail.push(m);
    },
  });
  const { id, password } = await tenant(admin);
  const issuer = baseUrl + '/realms/' + realm,
    api = admin.authenticationManagement;
  const settings = {
    internationalizationEnabled: true,
    supportedLocales: ['en', 'de', 'de-AT', 'fr', 'pt-BR'],
    defaultLocale: 'en',
    registrationAllowed: true,
    eventsEnabled: true,
    ...policy,
  };
  await admin.realms.update({ realm }, settings);
  await admin.clients.create({ clientId, redirectUris: [redirectUri] });
  const start = (q = {}, headers = {}, path = 'auth') =>
    fetch(
      issuer +
        '/protocol/openid-connect/' +
        path +
        '?' +
        new URLSearchParams({
          client_id: clientId,
          response_type: 'code',
          redirect_uri: redirectUri,
          scope: 'openid profile',
          state: 'original',
          ...q,
        }),
      { headers, redirect: 'manual' },
    );
  const login = (page) => submit(page, { username: person.username, password });
  const read = () => admin.users.findOne({ id });
  const saved = async () => (await read()).attributes?.locale?.[0];
  const set = (value) => admin.users.update({ id }, { ...person, attributes: { locale: [value] } });
  const translate = (selectedLocale, key, value) =>
    admin.realms.addLocalization({ realm, selectedLocale, key }, value);
  const action = await api.getRequiredActionForAlias({ alias });
  const enable = (enabled) => api.updateRequiredAction({ alias }, { ...action, enabled });
  const token = async () => {
    const res = await post(issuer + '/protocol/openid-connect/token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      username: person.username,
      password,
      scope: 'openid profile',
    });
    assert.equal(res.status, 200);
    return (await res.json()).access_token;
  };
  return { admin, api, mail, issuer, id, start, login, read, saved, set, translate, action, enable, token };
}
test('Supported locales resolve in order and regional messages inherit language, realm and English text', async (t) => {
  const { start, translate, admin } = await setup(t, { defaultLocale: 'fr' });
  await translate('en', 'password', 'English password');
  await translate('fr', 'usernameOrEmail', 'French name');
  await translate('de', 'doLogIn', 'German login');
  await translate('de-AT', 'usernameOrEmail', 'Austrian name');
  const page = await start(
    { ui_locales: 'xx de-AT en' },
    { cookie: 'KEYCLOAK_LOCALE=fr', 'accept-language': 'pt-BR' },
  );
  assert.equal(await language(page), 'de-AT');
  const text = await html(page);
  for (const phrase of ['German login', 'Austrian name', 'English password'])
    assert.ok(text.includes(phrase));
  assert.ok((await html(await start({ ui_locales: 'de' }))).includes('French name'));
  assert.equal(await language(await start({ ui_locales: 'pt' })), 'pt-BR');
  assert.equal(await language(await start({ ui_locales: 'pt-PT en' })), 'en');
  assert.equal(
    await language(
      await start({ ui_locales: 'zz' }, { cookie: 'KEYCLOAK_LOCALE=de', 'accept-language': 'pt-BR' }),
    ),
    'de',
  );
  assert.equal(
    await language(await start({}, { 'accept-language': 'de;q=0,fr;q=0.3,pt-BR;q=0.9' })),
    'pt-BR',
  );
  assert.equal(await language(await start({}, { 'accept-language': 'xx;q=0.8' })), 'fr');
  assert.equal(await language(await start({ kc_locale: 'de', ui_locales: 'en' })), 'en');
  const labels = await admin.realms.getRealmLocalizationTexts({ realm, selectedLocale: 'de-AT' });
  assert.deepEqual(labels, { usernameOrEmail: 'Austrian name' });
});

test('A browser choice is single-use, bound to the current form and saved only after a correct login', async (t) => {
  const { start, login, saved, admin } = await setup(t);
  const form = await start({ ui_locales: 'fr' });
  const next = await select(form, 'de');
  assert.equal(await language(next), 'de');
  assert.match(cookie(next), /KEYCLOAK_LOCALE=de/);
  assert.equal((await select(form, 'fr')).status, 400);
  const retry = await submit(next, { username: person.username, password: 'incorrect' });
  assert.equal(await language(retry), 'de');
  assert.equal(await saved(), undefined);
  const result = await login(retry);
  assert.equal(new URL(result.headers.get('location')).searchParams.get('state'), 'original');
  assert.equal(await saved(), 'de');
  const events = await admin.realms.findEvents({ realm });
  assert.equal(
    events.filter((e) => e.type === 'UPDATE_PROFILE' && e.details?.updated_locale === 'de').length,
    1,
  );
  const another = await start();
  const other = await start();
  assert.equal(
    (await fetch(await option(another, 'fr'), { headers: { cookie: cookie(other) } })).status,
    400,
  );
  const mismatched = await start();
  const url = await option(mismatched, 'fr');
  url.pathname = url.pathname.replace('authenticate', 'registration');
  assert.equal((await fetch(url, { headers: { cookie: cookie(mismatched) } })).status, 400);
  assert.equal(await saved(), 'de');
});

test('The server rechecks realm languages and action settings before persisting a selection', async (t) => {
  const { start, login, saved, enable, admin, set } = await setup(t);
  await set('fr');
  const old = await select(await start(), 'de');
  await admin.realms.update({ realm }, { supportedLocales: ['fr', 'en'] });
  assert.equal((await login(old)).status, 302);
  assert.equal(await saved(), 'fr');
  const off = await select(await start(), 'en');
  await enable(false);
  assert.equal((await login(off)).status, 302);
  assert.equal(await saved(), 'fr');
  await enable(true);
  const prior = await start();
  await admin.realms.update({ realm }, { internationalizationEnabled: false });
  assert.equal((await select(prior, 'fr')).status, 400);
  const disabled = await start({ ui_locales: 'fr' }, { cookie: 'KEYCLOAK_LOCALE=fr' });
  assert.equal(await language(disabled), 'en');
  assert.doesNotMatch(await html(disabled), /id="login-select-toggle"/);
  assert.equal(await saved(), undefined);
});

test('A language hint leaves a new account unchanged and clears a previous browser preference', async (t) => {
  const { start, login, saved } = await setup(t);
  const form = await start({ ui_locales: 'de' }, { cookie: 'KEYCLOAK_LOCALE=fr' });
  const res = await submit(form, { username: 'alice', password: 'invalid' }, 'KEYCLOAK_LOCALE=fr');
  assert.equal(await language(res), 'de');
  const chosen = await start({ ui_locales: 'fr' });
  const session = await login(chosen);
  assert.equal(await saved(), undefined);
  const prior = cookie(session) + '; KEYCLOAK_LOCALE=fr';
  const silent = await start({ prompt: 'none' }, { cookie: prior });
  assert.equal(silent.status, 302);
  assert.ok(
    silent.headers.getSetCookie().some((s) => s.startsWith('KEYCLOAK_LOCALE=;') && s.includes('Max-Age=0')),
  );
  assert.equal(await saved(), undefined);
});

test('Switching the terms language re-renders the agreement and invalidates the previous prompt', async (t) => {
  const { start, login, saved, admin, api, id, read, set, translate } = await setup(t);
  const terms = 'TERMS_AND_CONDITIONS';
  const action = await api.getRequiredActionForAlias({ alias: terms });
  await api.updateRequiredAction({ alias: terms }, { ...action, enabled: true });
  await set('fr');
  await admin.users.update({ id }, { requiredActions: [terms] });
  await translate('de', 'termsText', '<p>Neue Vereinbarung</p>');
  const first = await login(await start({ ui_locales: 'en' }));
  assert.equal(await language(first), 'fr');
  const current = await select(first, 'de');
  assert.match(await html(current), /Neue Vereinbarung/);
  assert.equal(await saved(), 'de');
  assert.equal((await submit(first, { accept: 'true' })).status, 400);
  assert.deepEqual((await read()).requiredActions, [terms]);
  assert.equal((await submit(current, { accept: 'true' })).status, 302);
  assert.deepEqual((await read()).requiredActions, []);
});

test('Changing language during a second factor preserves the challenge and defers the profile write', async (t) => {
  const { start, login, saved, admin, id } = await setup(t, {
    otpPolicyType: 'hotp',
    otpPolicyInitialCounter: 4,
  });
  await admin.users.update({ id }, { requiredActions: ['CONFIGURE_TOTP'] });
  const setupPage = await login(await start());
  const secret = (await html(setupPage)).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  const phone = new HOTP({ secret });
  assert.equal((await submit(setupPage, { otp: phone.generate({ counter: 4 }) })).status, 302);
  const challenge = await login(await select(await start(), 'de'));
  assert.equal(await saved(), undefined);
  const changed = await select(challenge, 'fr');
  assert.match(await html(changed), /kc-otp-login-form/);
  assert.equal(await saved(), undefined);
  assert.equal((await submit(changed, { otp: phone.generate({ counter: 5 }) })).status, 302);
  assert.equal(await saved(), 'fr');
});

test('Locale is an account field and the required action completes silently after migration', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'locale-db-'));
  t.after(() => rm(dir, { force: true, recursive: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'test.sqlite') };
  const first = await fixture(null, { storage });
  let original;
  try {
    original = await tenant(first.admin);
    await first.admin.realms.update(
      { realm },
      { internationalizationEnabled: true, supportedLocales: ['fr', 'de', 'en'] },
    );
    await first.admin.users.update(
      { id: original.id },
      { ...person, attributes: { locale: ['de'] }, requiredActions: [alias] },
    );
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    for (const row of db.prepare('SELECT realm,data FROM realm_authentication').all()) {
      const state = JSON.parse(row.data);
      state.actions = state.actions.filter((a) => a.alias !== alias);
      db.prepare('UPDATE realm_authentication SET data=? WHERE realm=?').run(
        JSON.stringify(state),
        row.realm,
      );
    }
    assert.equal(
      db.prepare('DELETE FROM knex_migrations WHERE name=?').run('061-update-user-locale').changes,
      1,
    );
  } finally {
    db.close();
  }
  const { admin, baseUrl } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  admin.setConfig({ realmName: realm });
  const actions = (await admin.authenticationManagement.getRequiredActions()).filter(
    (a) => a.alias === alias,
  );
  assert.equal(actions.length, 1);
  assert.deepEqual([actions[0].priority, actions[0].enabled, actions[0].defaultAction], [1000, true, false]);
  await admin.clients.create({ clientId, redirectUris: [redirectUri] });
  const page = await fetch(
    baseUrl +
      '/realms/' +
      realm +
      '/protocol/openid-connect/auth?' +
      new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: 'openid',
      }),
  );
  const response = await submit(page, { username: 'alice', password: original.password });
  assert.equal(response.status, 302);
  assert.match(cookie(response), /KEYCLOAK_LOCALE=de/);
  assert.deepEqual((await admin.users.findOne({ id: original.id })).requiredActions, []);
});

test('Account profile changes take effect for login, email actions and ID token mapping', async (t) => {
  const { issuer, id, admin, api, mail, token, saved, login, start, translate } = await setup(t);
  const url = issuer + '/account/',
    headers = {
      authorization: 'Bearer ' + (await token()),
      accept: 'application/json',
      'content-type': 'application/json',
    };
  const account = await (await fetch(url, { headers })).json();
  const field = account.userProfileMetadata.attributes.find((f) => f.name === 'locale');
  assert.equal(field.readOnly, false);
  const edit = (attrs) =>
    fetch(url, { method: 'POST', headers, body: JSON.stringify({ ...person, attributes: attrs }) });
  assert.equal((await edit({ locale: ['de', 'fr'] })).status, 400);
  assert.equal((await edit({ locale: ['fr'] })).status, 204);
  assert.equal(await saved(), 'fr');
  const terms = 'TERMS_AND_CONDITIONS';
  const action = await api.getRequiredActionForAlias({ alias: terms });
  await api.updateRequiredAction({ alias: terms }, { ...action, enabled: true });
  await translate('fr', 'termsTitle', 'Accord');
  await admin.users.executeActionsEmail({ id, clientId, redirectUri, actions: [terms] });
  const challenge = await submit(await fetch(mail[0].text.split('\n\n')[1]), {});
  assert.equal(await language(challenge), 'fr');
  assert.match(await html(challenge), /Accord/);
  assert.equal((await submit(challenge, { accept: 'true' })).status, 200);
  assert.match(cookie(await login(await start({ ui_locales: 'de' }))), /KEYCLOAK_LOCALE=fr/);
});
