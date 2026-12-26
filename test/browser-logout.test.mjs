import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { setup, realm, redirect_uri, success } from './session-fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { post } from './fixture.mjs';

const fields = { client_id: 'one', post_logout_redirect_uri: redirect_uri, state: 'expected' };
const endpoint = (app) => app.issuer + '/protocol/openid-connect/logout';
const start = (app, identity, q = fields) =>
  fetch(endpoint(app) + '?' + new URLSearchParams(q), { redirect: 'manual', headers: { cookie: identity } });
const action = async (page) =>
  new URL((await page.clone().text()).match(/action="([^"]+)"/)[1].replaceAll('&amp;', '&'));

test('logout approval is tied to the browser, current identity, tab and original application', async (t) => {
  const app = await setup(t);
  const first = await app.login('one'),
    other = await app.login('two');
  const page = await start(app, first.identity);
  assert.equal(page.status, 200);
  assert.ok(page.headers.get('set-cookie').includes('HttpOnly'));
  assert.equal(page.headers.get('cache-control'), 'no-store');
  const body = await page.clone().text();
  assert.ok(!body.includes(first.tokens.id_token));
  const code = body.match(/name="session_code" value="([^"]+)"/)[1];
  const url = await action(page);
  const headers = { cookie: cookie(page) + '; ' + first.identity };
  assert.equal((await post(url, { session_code: code }, { cookie: first.identity })).status, 400);
  assert.equal((await submit(page, {}, other.identity)).status, 400);
  assert.equal((await submit(page, { session_code: 'wrong' }, first.identity)).status, 400);
  const second = await start(app, headers.cookie);
  assert.equal((await submit(second, { session_code: code }, first.identity)).status, 400);
  url.searchParams.set('client_id', 'two');
  assert.equal((await post(url, { session_code: code }, headers)).status, 400);
  assert.equal((await app.sessions()).length, 2);
  const responses = await Promise.all(
    [1, 2].map(() =>
      submit(page, { state: 'changed', post_logout_redirect_uri: 'https://other.example/' }, first.identity),
    ),
  );
  assert.deepEqual(responses.map((r) => r.status).sort(), [302, 400]);
  assert.equal(
    responses.find((r) => r.status === 302).headers.get('location'),
    redirect_uri + '?state=expected',
  );
  assert.equal((await submit(page, {}, first.identity)).status, 400);
  assert.equal((await app.sessions()).length, 1);
  await success(await app.refresh('two', other.tokens));
});

test('logout rechecks callback registration and expires at the realm user action lifetime', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const app = await setup(t);
  await app.admin.realms.update({ realm }, { accessCodeLifespanUserAction: 12 });
  const { identity, tokens } = await app.login('one');
  const page = await start(app, identity);
  assert.match(page.headers.get('set-cookie'), /Max-Age=12/);
  const id = app.clients.one;
  const original = await app.admin.clients.findOne({ id });
  const update = (attributes) => app.admin.clients.update({ id }, { ...original, attributes });
  await update({ 'post.logout.redirect.uris': '-' });
  assert.equal((await submit(page, {}, identity)).status, 400);
  await update({ 'post.logout.redirect.uris': '+' });
  const next = await start(app, identity);
  t.mock.timers.tick(12000);
  assert.equal((await submit(next, {}, identity)).status, 400);
  await success(await app.refresh('one', tokens));
});

test('a localized confirmation preserves the registered return URL and escapes display text', async (t) => {
  const app = await setup(t, {}, () => ({
    rootUrl: 'https://app.example/',
    baseUrl: '/home',
    attributes: { 'logout.confirmation.enabled': 'true' },
  }));
  await app.admin.realms.update(
    { realm },
    { internationalizationEnabled: true, supportedLocales: ['en', 'de'] },
  );
  for (const [key, value] of [
    ['logoutConfirmHeader', 'Abmelden <jetzt>?'],
    ['successLogout', 'Abgemeldet'],
  ])
    await app.admin.realms.addLocalization({ realm, selectedLocale: 'de', key }, value);
  const { identity } = await app.login('one');
  const page = await start(app, identity);
  const url = await action(page);
  url.searchParams.set('kc_locale', 'de');
  const prior = cookie(page) + '; ' + identity;
  const localized = await fetch(url, { headers: { cookie: prior } });
  const html = await localized.clone().text();
  assert.match(html, /lang="de"/);
  assert.ok(html.includes('Abmelden &lt;jetzt&gt;?'));
  assert.ok(html.includes('href="https://app.example/home"'));
  const done = await submit(localized, {}, prior);
  assert.equal(done.status, 200);
  const result = await done.text();
  assert.ok(result.includes('Abgemeldet'));
  assert.ok(result.includes('href="' + redirect_uri + '?state=expected"'));
  assert.equal((await app.sessions()).length, 0);
});

test('expired ID tokens identify an online session only for logout and leave offline access intact', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const app = await setup(t);
  await app.admin.realms.update({ realm }, { accessTokenLifespan: 5 });
  const online = await app.login('one');
  const offline = await success(await app.grant('two', 'openid offline_access'));
  t.mock.timers.tick(6000);
  const info = (token) =>
    fetch(app.issuer + '/protocol/openid-connect/userinfo', {
      headers: { authorization: 'Bearer ' + token },
    });
  assert.equal((await info(online.tokens.access_token)).status, 401);
  assert.equal((await info(online.tokens.id_token)).status, 401);
  assert.equal((await start(app, '', { id_token_hint: online.tokens.access_token })).status, 400);
  assert.equal((await app.sessions()).length, 1);
  const result = await start(app, '', { id_token_hint: online.tokens.id_token });
  assert.equal(result.status, 200);
  assert.ok((await result.text()).includes('You are logged out'));
  assert.equal((await app.sessions()).length, 0);
  assert.equal((await start(app, '', { id_token_hint: offline.id_token })).status, 200);
  await success(await app.refresh('two', offline));
});

test('repeated hints for a closed sign-in cannot silently sign out another browser session', async (t) => {
  const app = await setup(t);
  const first = await app.login('one');
  const q = { ...fields, id_token_hint: first.tokens.id_token };
  assert.equal((await start(app, first.identity, q)).status, 302);
  const current = await app.login('one');
  const confirm = await start(app, current.identity, q);
  assert.equal(confirm.status, 200);
  assert.equal((await app.sessions()).length, 1);
  assert.equal((await submit(confirm, {}, current.identity)).status, 302);
  assert.equal((await app.sessions()).length, 0);
});
