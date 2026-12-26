import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { fixture, post } from './fixture.mjs';
import { cookie } from './forms.mjs';
import { setup, redirect_uri } from './session-fixture.mjs';
import { hidden, participant } from './saml-frontchannel-contract.mjs';

const origin = 'https://saml.example.org';
async function pending(t, transport = 'POST', options = {}) {
  const app = await setup(t, options);
  const party = await participant(app.admin, app.issuer, origin, 'portal', transport);
  async function start() {
    const { identity, tokens } = await app.login('one');
    const { profile } = await party.login(null, identity);
    const page = await fetch(
      app.issuer +
        '/protocol/openid-connect/logout?' +
        new URLSearchParams({
          id_token_hint: tokens.id_token,
          post_logout_redirect_uri: redirect_uri,
          state: 'original state',
        }),
      { headers: { cookie: identity }, redirect: 'manual' },
    );
    assert.equal(page.status, party.redirect ? 302 : 200);
    const data = party.redirect
      ? new URL(page.headers.get('location')).search.slice(1)
      : hidden(await page.text());
    const request = await party.read(data, profile);
    const binding = cookie(page);
    assert.match(binding, /KC_SAML_LOGOUT_/);
    const answer = party.answer(request);
    const send = (fields = answer, session = binding, endpoint = party.entryPoint) =>
      post(endpoint, fields, { cookie: session });
    return { binding, request, send, answer };
  }
  return { ...app, party, start };
}
function returned(res) {
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), redirect_uri + '?state=original+state');
}
async function storage(t) {
  const dir = await mkdtemp(join(tmpdir(), 'saml-front-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return { type: 'sqlite', filename: join(dir, 'test.sqlite') };
}

test('SAML browser logout checks the browser, destination, issuer, signature, request and final return exactly once', async (t) => {
  const app = await pending(t);
  const { request, send, answer, binding } = await app.start();
  assert.deepEqual(await app.sessions(), []);
  assert.equal((await send(answer, '')).status, 400);
  for (const fields of [
    app.party.answer(request, { signed: false }),
    app.party.answer(request, { destination: origin }),
    app.party.answer(request, { from: origin }),
    app.party.answer({ ID: 'ID_unrelated' }),
    { ...answer, SAMLRequest: answer.SAMLResponse },
  ])
    assert.equal((await send(fields)).status, 400);
  const fresh = await app.login('two');
  assert.equal((await send(answer, binding + '; ' + fresh.identity)).status, 400);
  returned(await send());
  assert.equal((await send()).status, 400);
  assert.equal((await app.sessions()).length, 1);
});

test('Signed Redirect logout continues after an application reports a failed sign-out', async (t) => {
  const app = await pending(t, 'Redirect');
  const { request, binding } = await app.start();
  const url = await app.party.sp.getLogoutResponseUrlAsync(request, '', {}, false);
  const result = await fetch(url, { headers: { cookie: binding }, redirect: 'manual' });
  returned(result);
});
test('HTTP-Artifact delivers the original session index after local SSO removal', async (t) => {
  const app = await pending(t, 'Artifact');
  const { send } = await app.start();
  assert.deepEqual(await app.sessions(), []);
  returned(await send());
});
test('Pending SAML logout follows changes to the responding application and registered OpenID return URL', async (t) => {
  const app = await pending(t);
  const first = await app.start();
  await app.admin.clients.update(app.party.ref, { attributes: { 'saml.signature.algorithm': 'RSA_SHA512' } });
  assert.equal((await first.send()).status, 400);
  const second = await app.start();
  await app.admin.clients.update({ id: app.clients.one }, { redirectUris: ['https://changed.example.org/'] });
  assert.equal((await second.send()).status, 400);
});
test('Independent workers consume a shared logout response once and respect expiry', async (t) => {
  const db = await storage(t);
  const app = await pending(t, 'POST', { storage: db });
  const second = await fixture(t, { storage: db, bootstrapAdmin: app.bootstrapAdmin, hostname: app.baseUrl });
  const alternate = second.baseUrl + new URL(app.party.entryPoint).pathname;
  const first = await app.start();
  const results = await Promise.all([first.send(), first.send(first.answer, first.binding, alternate)]);
  assert.deepEqual(results.map((r) => r.status).sort(), [302, 400]);
  returned(results.find((r) => r.status === 302));
  const next = await app.start();
  const file = new Database(db.filename);
  try {
    assert.equal(
      file.prepare("update tickets set expires=0 where kind='saml-logout-return'").run().changes,
      1,
    );
  } finally {
    file.close();
  }
  assert.equal((await next.send()).status, 400);
});
test('SAML initiated logout returns through an OpenID Connect frame and preserves the initiating RelayState', async (t) => {
  const app = await setup(t, {}, () => ({
    frontchannelLogout: true,
    attributes: { 'frontchannel.logout.url': 'https://frame.example.org/out' },
  }));
  const first = await participant(app.admin, app.issuer, origin, 'one');
  const second = await participant(app.admin, app.issuer, origin, 'two');
  const { identity } = await app.login('one');
  const a = await first.login(null, identity),
    b = await second.login(null, identity);
  const result = await fetch(await first.sp.getLogoutUrlAsync(a.profile, 'cart & shipping', {}), {
    headers: { cookie: identity },
    redirect: 'manual',
  });
  assert.equal(result.status, 200);
  const request = await second.read(hidden(await result.text()), b.profile);
  const frame = await post(second.entryPoint, second.answer(request), { cookie: cookie(result) });
  assert.equal(frame.status, 200);
  const html = await frame.text();
  assert.match(html, /iframe hidden[^>]+https:\/\/frame.example.org\/out/);
  const url = html.match(/id="continue" href="([^"]+)"/)[1];
  const visit = () => fetch(url, { headers: { cookie: cookie(frame) }, redirect: 'manual' });
  const response = await visit();
  assert.equal(response.status, 200);
  const fields = hidden(await response.text());
  assert.equal(fields.RelayState, 'cart & shipping');
  assert.ok((await first.sp.validatePostResponseAsync(fields)).loggedOut);
  assert.equal((await visit()).status, 400);
});
