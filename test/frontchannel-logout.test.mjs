import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { setup, realm, redirect_uri, success } from './session-fixture.mjs';
import { audienceMapper } from './exchange.mjs';
import { registrationRequest } from './registration-contract.mjs';

const settings = (name) => ({
  name: 'Portal & <' + name + '>',
  frontchannelLogout: true,
  attributes: { 'frontchannel.logout.url': 'https://' + name + '.example.org/end?ref=app' },
});
const end = (app, login, extra = {}) =>
  fetch(
    app.issuer +
      '/protocol/openid-connect/logout?' +
      new URLSearchParams({
        id_token_hint: login.tokens.id_token,
        ...extra,
      }),
    { redirect: 'manual', headers: { cookie: login.identity } },
  );
const frames = (html) =>
  [...html.matchAll(/<iframe [^>]*src="([^"]+)"/g)].map((m) => new URL(m[1].replaceAll('&amp;', '&')));

test('one committed browser logout renders each participating application once with a limited frame policy', async (t) => {
  const app = await setup(t, {}, settings);
  const first = await app.login('one');
  await app.login('one', first.identity);
  await app.login('two', first.identity);
  const state = 'return "á" <app>';
  const requests = await Promise.all(
    [1, 2].map(() => end(app, first, { post_logout_redirect_uri: redirect_uri, state })),
  );
  assert.deepEqual(requests.map((r) => r.status).sort(), [200, 302]);
  const response = requests.find((r) => r.status === 200);
  const html = await response.text();
  const urls = frames(html);
  assert.deepEqual(urls.map((u) => u.hostname).sort(), ['one.example.org', 'two.example.org']);
  for (const url of urls) {
    assert.equal(url.searchParams.get('ref'), 'app');
    assert.equal(url.searchParams.get('iss'), app.issuer);
    assert.ok(url.searchParams.get('sid') === first.tokens.session_state);
  }
  assert.ok(html.includes('Portal &amp; &lt;one&gt;'));
  assert.ok(!html.includes(first.tokens.id_token));
  assert.ok(!html.includes(first.tokens.access_token));
  assert.ok(!html.includes(state));
  const policy = response.headers.get('content-security-policy');
  const sources = policy.match(/frame-src ([^;]+)/)[1].split(' ');
  assert.deepEqual(sources.sort(), ['https://one.example.org', 'https://two.example.org']);
  assert.ok(policy.includes("frame-ancestors 'none'"));
  assert.ok(policy.includes("script-src 'nonce-" + html.match(/<script nonce="([^"]+)"/)[1] + "'"));
  assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal((await app.sessions()).length, 0);
});

test('a token exchange participant receives the public sign-in ID when the browser logs out', async (t) => {
  const app = await setup(t, {}, (name) =>
    name === 'one'
      ? { protocolMappers: [audienceMapper('two')] }
      : {
          ...settings(name),
          attributes: { ...settings(name).attributes, 'standard.token.exchange.enabled': 'true' },
        },
  );
  const first = await app.login('one');
  await success(
    await app.token('two', {
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: first.tokens.access_token,
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      scope: 'openid',
    }),
  );
  const html = await (await end(app, first)).text();
  const urls = frames(html);
  assert.equal(urls.length, 1);
  assert.equal(urls[0].hostname, 'two.example.org');
  assert.ok(urls[0].searchParams.get('sid') === first.tokens.session_state);
  assert.ok(!html.includes('<script'));
  assert.ok(!html.includes('id="continue"'));
});

test('client expiry removes just that client from front-channel delivery', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const app = await setup(t, {}, (name) => ({
    ...settings(name),
    attributes: {
      ...settings(name).attributes,
      ...(name === 'one' ? { 'client.session.idle.timeout': '10' } : {}),
    },
  }));
  const first = await app.login('one');
  const second = await app.login('two', first.identity);
  t.mock.timers.tick(11000);
  const html = await (await end(app, second)).text();
  assert.deepEqual(
    frames(html).map((url) => url.hostname),
    ['two.example.org'],
  );
  assert.equal((await app.sessions()).length, 0);
});

test('registration validates front-channel callback URLs and flags before consuming an initial token', async (t) => {
  const app = await setup(t);
  const { token } = await app.admin.realms.createClientsInitialAccess(
    { realm },
    { count: 1, expiration: 300 },
  );
  const create = (fields) =>
    registrationRequest('POST', app.issuer + '/clients-registrations/openid-connect', token, {
      redirect_uris: [redirect_uri],
      token_endpoint_auth_method: 'none',
      ...fields,
    });
  const invalid = [
    '/relative',
    'https://user@app.example/logout',
    'https://app.example/finish#page',
    'https://app.example/*',
  ];
  for (const uri of invalid) assert.equal((await create({ frontchannel_logout_uri: uri })).status, 400);
  assert.equal((await create({ frontchannel_logout_session_required: 'yes' })).status, 400);
  assert.equal((await create({ frontchannel_logout_uri: 'https://app.example/logout' })).status, 201);
});

test('incomplete or unsuitable frame destinations preserve local logout and the registered return URL', async (t) => {
  const app = await setup(t, {}, (name) => ({
    ...settings(name),
    attributes: {
      'frontchannel.logout.url':
        name === 'one' ? 'https://app.example/a#section' : 'https://user@app.example/logout',
    },
  }));
  const first = await app.login('one');
  await app.login('two', first.identity);
  const response = await end(app, first, { post_logout_redirect_uri: redirect_uri });
  assert.equal(response.status, 302);
  assert.equal(response.headers.get('location'), redirect_uri);
  assert.equal((await app.sessions()).length, 0);
});
