import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';
import { fixture, tenant, masterAdmin } from '../test/fixture.mjs';
import { artifactReceiver, authentication, signMessage } from '../test/saml-incoming-contract.mjs';
import { participant } from '../test/saml-frontchannel-contract.mjs';
const {
  REFERENCE_URL: reference,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
  TEST_ADMIN_PASSWORD,
} = process.env;
if (reference && !['localhost', '127.0.0.1', '[::1]'].includes(new URL(reference).hostname))
  throw Error('Use an isolated loopback server');
if (type && (!['mysql', 'postgres'].includes(type) || !new URL(url).pathname.endsWith('_test')))
  throw Error('Use a dedicated test database');
const artifactReturn = process.argv.includes('--artifact-return');
const incoming = process.argv.includes('--incoming') || artifactReturn ? await artifactReceiver() : undefined;
const local = reference
  ? null
  : await fixture(null, {
      ...(incoming ? { clientRequestOrigins: [incoming.origin] } : {}),
      ...(type
        ? {
            storage: { type, url },
            bootstrapAdmin: { username: 'local-check', password: TEST_ADMIN_PASSWORD || randomUUID() },
          }
        : {}),
    });
const base = reference ?? local.baseUrl,
  admin = local?.admin ?? (await masterAdmin(base, REFERENCE_USER, REFERENCE_PASSWORD));
const realm = 'saml-front-' + randomUUID(),
  issuer = base + '/realms/' + realm;
const apps = new Map(),
  visited = [],
  errors = [];
let browser,
  created = false;
function artifactForm(app, xml) {
  const artifact = incoming.offer(app, xml);
  return `<form action="${app.entryPoint}" method="post"><input type="hidden" name="SAMLart" value="${artifact}"></form><script>document.forms[0].submit()</script>`;
}
const server = createServer(async (req, res) => {
  try {
    res.setHeader('content-type', 'text/html; charset=utf-8');
    const target = new URL(req.url, origin);
    if (target.pathname === '/favicon.ico') return res.writeHead(204).end();
    if (target.pathname === '/finished') return res.end('OpenID Connect finished');
    const app = apps.get(target.pathname.split('/')[1]);
    assert.ok(app);
    let body = '';
    for await (const part of req) body += part;
    const data = Object.fromEntries(new URLSearchParams(body));
    if (incoming && target.pathname.endsWith('/start'))
      return res.end(artifactForm(app, signMessage(authentication(app), app)));
    if (target.pathname.endsWith('/acs')) {
      app.profile = await app.authenticate(data);
      assert.ok(app.profile?.sessionIndex);
      return res.end('Signed in');
    }
    if (data.SAMLResponse) {
      assert.equal(app.alias, 'first');
      assert.equal(data.RelayState, 'original state');
      assert.equal((await app.sp.validatePostResponseAsync(data)).loggedOut, true);
      return res.end('SAML finished');
    }
    assert.equal(target.origin + target.pathname, app.logout);
    assert.equal(req.method, app.redirect ? 'GET' : 'POST');
    const message = await app.read(app.redirect ? target.search.slice(1) : data, app.profile);
    visited.push(app.alias);
    if (app.redirect) {
      const url = await app.sp.getLogoutResponseUrlAsync(message, '', {}, true);
      return res.end(
        `<a href="${url.replaceAll('&', '&amp;')}">Continue</a><script>document.links[0].click()</script>`,
      );
    }
    const response = app.answer(message, { status: app.alias === 'second' ? 'Responder' : 'Success' });
    if (artifactReturn && app.alias === 'second')
      return res.end(artifactForm(app, Buffer.from(response.SAMLResponse, 'base64').toString()));
    res.end(
      `<form action="${app.entryPoint}" method="post"><input type="hidden" name="SAMLResponse" value="${response.SAMLResponse}"></form><script>document.forms[0].submit()</script>`,
    );
  } catch (e) {
    errors.push(e);
    res.writeHead(500).end('Application error');
  }
});
server.listen(0, '127.0.0.1');
await once(server, 'listening');
const origin =
  'http://' +
  (new URL(base).hostname === 'localhost' ? '127.0.0.1' : 'localhost') +
  ':' +
  server.address().port;
try {
  const alice = await tenant(admin, realm);
  created = true;
  for (const alias of ['first', 'second', 'third', 'fourth'])
    apps.set(alias, {
      ...(await participant(
        admin,
        issuer,
        origin,
        alias,
        alias === 'third' ? 'Redirect' : alias === 'fourth' ? 'Artifact' : 'POST',
      )),
      alias,
    });
  if (incoming) {
    const app = apps.get('second');
    app.provider.attributes.saml_artifact_resolution_service_url = incoming.origin + '/resolve';
    await admin.clients.update(app.ref, app.provider);
  }
  const redirect = origin + '/finished';
  await admin.clients.create({
    clientId: 'orders',
    publicClient: true,
    redirectUris: [redirect],
    attributes: { 'post.logout.redirect.uris': '+' },
  });
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  for (const mode of ['SAML', 'OpenID Connect']) {
    const page = await browser.newPage();
    page.setDefaultTimeout(12000);
    for (const app of apps.values()) {
      await page.goto(
        incoming && app.alias === 'second'
          ? app.entity + '/start'
          : await app.sp.getAuthorizeUrlAsync('login', {}),
        { waitUntil: 'commit' },
      );
      if (app.alias === 'first') {
        await page.locator('#username').fill('alice');
        await page.locator('#password').fill(alice.password);
        await page.locator('#kc-login').click();
      }
      await page.getByText('Signed in', { exact: true }).waitFor();
      assert.ifError(errors[0]);
    }
    const first = apps.get('first');
    if (mode === 'SAML') {
      await page.goto(await first.sp.getLogoutUrlAsync(first.profile, 'original state', {}), {
        waitUntil: 'commit',
      });
    } else {
      await page.goto(
        issuer +
          '/protocol/openid-connect/logout?' +
          new URLSearchParams({ client_id: 'orders', post_logout_redirect_uri: redirect, state: 'checkout' }),
        { waitUntil: 'commit' },
      );
      await page.locator('#kc-logout').click();
    }
    await page.getByText(mode + ' finished', { exact: true }).waitFor();
    assert.ifError(errors[0]);
    if (mode !== 'SAML') assert.equal(new URL(page.url()).searchParams.get('state'), 'checkout');
    assert.deepEqual(
      visited.splice(0).sort(),
      mode === 'SAML' ? ['fourth', 'second', 'third'] : ['first', 'fourth', 'second', 'third'],
    );
    assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
    console.log(
      mode +
        ' sign-out through signed SAML POST, Redirect and HTTP-Artifact, including a signed failure and return state, passed',
    );
    await page.close();
  }
  if (incoming) {
    assert.equal(incoming.received.length, artifactReturn ? 4 : 2);
    console.log('Cross-site POST redeemed each application-issued artifact once');
  }
} catch (e) {
  console.error('Callbacks completed', visited);
  throw incoming?.errors[0] ?? errors[0] ?? e;
} finally {
  await incoming?.close();
  await browser?.close();
  server.close();
  try {
    if (created) await admin.realms.del({ realm });
  } finally {
    await local?.server.close();
  }
}
