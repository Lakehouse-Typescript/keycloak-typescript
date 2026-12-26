import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { runInNewContext } from 'node:vm';
import { fixture } from './fixture.mjs';

const suffix = '/realms/master/protocol/openid-connect/';
const statusPath = 'login-status-iframe.html';
test('versioned browser resources use the console version and fresh script nonces', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const {
    systemInfo: { version },
  } = await admin.serverInfo.find();
  assert.ok(version);
  const nonces = new Set();
  for (const path of [statusPath, '3p-cookies/step1.html', '3p-cookies/step2.html']) {
    for (const query of ['', '?version=' + version]) {
      const response = await fetch(baseUrl + suffix + path + query);
      assert.equal(response.status, 200);
      const html = await response.text();
      const nonce = html.match(/<script type="module" nonce="([^"]+)">/)?.[1];
      assert.ok(nonce && !nonces.has(nonce));
      nonces.add(nonce);
      const policy = response.headers.get('content-security-policy');
      assert.ok(policy.includes("script-src 'nonce-" + nonce + "'"));
      assert.ok(policy.includes("connect-src 'self'"));
      if (query) assert.equal(response.headers.get('cache-control'), 'no-cache');
    }
  }
  const other = await fetch(baseUrl + suffix + statusPath + '/unknown');
  assert.equal(other.status, 404);
  assert.equal(other.headers.get('x-frame-options'), 'DENY');
});

// Run the actual emitted module with an in-memory cookie jar and a controllable init response.
async function frame(t, request) {
  const { baseUrl } = await fixture(t);
  const location = new URL(baseUrl + suffix + statusPath);
  const html = await (await fetch(location)).text();
  const script = html.match(/<script [^>]*>([\s\S]+)<\/script>/)[1];
  const origin = 'https://app.example';
  const messages = [],
    targets = [];
  const parent = {
    postMessage: (reply, target) => {
      targets.push(target);
      messages.push(reply);
    },
  };
  const document = { cookie: '' };
  let handler;
  runInNewContext(script, {
    URL,
    URLSearchParams,
    crypto,
    TextEncoder,
    btoa,
    document,
    location,
    parent,
    fetch: request,
    addEventListener(type, callback) {
      assert.equal(type, 'message');
      handler = callback;
    },
  });
  const send = (data, overrides) => handler({ data, origin, source: parent, ...overrides });
  return { messages, send, document, origin, targets };
}
test('only the parent receives replies and simultaneous checks authorize the origin once', async (t) => {
  const started = Promise.withResolvers();
  const response = Promise.withResolvers();
  let calls = 0;
  const { messages, send, origin, document, targets } = await frame(t, (url, options) => {
    calls++;
    started.resolve({ url, options });
    return response.promise;
  });
  for (const data of [42, null, {}, 'client', 'client invalid format']) await send(data);
  await send('client first', { source: null });
  await send('client first', { origin: 'null' });
  assert.deepEqual(messages, []);
  assert.equal(calls, 0);
  const first = send('client first');
  const { url, options } = await started.promise;
  assert.equal(url.pathname, suffix + statusPath + '/init');
  assert.deepEqual(
    [...url.searchParams],
    [
      ['client_id', 'client'],
      ['origin', origin],
    ],
  );
  assert.equal(options.credentials, 'omit');
  await send('client first');
  assert.deepEqual(messages, ['error']);
  document.cookie = 'KEYCLOAK_SESSION=' + createHash('sha384').update('first').digest('base64url');
  response.resolve({ ok: true });
  await first;
  await send('client first', { origin: 'https://other.example' });
  await send('other first');
  await send('client first');
  assert.deepEqual(messages, ['error', 'unchanged', 'error', 'error', 'unchanged']);
  assert.deepEqual(targets, [origin, origin, 'https://other.example', origin, origin]);
  assert.equal(calls, 1);
});
test('browser storage permission changes and legacy status cookies are checked on each message', async (t) => {
  let calls = 0;
  const { messages, send, document } = await frame(t, async () => {
    calls++;
    return { ok: true };
  });
  document.cookie = 'OTHER=unused; KEYCLOAK_SESSION="master/account/first"';
  document.hasStorageAccess = async () => false;
  document.requestStorageAccess = async () => {
    throw Error('denied');
  };
  await send('client first');
  assert.equal(calls, 0);
  document.requestStorageAccess = async () => {};
  await send('client first');
  await send('client second');
  document.cookie = '';
  await send('client ');
  await send('client first');
  document.requestStorageAccess = async () => {
    throw Error('denied');
  };
  await send('client ');
  assert.deepEqual(messages, ['error', 'unchanged', 'changed', 'unchanged', 'changed', 'error']);
  assert.equal(calls, 1);
});
test('failed initialization stays closed for the lifetime of the frame', async (t) => {
  let calls = 0;
  const { send, messages } = await frame(t, async () => {
    calls++;
    throw Error('connection failed');
  });
  await send('client ');
  await send('client ');
  assert.equal(calls, 1);
  assert.deepEqual(messages, ['error', 'error']);
});
