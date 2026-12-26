import { strict as assert } from 'node:assert';

// Keep the adapter running in a second tab while the first tab signs out.
export async function observeSession(page, origin, base, realm, clientId) {
  const root = base + '/realms/' + realm + '/protocol/openid-connect/';
  const frameUrl = root + 'login-status-iframe.html';
  const next = await page.context().newPage();
  next.setDefaultTimeout(15000);
  const requests = [];
  next.on('request', (request) => {
    if (request.url().startsWith(frameUrl + '/init?')) requests.push(new URL(request.url()));
  });
  let silent = false;
  next.on('request', (request) => {
    if (request.url().startsWith(origin + '/silent-callback') && request.frame() !== next.mainFrame())
      silent = true;
  });
  await next.goto(origin + '/silent');
  await next.getByText('alice@example.org alice true', { exact: false }).waitFor();
  assert.equal(next.url(), origin + '/silent');
  assert.ok(silent);
  assert.ok(!(await next.context().cookies()).some((c) => c.name.startsWith('KEYCLOAK_3P_COOKIE')));
  const session = await next.evaluate(() => document.body.dataset.session);
  assert.ok(session);
  const probe = await page.context().newPage();
  const attempts = [];
  probe.on('request', (request) => {
    if (request.url().startsWith(frameUrl + '/init?')) attempts.push(new URL(request.url()));
  });
  await probe.goto(origin + '/frame-test');
  async function open() {
    await probe.evaluate(
      (url) =>
        new Promise((resolve) => {
          document.querySelector('iframe')?.remove();
          const frame = document.createElement('iframe');
          frame.sandbox = 'allow-storage-access-by-user-activation allow-scripts allow-same-origin';
          frame.onload = () => resolve();
          frame.src = url;
          document.body.appendChild(frame);
        }),
      frameUrl,
    );
  }
  async function ask(client, state) {
    return probe.evaluate(
      ([target, message]) =>
        new Promise((resolve, reject) => {
          const frame = document.querySelector('iframe');
          const timer = setTimeout(() => reject(new Error('Session check timed out')), 5000);
          function reply(e) {
            if (e.origin !== target || e.source !== frame.contentWindow) return;
            clearTimeout(timer);
            removeEventListener('message', reply);
            resolve(e.data);
          }
          addEventListener('message', reply);
          frame.contentWindow.postMessage(message, target);
        }),
      [new URL(base).origin, client + ' ' + state],
    );
  }
  await open();
  assert.equal(await ask('missing', session), 'error');
  assert.equal(await ask(clientId, session), 'error');
  assert.equal(attempts.length, 1);
  await open();
  assert.equal(await ask(clientId, session), 'unchanged');
  assert.equal(await ask(clientId, 'different'), 'changed');
  assert.equal(await ask(clientId, ''), 'changed');
  assert.equal(await ask('missing', session), 'error');
  assert.equal(await ask(clientId, session), 'unchanged');
  assert.equal(attempts.length, 2);
  for (const url of attempts) {
    assert.deepEqual([...url.searchParams.keys()].sort(), ['client_id', 'origin']);
    assert.equal(url.searchParams.get('origin'), origin);
  }
  console.log('A fresh iframe checks its origin once and compares later session changes in the browser');
  return async () => {
    await next.getByText('Signed out in another tab', { exact: true }).waitFor();
    assert.equal(await ask(clientId, session), 'changed');
    assert.equal(await ask(clientId, ''), 'unchanged');
    assert.equal(attempts.length, 2);
    const current = requests.filter((u) => u.searchParams.get('client_id') === clientId);
    assert.equal(current.length, 1);
    assert.ok(current.every((u) => !u.searchParams.has('session_state')));
    // Model a browser that declines the storage access request in a third-party frame.
    await probe.addInitScript(() => {
      Object.defineProperties(document, {
        hasStorageAccess: { value: async () => false },
        requestStorageAccess: {
          value: async () => {
            throw new DOMException('Blocked', 'NotAllowedError');
          },
        },
      });
    });
    await open();
    assert.equal(await ask(clientId, session), 'error');
    assert.equal(attempts.length, 2);
    const unsupported = await probe.evaluate(
      (url) =>
        new Promise((resolve, reject) => {
          const frame = document.createElement('iframe');
          const timer = setTimeout(() => reject(new Error('Cookie check timed out')), 5000);
          function receive(event) {
            if (event.source !== frame.contentWindow || event.origin !== new URL(url).origin) return;
            removeEventListener('message', receive);
            clearTimeout(timer);
            resolve(event.data);
          }
          addEventListener('message', receive);
          frame.src = url;
          document.body.appendChild(frame);
        }),
      root + '3p-cookies/step1.html',
    );
    assert.equal(unsupported, 'unsupported');
    console.log('Silent SSO kept the application open and denied cookie access returned unsupported');
    await next.close();
    await probe.close();
    console.log('The official JavaScript client detected logout in a second tab');
  };
}
