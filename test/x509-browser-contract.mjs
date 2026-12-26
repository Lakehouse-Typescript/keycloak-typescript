import { revocationProperties } from './x509-revocation.mjs';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { tenant } from './fixture.mjs';
import { execution } from './post-broker-contract.mjs';
import { methodMapper } from './role-method-contract.mjs';
import { tlsRequest } from './mtls-fixture.mjs';

export const browserProvider = 'auth-x509-client-username-form';
export const certificateConfig = {
  'x509-cert-auth.mapping-source-selection': "Subject's Alternative Name E-mail",
  'x509-cert-auth.mapper-selection': 'Username or Email',
  'x509-cert-auth.casubjectdn': 'CN=Test CA,O=Example',
  'default.reference.value': 'x509',
  'default.reference.maxAge': '3600',
};
export const automatic = 'x509-cert-auth.confirmation-page-disallowed';
export async function browserApp(admin, base, realm, certs, flowId, options = {}, transport = tlsRequest) {
  const client_id = 'certificate-portal',
    redirect_uri = 'https://app.example.org/return',
    secret = randomUUID();
  const app = await admin.clients.create({
    clientId: client_id,
    secret,
    redirectUris: [redirect_uri],
    authenticationFlowBindingOverrides: { browser: flowId },
    protocolMappers: [methodMapper],
    ...options,
  });
  const root = base + '/realms/' + realm + '/protocol/openid-connect/';
  function browser(identity) {
    const cookies = new Map();
    async function request(url, fields, peer = identity, replica = base) {
      assert.equal(new URL(url).origin, new URL(base).origin);
      const cookie = [...cookies].map(([name, value]) => name + '=' + value).join('; ');
      const endpoint = new URL(url);
      if (replica !== base) {
        assert.equal(endpoint.hostname, new URL(replica).hostname);
        endpoint.port = new URL(replica).port;
      }
      const res = await transport(certs.ca, endpoint, peer ?? undefined, fields, { cookie });
      for (const row of res.headers['set-cookie'] ?? []) {
        const [pair] = row.split(';'),
          split = pair.indexOf('=');
        cookies.set(pair.slice(0, split), pair.slice(split + 1));
      }
      return res;
    }
    const start = (extra = {}) =>
      request(
        root +
          'auth?' +
          new URLSearchParams({
            client_id,
            redirect_uri,
            response_type: 'code',
            scope: 'openid',
            state: 'return',
            ...extra,
          }),
      );
    const submit = (page, fields, peer, replica) => {
      const action = page
        .text()
        .match(/<form[^>]*action="([^"]+)"/)?.[1]
        ?.replaceAll('&amp;', '&');
      assert.ok(action, 'Expected a browser form');
      return request(action, fields, peer, replica);
    };
    return { start, submit, request };
  }
  async function redeem(response, user, amr) {
    assert.equal(response.status, 302);
    const target = new URL(response.headers.location);
    assert.equal(target.origin + target.pathname, redirect_uri);
    assert.equal(target.searchParams.get('state'), 'return');
    const code = target.searchParams.get('code');
    assert.ok(code);
    const res = await tlsRequest(certs.ca, root + 'token', undefined, {
      grant_type: 'authorization_code',
      client_id,
      client_secret: secret,
      code,
      redirect_uri,
    });
    assert.equal(res.status, 200, res.json().error_description);
    const access = decodeJwt(res.json().access_token);
    assert.equal(decodeJwt(res.json().id_token).sub, user.id);
    if (amr) assert.deepEqual(access.amr, amr);
    return res.json();
  }
  const authorization =
    root +
    'auth?' +
    new URLSearchParams({
      client_id,
      redirect_uri,
      response_type: 'code',
      scope: 'openid',
      state: 'return',
    });
  return { app, browser, redeem, authorization, redirect_uri };
}
export async function browserCertificateContract(admin, base, certs) {
  const realm = 'certificate-ui-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const api = admin.authenticationManagement;
    const description = await api.getConfigDescription({ providerId: browserProvider });
    revocationProperties(description);
    assert.equal(description.name, 'X509/Validate Username Form');
    assert.equal(description.properties.find((p) => p.name === automatic).type, 'boolean');
    const flow = 'Certificate sign-in';
    await api.copyFlow({ flow: 'browser', newName: flow });
    const { id } = (await api.getFlows()).find((f) => f.alias === flow);
    const step = await execution(admin, flow, browserProvider, 'ALTERNATIVE', certificateConfig);
    const rows = () => api.getExecutions({ flow });
    const config = await api.getConfig({
      id: (await rows()).find((s) => s.id === step).authenticationConfig,
    });
    const update = (changes) => api.updateConfig({ ...config, config: { ...config.config, ...changes } });
    const password = (await rows()).find((s) => s.providerId === 'auth-username-password-form');
    const portal = await browserApp(admin, base, realm, certs, id);
    const { browser, redeem } = portal;
    const form = (r) => {
      assert.equal(r.status, 200);
      assert.match(r.text(), /id="kc-form-login"/);
    };
    const confirmation = (r) => {
      assert.equal(r.status, 200);
      for (const id of ['kc-x509-login-info', 'certificate_subjectDN', 'username', 'kc-login', 'kc-cancel'])
        assert.ok(r.text().includes('id="' + id + '"'), id);
      assert.match(r.text(), /EMAILADDRESS=alice@example.org, CN=Worker, OU=Services, O=Example/);
      assert.match(r.text(), />\s*alice\s*</);
      assert.doesNotMatch(r.text(), /name="password"/);
    };
    const first = browser(certs.alice);
    const initial = await first.start();
    form(initial);
    const menu = await first.submit(initial, { tryAnotherWay: 'on' });
    assert.match(menu.text(), /id="kc-select-credential-form"/);
    assert.ok(menu.text().includes(step) && menu.text().includes(password.id));
    const choice = await first.submit(menu, { authenticationExecution: step });
    confirmation(choice);
    await redeem(await first.submit(choice, { login: 'Continue' }), alice, ['x509']);
    await api.raisePriorityExecution({ id: step });
    if (process.env.TEST_X509_BROWSER === '1') await browserClickThrough(portal, certs, alice);
    form(await browser().start());
    form(await browser(certs.other).start());
    const cancel = browser(certs.alice);
    const info = await cancel.start();
    confirmation(info);
    const fallback = await cancel.submit(info, { cancel: 'Ignore' });
    form(fallback);
    await redeem(await cancel.submit(fallback, { username: 'alice', password: alice.password }), alice, []);
    const selectPassword = browser(certs.alice);
    const methods = await selectPassword.submit(await selectPassword.start(), { tryAnotherWay: 'on' });
    form(await selectPassword.submit(methods, { authenticationExecution: password.id }));
    const silent = await browser(certs.alice).start({ prompt: 'none' });
    assert.equal(silent.status, 302);
    assert.equal(new URL(silent.headers.location).searchParams.get('error'), 'login_required');
    const fresh = browser(certs.alice);
    await redeem(await fresh.submit(await fresh.start(), { login: 'Continue' }), alice, ['x509']);
    await redeem(await fresh.start({ prompt: 'none' }), alice);
    confirmation(await fresh.start({ prompt: 'login' }));
    for (let i = 0; i < 6 && (await rows())[0].id !== step; i++)
      await api.raisePriorityExecution({ id: step });
    assert.equal((await rows())[0].id, step);
    confirmation(await fresh.start());
    await redeem(await fresh.request(portal.authorization, undefined, null), alice);
    await update({ [automatic]: 'true' });
    await redeem(await browser(certs.alice).start({ prompt: 'none' }), alice, ['x509']);
    await update({ 'x509-cert-auth.mapping-source-selection': "Subject's Common Name" });
    form(await browser(certs.client).start());
    const worker = await admin.users.create({
      username: 'worker',
      enabled: true,
      email: 'worker@example.org',
      firstName: 'Worker',
      lastName: 'Example',
    });
    const login = browser(certs.client);
    await redeem(await login.submit(await login.start(), { login: 'Continue' }), worker, ['x509']);
    await api.updateExecution(
      { flow },
      { ...(await rows()).find((s) => s.id === step), requirement: 'REQUIRED' },
    );
    assert.equal((await browser().start()).status, 400);
    assert.equal((await browser().start({ prompt: 'none' })).status, 400);
    const mandatory = browser(certs.client);
    assert.equal((await mandatory.submit(await mandatory.start(), { cancel: 'Ignore' })).status, 400);
    await redeem(await mandatory.submit(await mandatory.start(), { login: 'Continue' }), worker, ['x509']);
    await update({
      'x509-cert-auth.mapping-source-selection': "Subject's Common Name",
      'x509-cert-auth.ocsp-checking-enabled': 'true',
    });
    const status = browser(certs.status.listed);
    await redeem(await status.submit(await status.start(), { login: 'Continue' }), worker, ['x509']);
    assert.equal((await browser(certs.status.revoked).start()).status, 400);
    await update({ 'x509-cert-auth.mapping-source-selection': "Subject's Common Name" });
    await admin.users.update(worker, { enabled: false });
    assert.equal((await browser(certs.client).start()).status, 400);
  } finally {
    await admin.realms.del({ realm });
  }
}

// Exercise native form submission and actual client-certificate negotiation in a browser.
async function browserClickThrough(portal, certs, alice) {
  const { chromium } = await import('playwright-core');
  const chrome = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
  });
  try {
    const origin = new URL(portal.authorization).origin;
    const context = await chrome.newContext({
      clientCertificates: [{ origin, ...certs.alice }],
      ignoreHTTPSErrors: true,
      viewport: { width: 375, height: 780 },
    });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    await page.route(portal.redirect_uri + '**', (route) =>
      route.fulfill({ body: 'Signed in', contentType: 'text/plain' }),
    );
    await page.goto(portal.authorization);
    assert.equal((await page.locator('#username').innerText()).trim(), 'alice');
    await page.locator('#kc-cancel').click();
    await page.locator('#password').waitFor();
    await page.goto(portal.authorization);
    await page.locator('#kc-login').click();
    await page.waitForURL(portal.redirect_uri + '**');
    await portal.redeem({ status: 302, headers: { location: page.url() } }, alice, ['x509']);
    await context.close();
    console.log('Chrome confirmed the certificate identity and completed the authorization redirect.');
  } finally {
    await chrome.close();
  }
}
