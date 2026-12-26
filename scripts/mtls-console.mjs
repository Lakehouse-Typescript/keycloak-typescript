import assert from 'node:assert/strict';
import { createHash, randomUUID, X509Certificate } from 'node:crypto';
import { chromium } from 'playwright-core';
import { fixture, masterAdmin } from '../test/fixture.mjs';
import { certificateSettings } from '../test/mtls-contract.mjs';
import { tlsRequest } from '../test/mtls-fixture.mjs';

export async function checkConsole(certs, reference) {
  let browser, local, admin, ref;
  try {
    if (reference) {
      admin = await masterAdmin(reference.base, reference.username, reference.password);
    } else {
      local = await fixture(null, {
        consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles',
        https: { ...certs.server, ca: certs.ca, clientAuth: 'request' },
      });
      admin = local.admin;
    }
    const base = admin.baseUrl;
    const credentials = local?.bootstrapAdmin ?? reference;
    const clientId = 'certificate-ui-' + randomUUID();
    ref = await admin.clients.create({
      clientId,
      clientAuthenticatorType: 'client-x509',
      serviceAccountsEnabled: true,
      attributes: certificateSettings,
    });
    const grant = async (identity) =>
      (
        await tlsRequest(certs.ca, base + '/realms/master/protocol/openid-connect/token', identity, {
          client_id: clientId,
          grant_type: 'client_credentials',
        })
      ).status;
    assert.equal(await grant(certs.client), 200);
    assert.equal(await grant(certs.other), 401);
    const key = new X509Certificate(certs.server.cert).publicKey.export({ type: 'spki', format: 'der' });
    browser = await chromium.launch({
      executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
      headless: true,
      args: ['--ignore-certificate-errors-spki-list=' + createHash('sha256').update(key).digest('base64')],
    });
    const page = await browser.newPage();
    page.setDefaultTimeout(20000);
    const errors = [];
    page.on('pageerror', (e) => errors.push(e.message));
    page.on('response', (r) => {
      if (r.status() >= 400) errors.push(r.status() + ' ' + new URL(r.url()).pathname);
    });
    const root = base + '/admin/master/console/';
    await page.goto(root);
    await page.locator('#username').fill(credentials.username);
    await page.locator('#password').fill(credentials.password);
    await page.locator('#kc-login').click();
    await page.getByRole('link', { name: 'Clients', exact: true }).first().waitFor();
    const path = '/clients/' + ref.id;
    const secretRead = page.waitForResponse(
      (r) => r.request().method() === 'GET' && new URL(r.url()).pathname.endsWith(path + '/client-secret'),
    );
    await page.goto(root + '#/master' + path + '/credentials');
    assert.equal((await secretRead).status(), 200);
    const subject = page.locator('input[name$="subjectdn"]:not([name$="casubjectdn"])');
    const issuer = page.locator('input[name$="casubjectdn"]');
    assert.equal(await subject.inputValue(), certificateSettings['x509.subjectdn']);
    assert.equal(await issuer.inputValue(), certificateSettings['x509.casubjectdn']);
    const replacement = 'CN=Other,OU=Services,O=Example';
    await subject.fill(replacement);
    const saved = page.waitForResponse(
      (r) => r.request().method() === 'PUT' && new URL(r.url()).pathname.endsWith(path),
    );
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    assert.equal((await saved).status(), 204);
    const current = await admin.clients.findOne(ref);
    assert.equal(current.clientAuthenticatorType, 'client-x509');
    assert.equal(current.attributes['x509.subjectdn'], replacement);
    assert.equal(current.attributes['x509.casubjectdn'], certificateSettings['x509.casubjectdn']);
    assert.equal(await grant(certs.client), 401);
    assert.equal(await grant(certs.other), 200);
    await page.reload();
    assert.equal(await subject.inputValue(), replacement);
    assert.deepEqual(errors, []);
    console.log(
      'Chrome saved the X.509 subject and the token endpoint accepted the replacement certificate.',
    );
  } finally {
    try {
      await browser?.close();
      if (ref) await admin.clients.del(ref);
    } finally {
      await local?.server.close();
    }
  }
}
