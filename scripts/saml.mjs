import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { chromium } from 'playwright-core';
import Admin from '@keycloak/keycloak-admin-client';
import { authenticateMaster, fixture, tenant } from '../test/fixture.mjs';

const {
  REFERENCE_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
  TEST_ADMIN_PASSWORD,
} = process.env;
if (
  type &&
  (!['postgres', 'mysql'].includes(type) ||
    !url ||
    !new URL(url).pathname.endsWith('_test') ||
    !TEST_ADMIN_PASSWORD)
)
  throw Error('Use a dedicated test database');
import { X509Certificate } from 'node:crypto';
import { generate } from 'selfsigned';
import { SAML, ValidateInResponseTo } from '@node-saml/node-saml';
import { standardMappings, configureStaff, checkStaff } from '../test/saml-mapper-contract.mjs';
import { certificate, serviceProvider } from '../test/saml-contract.mjs';
const reference = REFERENCE_URL ? new URL(REFERENCE_URL).origin : undefined;
if (reference && !['localhost', '127.0.0.1', '[::1]'].includes(new URL(reference).hostname))
  throw Error('Use an isolated loopback server');
const local = reference
  ? null
  : await fixture(
      null,
      type
        ? {
            storage: { type, url },
            bootstrapAdmin: { username: 'local-check', password: TEST_ADMIN_PASSWORD },
          }
        : {},
    );
const baseUrl = reference ?? local.baseUrl,
  admin = local?.admin ?? new Admin({ baseUrl, realmName: 'master' });
const realm = 'saml-browser-' + randomUUID(),
  issuer = baseUrl + '/realms/' + realm,
  entryPoint = issuer + '/protocol/saml';
let browser,
  created = false,
  form = '';
const callback = createServer((req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(req.url === '/start' ? form : 'Signed in');
});
try {
  if (reference)
    await authenticateMaster(admin, {
      username: REFERENCE_USER,
      password: REFERENCE_PASSWORD,
      clientId: 'admin-cli',
      grantType: 'password',
    });
  const alice = await tenant(admin, realm);
  created = true;
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  const origin = 'http://127.0.0.1:' + callback.address().port,
    acs = origin + '/acs',
    entity = origin + '/sp';
  const key = await generate([{ name: 'commonName', value: 'portal' }], {
    algorithm: 'sha256',
    keySize: 2048,
  });
  const encryption =
    process.argv.includes('--encrypted') &&
    (await generate([{ name: 'commonName', value: 'recipient' }], { algorithm: 'sha256', keySize: 2048 }));
  await configureStaff(admin, alice.id);
  const provider = serviceProvider(entity, acs, new X509Certificate(key.cert));
  const redirectLogout = process.argv.includes('--redirect-logout');
  if (redirectLogout)
    Object.assign(provider.attributes, {
      'saml.force.post.binding': 'false',
      saml_single_logout_service_url_redirect: origin + '/logout',
    });
  // Node-SAML uses XML Encryption 1.0 for RSA-OAEP.
  if (encryption)
    Object.assign(provider.attributes, {
      'saml.encrypt': 'true',
      'saml.encryption.certificate': new X509Certificate(encryption.cert).raw.toString('base64'),
      'saml.encryption.keyAlgorithm': 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p',
      'saml.encryption.digestMethod': 'http://www.w3.org/2000/09/xmldsig#sha1',
    });
  await admin.clients.create({
    ...provider,
    protocolMappers: [...provider.protocolMappers, ...standardMappings()],
    fullScopeAllowed: true,
    consentRequired: true,
  });
  const idpCert = certificate(await (await fetch(entryPoint + '/descriptor')).text(), issuer).toString();
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  const page = await browser.newPage();
  page.setDefaultTimeout(10000);
  const relay = 'checkout&step=2';
  for (const mode of ['Redirect', 'POST', 'ForceAuthn', 'IdP', 'Passive', 'NoPassive']) {
    const initiated = mode === 'IdP',
      post = mode === 'POST';
    const sp = new SAML({
      callbackUrl: acs,
      logoutCallbackUrl: redirectLogout ? origin + '/logout' : acs,
      passive: mode.endsWith('Passive'),
      issuer: entity,
      entryPoint,
      idpCert,
      idpIssuer: issuer,
      audience: entity,
      ...(encryption ? { decryptionPvk: encryption.private } : {}),
      privateKey: key.private,
      publicCert: key.cert,
      signatureAlgorithm: 'sha256',
      digestAlgorithm: 'sha256',
      disableRequestedAuthnContext: true,
      skipRequestCompression: post,
      forceAuthn: mode === 'ForceAuthn',
      identifierFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
      wantAssertionsSigned: true,
      wantAuthnResponseSigned: true,
      validateInResponseTo: initiated ? ValidateInResponseTo.never : ValidateInResponseTo.always,
      rejectReplayedAssertions: true,
    });
    if (post) form = await sp.getAuthorizeFormAsync(relay, {});
    const url = post
      ? origin + '/start'
      : initiated
        ? entryPoint + '/clients/portal?' + new URLSearchParams({ RelayState: relay })
        : await sp.getAuthorizeUrlAsync(relay, {});
    const result = page.waitForRequest((r) => r.method() === 'POST' && r.url() === acs).catch(() => null);
    await page.goto(url, { waitUntil: 'commit' });
    if (mode === 'Redirect' || mode === 'ForceAuthn') {
      await page.locator('#password').waitFor();
      if (await page.locator('#username:enabled:not([readonly])').count())
        await page.locator('#username').fill('alice');
      await page.locator('#password').fill(alice.password);
      await page.locator('#kc-login').click();
    }
    if (mode === 'Redirect') {
      await page.locator('[name=accept]').waitFor();
      assert.match(await page.locator('body').innerText(), /My Roles/);
      await page.locator('[name=accept]').click();
      const [grant] = await admin.users.listConsents({ id: alice.id });
      assert.equal(grant.clientId, entity);
      assert.ok(grant.grantedClientScopes.includes('role_list'));
      console.log('SAML role disclosure and user approval passed');
    }
    const request = await result;
    if (!request)
      throw Error(
        mode +
          ' did not reach the assertion consumer. ' +
          (await page.locator('body').innerText()).slice(0, 140),
      );
    const fields = Object.fromEntries(new URLSearchParams(request.postData()));
    assert.equal(fields.RelayState, relay);
    if (encryption) {
      const xml = Buffer.from(fields.SAMLResponse, 'base64').toString();
      assert.equal(xml.includes('EncryptedAssertion'), mode !== 'NoPassive');
      assert.ok(!xml.includes('staff@example.org') && !xml.includes('alice@example.org'));
    }
    const { profile } = await sp.validatePostResponseAsync(fields);
    if (mode === 'NoPassive') {
      assert.equal(profile, null);
      console.log('Passive sign-in returned no session after logout');
      continue;
    }
    assert.equal(profile.issuer, issuer);
    assert.equal(profile.nameID, 'staff@example.org');
    assert.equal(profile.mail, 'alice@example.org');
    checkStaff(profile.getAssertionXml());
    assert.ok(profile.sessionIndex);
    await page.waitForURL(acs);
    console.log(mode + ' SAML login verified with signed response and assertion');
    if (mode === 'Passive') {
      const logout = await sp.getLogoutUrlAsync(profile, relay, {});
      const target = redirectLogout ? origin + '/logout' : acs;
      const response = page.waitForRequest(
        (r) => r.method() === (redirectLogout ? 'GET' : 'POST') && r.url().split('?')[0] === target,
      );
      await page.goto(logout, { waitUntil: 'commit' });
      const received = await response;
      const query = redirectLogout ? new URL(received.url()).search.slice(1) : received.postData();
      const fields = Object.fromEntries(new URLSearchParams(query));
      assert.equal(fields.RelayState, relay);
      if (redirectLogout) assert.ok(fields.Signature && fields.SigAlg);
      const verified = redirectLogout
        ? await sp.validateRedirectAsync(query)
        : await sp.validatePostResponseAsync(fields);
      assert.equal(verified.loggedOut, true);
      await page.waitForURL(target + '*');
      console.log('Signed service provider logout verified', redirectLogout ? 'Redirect' : 'POST');
    }
  }
} finally {
  await browser?.close();
  callback.close();
  try {
    if (created) await admin.realms.del({ realm });
  } finally {
    await local?.server.close();
  }
}
