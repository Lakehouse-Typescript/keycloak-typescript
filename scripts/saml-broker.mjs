import { inflateRawSync } from 'node:zlib';
import { randomUUID } from 'node:crypto';
import { accessSetup } from '../test/broker-access-contract.mjs';
import { strict as assert } from 'node:assert';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { chromium } from 'playwright-core';
import { fixture, masterAdmin } from '../test/fixture.mjs';
import { samlBrokerSetup } from '../test/saml-broker-contract.mjs';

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
const reference = REFERENCE_URL ? new URL(REFERENCE_URL).origin : null;
if (reference && !['localhost', '127.0.0.1', '[::1]'].includes(new URL(reference).hostname))
  throw Error('Use an isolated loopback server');
const link = process.argv.includes('--link');
const signatures = process.argv.includes('--signatures');
const artifact = process.argv.includes('--artifact');
const metadataKeys = process.argv.includes('--metadata-keys');
const encrypted = process.argv.includes('--encrypted');
const reverse = process.argv.includes('--typescript-issuer');
const javaBroker = reverse || process.argv.includes('--java-broker');
if (javaBroker && (!reference || type))
  throw Error('Use --java-broker with a loopback REFERENCE_URL and no local database settings');
const upstream =
  reference && !reverse
    ? { baseUrl: reference, admin: await masterAdmin(reference, REFERENCE_USER, REFERENCE_PASSWORD) }
    : await fixture(null, {
        ...(metadataKeys && reverse ? { clientJwksOrigins: [reference] } : {}),
        ...(metadataKeys && type
          ? {
              storage: { type, url },
              bootstrapAdmin: { username: 'local-check', password: TEST_ADMIN_PASSWORD },
            }
          : {}),
      });
const callback = createServer((req, res) => res.end('Signed in'));
const cleanup = [];
let local, browser, page;
try {
  local = javaBroker
    ? { baseUrl: reference, admin: await masterAdmin(reference, REFERENCE_USER, REFERENCE_PASSWORD) }
    : metadataKeys && !reference
      ? {
          baseUrl: upstream.baseUrl,
          admin: await masterAdmin(
            upstream.baseUrl,
            upstream.bootstrapAdmin.username,
            upstream.bootstrapAdmin.password,
          ),
        }
      : await fixture(null, {
          identityProviderOrigins: [upstream.baseUrl],
          ...(type
            ? {
                storage: { type, url },
                bootstrapAdmin: { username: 'local-check', password: TEST_ADMIN_PASSWORD },
              }
            : {}),
        });
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  const redirect = 'http://127.0.0.1:' + callback.address().port + '/finish';
  const { start, source, issuer, alice, check, change, endpoint, alias } = await samlBrokerSetup(
    local,
    upstream,
    redirect,
    cleanup,
    !link,
    encrypted,
    metadataKeys,
  );
  const password = randomUUID();
  const resident =
    link &&
    (await local.admin.users.create({
      username: 'resident',
      email: 'alice@example.org',
      enabled: true,
      emailVerified: true,
      firstName: 'A',
      lastName: 'B',
      credentials: [{ type: 'password', value: password, temporary: false }],
    }));
  const checkAccess = !link && (await accessSetup(local.admin, alias, true));
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  let first;
  for (const [request, response, algorithm] of [
    ['POST', 'POST', 'RSA_SHA256'],
    ['Redirect', 'POST', 'RSA_SHA512_MGF1'],
    ['Redirect', 'Redirect', 'RSA_SHA512'],
    ...(artifact ? [] : [['POST', 'Redirect', 'RSA_SHA256_MGF1']]),
  ]) {
    if (metadataKeys || artifact || request === 'Redirect' || response === 'Redirect')
      await change(
        {
          ...(metadataKeys
            ? { useMetadataDescriptorUrl: 'true', signingCertificate: '', signSpMetadata: 'true' }
            : {}),
          ...(artifact ? { artifactBindingResponse: 'true' } : {}),
          postBindingAuthnRequest: String(request === 'POST'),
          postBindingResponse: String(response === 'POST'),
          ...(signatures ? { signatureAlgorithm: algorithm } : {}),
          // Java encrypts before signing on Redirect. Verify the detached response signature.
          ...(!artifact && reference && !reverse && encrypted && response === 'Redirect'
            ? { wantAssertionsSigned: 'false' }
            : {}),
        },
        {
          ...(metadataKeys
            ? {
                'saml.useMetadataDescriptorUrl': 'true',
                'saml.metadataDescriptorUrl': endpoint + '/descriptor',
                'saml.signing.certificate': null,
                'saml.encryption.certificate': null,
              }
            : {}),
          'saml.force.post.binding': String(response === 'POST'),
          ...(signatures
            ? { 'saml.signature.algorithm': algorithm, 'saml.server.signature.keyinfo.ext': 'true' }
            : {}),
        },
      );
    if (metadataKeys && !first) {
      assert.equal(await local.admin.identityProviders.reloadKeys({ alias }), true);
      const [client] = await upstream.admin.clients.find({ clientId: issuer });
      assert.equal(client.attributes['saml.useMetadataDescriptorUrl'], 'true');
      assert.ok(
        !client.attributes['saml.signing.certificate'] && !client.attributes['saml.encryption.certificate'],
      );
      console.log('SAML metadata key retrieval and provider reload enabled');
    }
    page = await browser.newPage();
    page.setDefaultTimeout(18000);
    const outgoing = page
      .waitForRequest((r) => r.url().split('?')[0] === source + '/protocol/saml')
      .catch(() => null);
    const incoming = page.waitForRequest((r) => r.url().split('?')[0] === endpoint).catch(() => null);
    await page.goto(start);
    assert.equal((await outgoing)?.method(), request === 'POST' ? 'POST' : 'GET');
    await page.waitForURL(source + '/**');
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(alice.password);
    await page.locator('#kc-login').click();
    const received = await incoming;
    assert.equal(received?.method(), response === 'POST' ? 'POST' : 'GET');
    const params =
      response === 'POST' ? new URLSearchParams(received.postData()) : new URL(received.url()).searchParams;
    if (artifact) {
      assert.ok(
        params.get('SAMLart')?.length === 60 && params.has('RelayState') && !params.has('SAMLResponse'),
      );
    } else {
      const bytes = Buffer.from(params.get('SAMLResponse'), 'base64');
      const xml = (response === 'POST' ? bytes : inflateRawSync(bytes)).toString();
      if (response === 'Redirect') {
        assert.ok(params.get('Signature') && params.get('SigAlg'));
        if (signatures) assert.ok(xml.includes('MessageSigningKeyId'));
      }
      if (encrypted) assert.ok(xml.includes('EncryptedAssertion') && !xml.includes('alice@example.org'));
    }
    const confirming = link && !first;
    if (confirming) {
      await page.waitForURL(issuer + '/**');
      if (await page.locator('#linkAccount').count()) await page.locator('#linkAccount').click();
      if (await page.locator('#username:enabled:not([readonly])').count())
        await page.locator('#username').fill('resident');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
    }
    await page.waitForURL(redirect + '*', { waitUntil: 'commit' });
    const sub = await check(page.url(), { confirming });
    if (resident) assert.equal(sub, resident.id);
    if (checkAccess) await checkAccess(sub, false);
    first ??= sub;
    assert.equal(sub, first);
    await page.close();
    console.log(
      artifact ? 'SAML artifact broker passed' : 'SAML broker passed',
      request,
      'request and',
      response,
      'response',
    );
  }
} catch (error) {
  if (page && !page.isClosed()) {
    const path = new URL(page.url()).pathname;
    console.error('Last page', path.slice(0, 110));
    const body = await page
      .locator('body')
      .innerText()
      .catch(() => '');
    if (body.startsWith('{'))
      console.error(
        JSON.parse(body).error_description || JSON.parse(body).error || JSON.parse(body).errorMessage,
      );
  }
  console.error(
    error.name,
    error.message.split('\n')[0].replace(/https?:\S+/g, '[link]'),
    error.stack?.split('\n').find((line) => line.includes('saml-broker')),
  );
  process.exitCode = 1;
} finally {
  await browser?.close();
  callback.close();
  try {
    for (const [admin, realm] of cleanup.reverse()) await admin.realms.del({ realm });
  } finally {
    await local?.server?.close();
    await upstream.server?.close();
  }
}
