import { checkSso, noteCheck, noteMappers, configureNotes } from '../test/broker-notes-contract.mjs';
import { accessSetup } from '../test/broker-access-contract.mjs';
import { strict as assert } from 'node:assert';
import { createPublicKey, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { chromium } from 'playwright-core';
import * as oidc from 'openid-client';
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
const notes = process.argv.includes('--notes');
const access = process.argv.includes('--access');
const templates = process.argv.includes('--templates');
const consoles = process.argv.includes('--consoles');
const external = process.argv.includes('--external');
const reverse = process.argv.includes('--typescript-issuer');
const privateJwt = process.argv.includes('--private-key-jwt');
const sharedJwt = process.argv.includes('--client-secret-jwt');
const fixedJwks = process.argv.includes('--fixed-jwks');
const fixedKey = process.argv.includes('--fixed-key');
const userInfo = process.argv.includes('--signed-userinfo')
  ? { 'user.info.response.signature.alg': 'RS256' }
  : {};
if ((privateJwt && sharedJwt) || (fixedJwks && fixedKey))
  throw Error('Select one authentication method and one key source');
if (reverse && (!REFERENCE_URL || external || type))
  throw Error('Use --typescript-issuer with a local Java reference as the broker');
const reference = REFERENCE_URL ? new URL(REFERENCE_URL).origin : undefined;
if (reference && !['localhost', '127.0.0.1', '[::1]'].includes(new URL(reference).hostname))
  throw Error('Use an isolated loopback server');
const separate = reverse || (external && !reference) ? await fixture(null) : null;
const remoteOrigin = separate?.baseUrl ?? reference;
const messages = [];
const local =
  reference && !external
    ? null
    : await fixture(null, {
        ...(type
          ? {
              storage: { type, url },
              bootstrapAdmin: { username: 'local-check', password: TEST_ADMIN_PASSWORD },
            }
          : {}),
        ...(consoles ? { consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles' } : {}),
        sendEmail: (m) => {
          messages.push(m);
        },
        identityProviderOrigins: remoteOrigin ? [remoteOrigin] : [],
      });
const baseUrl = local?.baseUrl ?? reference;
const referenceAdmin = reference ? new Admin({ baseUrl: reference, realmName: 'master' }) : null;
const admin = local?.admin ?? referenceAdmin;
const sourceAdmin = separate?.admin ?? referenceAdmin ?? admin;
const realm = 'broker-' + randomUUID(),
  upstream = 'source-' + randomUUID(),
  alias = 'campus',
  clientId = 'portal';
const issuer = baseUrl + '/realms/' + realm,
  source = (remoteOrigin ?? baseUrl) + '/realms/' + upstream;
const callback = createServer((req, res) => res.end('Signed in'));
let browser, page;
const created = [];
try {
  if (referenceAdmin)
    await authenticateMaster(referenceAdmin, {
      username: REFERENCE_USER,
      password: REFERENCE_PASSWORD,
      clientId: 'admin-cli',
      grantType: 'password',
    });
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  const redirect_uri = 'http://127.0.0.1:' + callback.address().port + '/finish';
  const alice = await tenant(sourceAdmin, upstream);
  created.push([sourceAdmin, upstream]);
  const clientSecret = sharedJwt ? randomUUID() + randomUUID() : randomUUID(),
    target = 'broker-client';
  const sourceClient = await sourceAdmin.clients.create({
    clientId: target,
    ...(privateJwt ? {} : { secret: clientSecret }),
    ...(sharedJwt ? { clientAuthenticatorType: 'client-secret-jwt' } : {}),
    attributes: { ...userInfo, ...(sharedJwt ? { 'token.endpoint.auth.signing.alg': 'HS384' } : {}) },
    redirectUris: [issuer + '/broker/' + alias + '/endpoint'],
  });
  const newUser = async (username, email) => {
    const password = randomUUID();
    const { id } = await sourceAdmin.users.create({
      username,
      email,
      emailVerified: true,
      firstName: 'River',
      lastName: 'Dale',
      enabled: true,
      credentials: [{ type: 'password', value: password, temporary: false }],
    });
    return { id, password };
  };
  const remote = await newUser('river', 'river@example.org');
  const sky = await newUser('sky', 'sky@science.example.org');
  const campus = await newUser('campus-alice', 'student@example.org');
  const guest = await newUser('guest', 'guest@arts.example.org');
  const upstreamMappings = async (remove) => {
    sourceAdmin.setConfig({ realmName: upstream });
    try {
      if (!remove) {
        await sourceAdmin.roles.create({ name: 'member' });
        await sourceAdmin.clients.createRole({ id: sourceClient.id, name: 'editor' });
      }
      const role = await sourceAdmin.roles.findOneByName({ name: 'member' });
      const clientRole = await sourceAdmin.clients.findRole({ id: sourceClient.id, roleName: 'editor' });
      await sourceAdmin.users[remove ? 'delRealmRoleMappings' : 'addRealmRoleMappings']({
        id: remote.id,
        roles: [role],
      });
      await sourceAdmin.users[remove ? 'delClientRoleMappings' : 'addClientRoleMappings']({
        id: remote.id,
        clientUniqueId: sourceClient.id,
        roles: [clientRole],
      });
      if (remove) await sourceAdmin.users.update({ id: remote.id }, { firstName: 'Lake' });
    } finally {
      if (remove && sourceAdmin === admin) admin.setConfig({ realmName: realm });
    }
  };
  if (access) await upstreamMappings(false);
  const resident = await tenant(admin, realm);
  created.push([admin, realm]);
  await admin.clients.create({
    clientId,
    publicClient: true,
    redirectUris: [redirect_uri],
    ...(notes ? { protocolMappers: noteMappers } : {}),
  });
  const signingKeys = async (realmIssuer) => {
    const response = await fetch(realmIssuer + '/protocol/openid-connect/certs');
    assert.equal(response.status, 200);
    const { keys } = await response.json();
    return keys.filter((k) => k.use === 'sig' && k.alg === 'RS256');
  };
  if (privateJwt) {
    const keys = await signingKeys(issuer);
    assert.ok(keys.length);
    sourceAdmin.setConfig({ realmName: upstream });
    try {
      await sourceAdmin.clients.update(sourceClient, {
        ...(await sourceAdmin.clients.findOne(sourceClient)),
        clientAuthenticatorType: 'client-jwt',
        attributes: {
          ...userInfo,
          'use.jwks.string': 'true',
          'jwks.string': JSON.stringify({ keys }),
          'token.endpoint.auth.signing.alg': 'RS256',
        },
      });
    } finally {
      if (sourceAdmin === admin) admin.setConfig({ realmName: realm });
    }
  }
  const imported = await admin.identityProviders.importFromUrl({
    providerId: 'oidc',
    fromUrl: source + '/.well-known/openid-configuration',
  });
  assert.equal(imported.issuer, source);
  if (fixedKey || fixedJwks) {
    const keys = await signingKeys(source);
    assert.ok(keys.length);
    imported.useJwksUrl = 'false';
    delete imported.jwksUrl;
    if (fixedKey) {
      imported.publicKeySignatureVerifier = createPublicKey({ key: keys[0], format: 'jwk' })
        .export({ format: 'der', type: 'spki' })
        .toString('base64');
      imported.publicKeySignatureVerifierKeyId = keys[0].kid;
    } else imported.publicKeySignatureVerifier = JSON.stringify({ keys });
  }
  const provider = {
    alias,
    providerId: access ? 'keycloak-oidc' : 'oidc',
    enabled: true,
    displayName: 'Campus',
    trustEmail: true,
    config: {
      clientId: target,
      clientAuthMethod: privateJwt
        ? 'private_key_jwt'
        : sharedJwt
          ? 'client_secret_jwt'
          : external
            ? 'client_secret_basic'
            : 'client_secret_post',
      ...(privateJwt ? { jwtX509HeadersEnabled: 'true' } : { clientSecret }),
      ...(sharedJwt ? { clientAssertionSigningAlg: 'HS384', clientAssertionAudience: source } : {}),
      ...imported,
      pkceEnabled: 'true',
      pkceMethod: 'S256',
      defaultScope: 'openid email profile',
      syncMode: 'IMPORT',
    },
  };
  await admin.identityProviders.create(provider);
  if (notes) await configureNotes(admin, alias);
  const localName = templates ? 'campus.river' : 'river';
  const linkedName = (value) => (templates ? 'school-' + value : value);
  const linkedId = (value) => (templates ? 'school-' + value : value);
  if (templates) {
    for (const [target, template] of [
      ['LOCAL', '${ALIAS}.${CLAIM.email | localpart}'],
      ['BROKER_USERNAME', 'school-${CLAIM.preferred_username | uppercase}'],
      ['BROKER_ID', 'school-${CLAIM.sub}'],
    ]) {
      await admin.identityProviders.createMapper({
        alias,
        identityProviderMapper: {
          name: 'Template ' + target,
          identityProviderAlias: alias,
          identityProviderMapper: 'oidc-username-idp-mapper',
          config: { template, target, syncMode: 'FORCE' },
        },
      });
    }
  }
  if (!access) assert.equal(await admin.identityProviders.reloadKeys({ alias }), !(fixedKey || fixedJwks));
  const config = await oidc.discovery(
    new URL(issuer),
    clientId,
    { token_endpoint_auth_method: 'none' },
    oidc.None(),
    { execute: [oidc.allowInsecureRequests, oidc.enableNonRepudiationChecks] },
  );
  const checkNotes = notes && noteCheck(issuer, config);
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  page = await browser.newPage();
  page.setDefaultTimeout(16000);
  const begin = async (hint = true, scope = 'openid email profile', action) => {
    await page.context().clearCookies();
    const state = oidc.randomState(),
      verifier = oidc.randomPKCECodeVerifier(),
      nonce = oidc.randomNonce();
    const request = oidc.buildAuthorizationUrl(config, {
      scope,
      redirect_uri,
      state,
      nonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
      ...(action ? { kc_action: action } : hint ? { kc_idp_hint: alias } : {}),
    });
    await page.goto(request.href);
    if (!action) {
      if (!hint) await page.locator('#social-' + alias).click();
      await page.waitForURL(source + '/**');
    }
    return async (returning) => {
      await page.waitForURL(redirect_uri + '*');
      const response = await oidc.authorizationCodeGrant(config, new URL(page.url()), {
        pkceCodeVerifier: verifier,
        expectedState: state,
        expectedNonce: nonce,
      });
      if (checkNotes && returning !== undefined) await checkNotes(response, returning, returning && access);
      if (!action && response.claims().preferred_username === localName) {
        const blocked = await fetch(issuer + '/account/linked-accounts/' + alias, {
          method: 'DELETE',
          headers: {
            accept: 'application/json',
            'content-type': 'application/json',
            authorization: 'Bearer ' + response.access_token,
          },
        });
        assert.equal(blocked.status, 400);
      }
      if (action) {
        assert.equal(new URL(page.url()).searchParams.get('kc_action_status'), 'success');
        const headers = { accept: 'application/json', authorization: 'Bearer ' + response.access_token };
        const list = async (linked) => {
          const r = await fetch(issuer + '/account/linked-accounts?linked=' + linked, { headers });
          assert.equal(r.status, 200);
          return r.json();
        };
        const [item] = await list(true);
        assert.equal(item.providerAlias, alias);
        assert.equal(item.linkedUsername, linkedName('campus-alice'));
        assert.equal(item.connected, true);
        assert.deepEqual(await list(false), []);
        const removed = await fetch(issuer + '/account/linked-accounts/' + alias, {
          method: 'DELETE',
          headers,
        });
        assert.equal(removed.status, 204);
        assert.deepEqual(await list(true), []);
        assert.equal((await list(false))[0].providerAlias, alias);
      }
      return response.claims();
    };
  };
  const login = async (name, password) => {
    if (await page.locator('#username:enabled:not([readonly])').count())
      await page.locator('#username').fill(name);
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
  };
  const checkAccess = access && (await accessSetup(admin, alias));
  for (const hint of [false, true]) {
    if (hint && access) await upstreamMappings(true);
    const complete = await begin(hint);
    await login('river', remote.password);
    const claims = await complete(hint);
    if (notes) assert.equal(claims.signed_in_as, linkedName('river'));
    assert.equal(claims.email, 'river@example.org');
    assert.equal(claims.email_verified, true);
    assert.equal(claims.preferred_username, localName);
    const accounts = await admin.users.find({ email: claims.email });
    assert.equal(accounts.length, 1);
    assert.equal(accounts[0].id, claims.sub);
    if (checkAccess) await checkAccess(claims.sub, hint);
    assert.deepEqual(await admin.users.listFederatedIdentities({ id: claims.sub }), [
      { identityProvider: alias, userId: linkedId(remote.id), userName: linkedName('river') },
    ]);
    console.log(
      hint
        ? 'Repeat sign-in with an identity provider hint reused the same link'
        : 'Provider selection, first sign-in, linked profile and signed application token passed',
    );
  }
  if (notes) await checkSso(admin, issuer, redirect_uri, page);
  if (notes) console.log('Broker session notes matched on first sign-in, repeat sign-in and refresh');
  if (access) console.log('Realm roles, client roles and groups followed upstream claims and role changes');
  if (templates) {
    const mapper = (await admin.identityProviders.findMappers({ alias })).find(
      (m) => m.config.target === 'LOCAL',
    );
    await admin.identityProviders.updateMapper(
      { alias, id: mapper.id },
      { ...mapper, config: { ...mapper.config, template: 'new-${CLAIM.preferred_username}' } },
    );
    await admin.identityProviders.update(
      { alias },
      { ...provider, config: { ...provider.config, caseSensitiveOriginalUsername: 'true' } },
    );
    const renamed = await begin();
    await login('river', remote.password);
    const result = await renamed();
    assert.equal(result.preferred_username, 'new-river');
    assert.equal((await admin.users.listFederatedIdentities({ id: result.sub }))[0].userName, 'school-river');
    await admin.identityProviders.update(
      { alias },
      {
        ...provider,
        config: { ...provider.config, caseSensitiveOriginalUsername: 'true', syncMode: 'FORCE' },
      },
    );
    const refreshed = await begin();
    await login('river', remote.password);
    assert.equal((await refreshed()).sub, result.sub);
    assert.equal((await admin.users.listFederatedIdentities({ id: result.sub }))[0].userName, 'school-RIVER');
    await admin.identityProviders.update({ alias }, provider);
    assert.equal(
      (await admin.users.listFederatedIdentities({ id: result.sub }))[0].userId,
      linkedId(remote.id),
    );
    console.log(
      'Username templates applied to local and linked names and IDs. FORCE renamed the returning user',
    );
  }
  const linked = await begin(false, 'openid email profile', 'idp_link:' + alias);
  await login('alice', resident.password);
  await page.locator('#kc-continue').click();
  await page.waitForURL(source + '/**');
  await login('campus-alice', campus.password);
  const connected = await linked();
  assert.equal(connected.sub, resident.id);
  if (notes) {
    assert.equal(connected.signed_in_as, undefined);
    assert.deepEqual(connected.origin, { code: 42, given: 'River' });
  }
  assert.deepEqual(await admin.users.listFederatedIdentities({ id: resident.id }), []);
  console.log('User-initiated linking, linked and available listings, and account unlinking passed');
  const residentName = templates ? 'new-campus-alice' : 'alice';
  assert.equal((await admin.users.findOne({ id: resident.id })).username, residentName);
  const complete = await begin();
  await login('alice', alice.password);
  await page.waitForURL(issuer + '/**');
  assert.deepEqual(await admin.users.listFederatedIdentities({ id: resident.id }), []);
  if (await page.locator('#linkAccount').count()) await page.locator('#linkAccount').click();
  await login(residentName, resident.password);
  const confirmedLink = await complete();
  assert.equal(confirmedLink.sub, resident.id);
  if (notes) {
    assert.equal(confirmedLink.signed_in_as, linkedName('alice'));
    assert.deepEqual(confirmedLink.origin, { name: alias });
  }
  assert.equal((await admin.users.findOne({ id: resident.id })).username, templates ? 'new-alice' : 'alice');
  assert.equal(
    (await admin.users.listFederatedIdentities({ id: resident.id }))[0].userId,
    linkedId(alice.id),
  );
  console.log('Matching email required local authentication before linking to an existing account');

  if (consoles && local) {
    await page.goto(issuer + '/account/');
    await page.getByText('Account security', { exact: true }).first().click();
    await page.getByRole('link', { name: 'Linked accounts', exact: true }).click();
    await page.getByRole('button', { name: 'Unlink account', exact: true }).click();
    await page.getByRole('button', { name: 'Link account', exact: true }).waitFor();
    assert.deepEqual(await admin.users.listFederatedIdentities({ id: resident.id }), []);
    await page.getByRole('button', { name: 'Link account', exact: true }).click();
    await login(templates ? 'new-alice' : 'alice', resident.password);
    await page.locator('#kc-continue').click();
    // The provider still has Alice's SSO session from the previous sign-in.
    await page.getByRole('button', { name: 'Unlink account', exact: true }).waitFor();
    assert.equal(
      (await admin.users.listFederatedIdentities({ id: resident.id }))[0].userId,
      linkedId(alice.id),
    );
    console.log('Account console displayed, removed and restored the provider link');
  }
  await admin.realms.update({ realm }, { organizationsEnabled: true });
  const orgs = admin.organizations;
  const { id: orgId } = await orgs.create({
    name: 'Science',
    alias: 'science',
    domains: [{ name: 'science.example.org' }],
  });
  const { id: other } = await orgs.create({
    name: 'Humanities',
    alias: 'arts',
    domains: [{ name: 'arts.example.org' }],
  });
  for (const id of [orgId, other]) await orgs.linkIdp({ orgId: id, alias });
  await orgs.updateIdentityProviderLink(
    { orgId, alias },
    { autoMembership: true, membershipType: 'MANAGED' },
  );
  await admin.identityProviders.createMapper({
    alias,
    identityProviderMapper: {
      name: 'Display surname',
      identityProviderAlias: alias,
      identityProviderMapper: 'oidc-user-attribute-idp-mapper',
      config: { claim: 'family_name', 'user.attribute': 'firstName', syncMode: 'IMPORT' },
    },
  });
  const enrolled = await begin(true, 'openid email profile organization:*');
  await login('sky', sky.password);
  const claims = await enrolled();
  assert.deepEqual(claims.organization, ['science']);
  assert.equal(claims.given_name, 'Dale');
  assert.deepEqual(await orgs.listMembers({ orgId: other }), []);
  const [member] = await orgs.listMembers({ orgId });
  assert.equal(member.id, claims.sub);
  assert.equal(member.membershipType, 'MANAGED');
  console.log('Claim mapping, email domain eligibility, managed enrollment and organization token passed');

  if (local) {
    if (process.argv.includes('--unverified-email')) {
      sourceAdmin.setConfig({ realmName: upstream });
      try {
        await sourceAdmin.users.update({ id: guest.id }, { emailVerified: false });
      } finally {
        if (sourceAdmin === admin) admin.setConfig({ realmName: realm });
      }
    } else await admin.identityProviders.update({ alias }, { ...provider, trustEmail: false });
    const confirmed = await begin(true, 'openid email profile organization:*');
    await login('guest', guest.password);
    await page
      .locator(
        '#kc-info-message, #kc-email-verification-form, #kc-resend-form, #kc-verify-email-form, [role=status]',
      )
      .first()
      .waitFor();
    assert.deepEqual(await orgs.listMembers({ orgId: other }), []);
    assert.equal(messages.length, 1);
    assert.equal(messages[0].to, 'guest@arts.example.org');
    const link = messages[0].text.split('\n\n')[1];
    assert.ok(link.startsWith(issuer + '/login-actions/action-token?'));
    await page.goto(link);
    await page.locator('#kc-verify-email-form button').click();
    const verified = await confirmed();
    assert.equal(verified.email_verified, true);
    assert.deepEqual(verified.organization, ['arts']);
    assert.equal((await orgs.listMembers({ orgId: other }))[0].id, verified.sub);
    console.log('Membership stayed pending until the local address verification completed');
  }
  console.log(
    'Broker authentication passed',
    provider.config.clientAuthMethod,
    fixedKey ? 'fixed SPKI' : fixedJwks ? 'fixed JWKS' : 'remote JWKS',
  );
} catch (error) {
  if (page)
    console.error(
      'Screen:',
      new URL(page.url()).pathname.slice(0, 120),
      (await page.locator('body').innerText()).replace(/https?:\S+/g, '[link]').slice(0, 290),
      await page.locator('button,input[type=submit]').evaluateAll((bs) => bs.map((b) => b.id)),
    );
  console.error(
    error.name,
    error.message.split('\n')[0].replace(/https?:\S+/g, '[link]'),
    error.stack?.split('\n').find((s) => s.includes('broker.mjs:')),
  );
  process.exitCode = 1;
} finally {
  await browser?.close();
  callback.close();
  try {
    for (const [owner, name] of created.reverse()) await owner.realms.del({ realm: name });
  } finally {
    await local?.server.close();
    await separate?.server.close();
  }
}
