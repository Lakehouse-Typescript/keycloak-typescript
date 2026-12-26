import { primaryChecks, nonResidentCheck } from './passkey-primary.mjs';
import { usernameFirst } from './username-first-flow.mjs';
import { createServer as httpServer } from 'node:http';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { chromium } from 'playwright-core';
import Admin from '@keycloak/keycloak-admin-client';
import * as oidc from 'openid-client';
import { migrateRealms, createKeycloakServer } from '../dist/index.js';
import { authenticateMaster, tenant } from './fixture.mjs';

export async function passkeyContract(env, onOrigin = () => {}, migrate) {
  const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = env;
  if (REFERENCE_URL && new URL(REFERENCE_URL).hostname !== 'localhost')
    throw Error('Use a localhost reference origin for WebAuthn');
  const { TEST_DB_TYPE: type, TEST_DB_URL: url } = env;
  const sql = !REFERENCE_URL && !!type;
  if (
    sql &&
    (!['mysql', 'postgres'].includes(type) ||
      !url ||
      !new URL(url).pathname.endsWith('_test') ||
      !env.TEST_ADMIN_PASSWORD)
  )
    throw Error('Use a dedicated SQL test database and test administrator');
  const temp = await mkdtemp(join(tmpdir(), 'identity-webauthn-'));
  const bootstrapAdmin = sql
    ? { username: 'local-check', password: env.TEST_ADMIN_PASSWORD }
    : { username: REFERENCE_USER ?? 'local', password: REFERENCE_PASSWORD ?? randomUUID() };
  let server,
    browser,
    baseUrl = REFERENCE_URL,
    admin,
    created = false;
  const realm = 'keys-' + randomUUID(),
    clientId = 'passkey-browser';
  const callback = httpServer((_req, res) => res.end('Signed in'));
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  const redirect_uri = 'http://127.0.0.1:' + callback.address().port + '/callback';
  const useConsole = !REFERENCE_URL && process.argv.includes('--consoles');
  const options = {
    ...(useConsole ? { consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles' } : {}),
    storage: sql ? { type, url } : { type: 'sqlite', filename: join(temp, 'db.sqlite') },
    bootstrapAdmin,
    onError: (error) => console.error(error.name, error.code),
  };
  async function start() {
    server = await createKeycloakServer(options);
    await server.listen();
  }
  try {
    if (!baseUrl) {
      const listener = createServer();
      listener.listen(0, '127.0.0.1');
      await once(listener, 'listening');
      options.port = listener.address().port;
      await new Promise((resolve) => listener.close(resolve));
      baseUrl = options.hostname = 'http://localhost:' + options.port;
      await start();
    }
    onOrigin(baseUrl);
    admin = new Admin({ baseUrl, realmName: 'master' });
    await authenticateMaster(admin, { ...bootstrapAdmin, grantType: 'password', clientId: 'admin-cli' });
    const { id, password } = await tenant(admin, realm);
    created = true;
    const settings = await admin.realms.findOne({ realm });
    assert.equal(settings.webAuthnPolicyPasswordlessResidentKey, 'required');
    assert.equal(settings.webAuthnPolicyPasswordlessUserVerificationRequirement, 'required');
    await admin.realms.update(
      { realm },
      {
        ...settings,
        webAuthnPolicyPasswordlessPasskeysEnabled: true,
        webAuthnPolicyPasswordlessMediation: 'none',
        webAuthnPolicyPasswordlessRpEntityName: 'Test portal',
        webAuthnPolicyPasswordlessRpId: 'localhost',
        webAuthnPolicyPasswordlessSignatureAlgorithms: ['ES256'],
        webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister: true,
      },
    );
    const policy = await admin.realms.findOne({ realm });
    assert.equal(policy.webAuthnPolicyPasswordlessPasskeysEnabled, true);
    assert.deepEqual(policy.webAuthnPolicyPasswordlessSignatureAlgorithms, ['ES256']);
    await admin.clients.create({ clientId, publicClient: true, redirectUris: [redirect_uri] });
    await admin.users.update({ id }, { requiredActions: ['webauthn-register-passwordless'] });
    const issuer = new URL(baseUrl + '/realms/' + realm);
    const discover = () =>
      oidc.discovery(issuer, clientId, { token_endpoint_auth_method: 'none' }, oidc.None(), {
        execute: [oidc.allowInsecureRequests],
      });
    let config = await discover();
    async function moveRealm(kind) {
      if (!server || !migrate) return;
      await server.close();
      server = undefined;
      const file = join(temp, kind + '.json');
      await migrateRealms(options, { action: 'export', options: { realm, file } });
      const source = JSON.parse(await readFile(file, 'utf8'));
      const snapshot = (rep) =>
        JSON.parse(
          rep.users.find((u) => u.id === id).credentials.find((c) => c.type === kind).credentialData,
        );
      const data = snapshot(source);
      assert.equal(
        kind === 'webauthn' ? source.webAuthnPolicyRpId : source.webAuthnPolicyPasswordlessRpId,
        'localhost',
      );
      let verified = false;
      const verify = async () => {
        config = await discover();
        await page.context().clearCookies();
        const finish = await authorize();
        if (kind === 'webauthn') {
          await page.locator('#username').fill('alice');
          await page.locator('#password').fill(password);
          await page.locator('#kc-login').click();
        }
        await page.locator('#authenticateWebAuthnButton').click();
        await finish();
        verified = true;
        console.log('Java verified ' + kind + ' sign-in');
      };
      const restored = await migrate({ file, realm, kind, issuer, verify });
      await migrateRealms(options, { action: 'import', options: { file: restored } });
      await migrateRealms(options, { action: 'export', options: { realm, file } });
      const after = snapshot(JSON.parse(await readFile(file, 'utf8')));
      if (verified) assert.ok(after.counter > data.counter);
      else assert.equal(after.counter, data.counter);
      assert.deepEqual(after, { ...data, counter: after.counter });
      await start();
      config = await discover();
      console.log('Restored ' + kind + ' registration, counter and RP ID');
    }
    browser = await chromium.launch({
      executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
      headless: true,
    });
    const page = await browser.newPage();
    page.setDefaultTimeout(10000);
    const session = await page.context().newCDPSession(page);
    await session.send('WebAuthn.enable', { enableUI: false });
    const attach = (hasResidentKey) =>
      session.send('WebAuthn.addVirtualAuthenticator', {
        options: {
          protocol: 'ctap2',
          ctap2Version: 'ctap2_1',
          transport: 'internal',
          hasResidentKey,
          hasUserVerification: true,
          isUserVerified: true,
          automaticPresenceSimulation: true,
        },
      });

    const resident = await attach(true);
    page.on('dialog', (dialog) => dialog.accept('Laptop'));
    page.on('pageerror', (error) => console.error(error.message.slice(0, 140)));
    async function authorize(action) {
      const state = oidc.randomState(),
        verifier = oidc.randomPKCECodeVerifier();
      const url = oidc.buildAuthorizationUrl(config, {
        redirect_uri,
        state,
        response_type: 'code',
        scope: 'openid',
        prompt: 'login',
        code_challenge_method: 'S256',
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        ...(action ? { kc_action: action } : {}),
      });
      await page.goto(url.href);
      return async () => {
        await page.waitForURL(redirect_uri + '*');
        const result = await oidc.authorizationCodeGrant(config, new URL(page.url()), {
          expectedState: state,
          pkceCodeVerifier: verifier,
        });
        assert.equal(result.claims().sub, id);
        return result;
      };
    }
    try {
      const finish = await authorize();
      await page.locator('#username').fill('alice');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
      await page.locator('#registerWebAuthn').waitFor();
      if (await page.locator('#userLabel').isVisible()) await page.locator('#userLabel').fill('Laptop');
      await page.locator('#registerWebAuthn').click();
      await finish();
      const stored = (await admin.users.getCredentials({ id })).find(
        (c) => c.type === 'webauthn-passwordless',
      );
      assert.equal(stored?.userLabel, 'Laptop');
      assert.equal(stored.secretData, undefined);
      assert.ok(
        !(await admin.users.findOne({ id })).requiredActions.includes('webauthn-register-passwordless'),
      );
      let pwd = (await admin.users.getCredentials({ id })).find((c) => c.type === 'password');
      const order = async () => (await admin.users.getCredentials({ id })).map((c) => c.id);
      await admin.users.moveCredentialPositionUp({ id, credentialId: stored.id });
      assert.deepEqual(await order(), [stored.id, pwd.id]);
      await admin.users.resetPassword({
        id,
        credential: { type: 'password', value: password, temporary: false },
      });
      pwd = (await admin.users.getCredentials({ id })).find((c) => c.type === 'password');
      assert.deepEqual(await order(), [stored.id, pwd.id]);
      await admin.users.moveCredentialPositionDown({
        id,
        credentialId: stored.id,
        newPreviousCredentialId: pwd.id,
      });
      assert.deepEqual(await order(), [pwd.id, stored.id]);
      console.log('Moved the passkey before and after the password');
      await admin.users.deleteCredential({ id, credentialId: pwd.id });
      assert.deepEqual(
        (await admin.users.getCredentials({ id })).map((c) => c.type),
        ['webauthn-passwordless'],
      );
      if (migrate) await moveRealm('webauthn-passwordless');
      else if (server) {
        await server.close();
        server = undefined;
        await start();
      }
      await page.context().clearCookies();
      const signedIn = await authorize();
      await page.locator('#authenticateWebAuthnButton').click();
      const result = await signedIn();
      const credentials = await fetch(issuer + '/account/credentials', {
        headers: { authorization: 'Bearer ' + result.access_token, accept: 'application/json' },
      });
      assert.equal(credentials.status, 200);
      const types = await credentials.json();
      const passwordSetup = types.find((t) => t.type === 'password');
      assert.equal(passwordSetup.createAction, 'UPDATE_PASSWORD');
      assert.equal(passwordSetup.updateAction, undefined);
      if (!REFERENCE_URL) {
        const last = await fetch(issuer + '/account/credentials/' + stored.id, {
          method: 'DELETE',
          headers: { authorization: 'Bearer ' + result.access_token },
        });
        assert.equal(last.status, 400);
      }
      const passkeys = types.find((t) => t.type === 'webauthn-passwordless');
      assert.equal(passkeys?.createAction, 'webauthn-register-passwordless');
      assert.equal(passkeys.userCredentialMetadatas[0].credential.id, stored.id);
      const split = await usernameFirst(admin);
      await admin.realms.update({ realm }, { browserFlow: split.alias });
      for (const selectFirst of [false, true]) {
        await page.context().clearCookies();
        const finishSplit = await authorize();
        if (selectFirst) {
          await page.locator('#username').fill('alice');
          await page.locator('#kc-login').click();
          await page.locator('#password').waitFor();
        }
        await page.locator('#authenticateWebAuthnButton').click();
        await finishSplit();
      }
      await admin.realms.update({ realm }, { browserFlow: 'browser' });
      console.log('A passkey signed in on both the username and password screens.');
      await admin.users.resetPassword({
        id,
        credential: { type: 'password', value: password, temporary: false },
      });
      assert.deepEqual(
        (await admin.users.getCredentials({ id })).map((c) => c.type),
        ['webauthn-passwordless', 'password'],
      );
      await primaryChecks({ admin, realm, id, clientId, page, authorize, password, stored });
      if (useConsole) {
        await page.goto(issuer + '/account/account-security/signing-in');
        await page
          .locator('#username')
          .or(page.getByText('Laptop', { exact: true }))
          .first()
          .waitFor();
        if (await page.locator('#username').isVisible()) {
          await page.locator('#username').fill('alice');
          await page.locator('#password').fill(password);
          await page.locator('#kc-login').click();
        }
        await page.getByText('Laptop', { exact: true }).first().waitFor();
        await page.getByRole('button', { name: 'Delete', exact: true }).click();
        await page.locator('#kc-decline').click();
        await page.getByText('Laptop', { exact: true }).first().waitFor();
        console.log('Account console listed the passkey and preserved it after cancellation');
      }
      for (const accept of [false, true]) {
        await page.context().clearCookies();
        const finishRemoval = await authorize('delete_credential:' + stored.id);
        await page.locator('#username').fill('alice');
        await page.locator('#password').fill(password);
        await page.locator('#kc-login').click();
        await page.locator('#kc-delete-text').waitFor();
        await page.locator(accept ? '#kc-accept' : '#kc-decline').click();
        await finishRemoval();
        const outcome = new URL(page.url()).searchParams;
        assert.equal(outcome.get('kc_action_status'), accept ? 'success' : 'cancelled');
        assert.equal(outcome.get('kc_action'), 'delete_credential');
        assert.equal(
          (await admin.users.getCredentials({ id })).some((c) => c.id === stored.id),
          !accept,
        );
      }
      assert.ok(!(await admin.users.getCredentials({ id })).some((c) => c.id === stored.id));
      await page.context().clearCookies();
      const enrollFactor = await authorize('webauthn-register');
      await page.locator('#username').fill('alice');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
      await page.locator('#registerWebAuthn').waitFor();
      if (await page.locator('#userLabel').isVisible()) await page.locator('#userLabel').fill('Laptop');
      await page.locator('#registerWebAuthn').click();
      await enrollFactor();
      const second = (await admin.users.getCredentials({ id })).find((c) => c.type === 'webauthn');
      assert.equal(second?.userLabel, 'Laptop');
      const flows = admin.authenticationManagement,
        flow = 'Browser with security key';
      await flows.copyFlow({ flow: 'browser', newName: flow });
      const execution = (await flows.getExecutions({ flow })).find(
        (e) => e.providerId === 'webauthn-authenticator',
      );
      assert.equal(execution.requirement, 'DISABLED');
      await flows.updateExecution({ flow }, { ...execution, requirement: 'ALTERNATIVE' });
      await admin.realms.update({ realm }, { browserFlow: flow });
      await page.context().clearCookies();
      await moveRealm('webauthn');
      const signinFactor = await authorize();
      await page.locator('#username').fill('alice');
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
      await page.locator('#authenticateWebAuthnButton').click();
      await signinFactor();
      await admin.users.deleteCredential({ id, credentialId: second.id });
      console.log(
        'Passkey sign-in, account metadata, removal and a security key in a copied browser flow passed',
      );
      await session.send('WebAuthn.removeVirtualAuthenticator', resident);
      await attach(false);
      await nonResidentCheck({ admin, realm, page, authorize, password });
    } catch (e) {
      console.error('Current screen', (await page.locator('body').innerText()).slice(0, 390));
      throw e;
    }
  } finally {
    callback.close();
    await browser?.close();
    try {
      if (created && (server || REFERENCE_URL)) await admin.realms.del({ realm });
    } finally {
      await server?.close();
      await rm(temp, { recursive: true, force: true });
    }
  }
}
