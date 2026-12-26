import { generate } from 'selfsigned';
import { X509Certificate } from 'node:crypto';
import { chromium } from 'playwright-core';
import { fixture, post } from '../test/fixture.mjs';
import { randomUUID } from 'node:crypto';
import { strict as assert } from 'node:assert';
const inbox = [];
const { server, admin, baseUrl, bootstrapAdmin } = await fixture(null, {
  sendEmail(message) {
    inbox.push(message);
  },
  consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles',
});
let browser;
try {
  browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
    headless: true,
  });
  await admin.realms.update({ realm: 'master' }, { organizationsEnabled: true });
  await admin.realms.addLocalization(
    { realm: 'master', selectedLocale: 'en', key: 'doLogIn' },
    'Sign in to the console',
  );
  const page = await browser.newPage();
  page.setDefaultTimeout(18000);
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));
  page.on('response', (res) => {
    if (res.status() >= 400) errors.push(res.status() + ' ' + new URL(res.url()).pathname);
  });
  try {
    await page.goto(baseUrl + '/admin/master/console/');
    assert.equal(await page.locator('#kc-login').textContent(), 'Sign in to the console');
    await page.locator('#username').fill(bootstrapAdmin.username);
    await page.locator('#password').fill(bootstrapAdmin.password);
    await page.locator('#kc-login').click();
    await page.getByText('Welcome to master', { exact: true }).waitFor();
    const firstWorkflow = await admin.workflows.create({
      name: 'Renew access',
      enabled: false,
      steps: [{ uses: 'disable-user', after: '90d' }],
    });
    await page.goto(baseUrl + '/admin/master/console/#/master/workflows');
    await page.getByText('Renew access', { exact: true }).first().waitFor();
    await page.getByTestId('create-workflow').click();
    const workflowEditor = page.locator('main').getByRole('textbox').last();
    await workflowEditor.waitFor();
    await workflowEditor.focus();
    await page.keyboard.press('Control+a');
    await page.keyboard.insertText(
      'name: Review membership\nenabled: false\nsteps:\n  - uses: disable-user\n    after: 30d',
    );
    const workflowCreated = page.waitForResponse(
      (r) => r.request().method() === 'POST' && /\/workflows\/?$/.test(new URL(r.url()).pathname),
    );
    await page.getByTestId('save').click();
    assert.equal((await workflowCreated).status(), 201);
    await page.getByText('Review membership', { exact: true }).first().waitFor();
    const [review] = await admin.workflows.find({ search: 'Review membership', exact: true });
    assert.equal(review.steps[0].after, '30d');
    await admin.workflows.delById({ id: review.id });
    await admin.workflows.delById(firstWorkflow);
    console.log('Admin console created a YAML workflow and listed its saved definition');
    await page.goto(baseUrl + '/admin/master/console/#/master/clients/client-registration/authenticated');
    await page.getByText('Full Scope Disabled', { exact: true }).first().waitFor();
    await page.getByTestId('createPolicy-authenticated').click();
    await page.getByTestId('client-disabled').waitFor();
    await page.keyboard.press('Escape');
    await page.goto(baseUrl + '/admin/master/console/#/master/clients/initialAccessToken/create');
    const issuance = page.waitForResponse(
      (r) => new URL(r.url()).pathname.endsWith('/clients-initial-access') && r.request().method() === 'POST',
    );
    await page.getByTestId('save').click();
    const issued = await issuance;
    assert.equal(issued.status(), 201);
    await page.getByTestId('initialAccessToken').waitFor();
    const [ticket] = await admin.realms.getClientsInitialAccess({ realm: 'master' });
    assert.equal(ticket.remainingCount, 1);
    await admin.realms.delClientsInitialAccess({ realm: 'master', id: ticket.id });
    await page.goto(baseUrl + '/admin/master/console/#/master');
    await page.getByText('Welcome to master', { exact: true }).waitFor();
    console.log('Admin console displayed registration policies and issued an initial access token');
    await page.goto(baseUrl + '/admin/master/console/#/master/realm-settings/client-policies/profiles');
    await page.getByTestId('createProfile').click();
    await page.locator('input[name="name"]').fill('Portal settings');
    const profileSaved = page.waitForResponse(
      (r) =>
        r.request().method() === 'PUT' && new URL(r.url()).pathname.endsWith('/client-policies/profiles'),
    );
    await page.getByTestId('saveCreateProfile').click();
    assert.equal((await profileSaved).status(), 204);
    const catalog = await admin.clientPolicies.listProfiles({ includeGlobalProfiles: true });
    assert.ok(catalog.profiles.some((p) => p.name === 'Portal settings'));
    assert.ok(catalog.globalProfiles.some((p) => p.name === 'fapi-1-baseline'));
    await page.waitForURL((url) => url.hash.endsWith('/client-policies/Portal%20settings/edit-profile'));
    await page.reload();
    await page.getByText('Portal settings', { exact: true }).first().waitFor();
    assert.equal(new URL(page.url()).searchParams.has('kc_console_route'), false);
    assert.equal(await page.locator('input[name="name"]').inputValue(), 'Portal settings');
    console.log('Admin console saved a client profile alongside the global profiles');
    await page.getByRole('link', { name: 'Users', exact: true }).click();
    await page.getByRole('button', { name: /^(Add user|Create new user)$/ }).click();
    await page.getByRole('textbox', { name: /Username/ }).fill('console-user');
    const added = page.waitForResponse(
      (r) => r.request().method() === 'GET' && /users\/[a-f0-9-]{36}$/.test(new URL(r.url()).pathname),
    );
    await page.getByRole('button', { name: 'Create', exact: true }).click();
    await added;
    assert.equal((await admin.users.find({ username: 'console-user', exact: true })).length, 1);
    await page.getByRole('link', { name: 'Organizations', exact: true }).click();
    await page.getByRole('button', { name: 'Create organization', exact: true }).click();
    await page.locator('#name').fill('Bremen');
    await page.locator('#alias').fill('bremen');
    await page.locator('[name="domains.0.value"]').fill('bremen.example.org');
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByText('Organization successfully saved.', { exact: true }).waitFor();
    const [org] = await admin.organizations.find({ search: 'Bremen' });
    assert.equal(org.domains[0].name, 'bremen.example.org');

    await page.getByText('Members', { exact: true }).first().click();
    await page.getByText('Invitations', { exact: true }).click();
    await page.getByRole('button', { name: 'Invite new user' }).click();
    const dialog = page.getByRole('dialog');
    const email = 'morgan@bremen.example.org';
    await dialog.locator('#email').fill(email);
    await dialog.locator('#firstName').fill('Morgan');
    await dialog.locator('#lastName').fill('Parker');
    await dialog.getByRole('button', { name: 'Send', exact: true }).click();
    await page.getByText(email, { exact: true }).first().waitFor();
    const menu = page
      .getByRole('row')
      .filter({ hasText: email })
      .getByRole('button', { name: 'Kebab toggle' });
    assert.equal(inbox.length, 1);
    assert.equal(inbox[0].to, email);
    const [sent] = await admin.organizations.listInvitations({ orgId: org.id });
    assert.equal(sent.status, 'PENDING');
    assert.equal(sent.firstName, 'Morgan');
    await menu.click();
    await page.getByRole('menuitem', { name: 'Resend invitation' }).click();
    await page.getByText('Invitation resent successfully', { exact: true }).waitFor();
    assert.equal(inbox.length, 2);
    assert.equal(inbox[1].to, email);
    const [renewed] = await admin.organizations.listInvitations({ orgId: org.id });
    assert.notEqual(renewed.id, sent.id);
    await menu.click();
    await page.getByRole('menuitem', { name: 'Delete invitation' }).click();
    await dialog.getByRole('button', { name: 'Delete', exact: true }).click();
    await page.getByText('No invitations', { exact: true }).waitFor();
    assert.deepEqual(await admin.organizations.listInvitations({ orgId: org.id }), []);
    console.log('Admin console sent, renewed and cancelled an invitation');

    await admin.identityProviders.create({
      providerId: 'oidc',
      alias: 'northern',
      displayName: 'Northern',
      enabled: true,
      config: {
        clientId: 'portal',
        authorizationUrl: 'https://login.example.org/auth',
        tokenUrl: 'https://login.example.org/token',
      },
    });
    await page.locator('main').getByText('Identity providers', { exact: true }).click();
    await page.getByRole('button', { name: 'Link identity provider' }).click();
    await page.getByRole('button', { name: 'Menu toggle' }).click();
    await page.getByRole('option', { name: 'northern' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Save' }).click();
    await page
      .getByRole('row')
      .filter({ hasText: 'northern' })
      .getByText('Unmanaged', { exact: true })
      .waitFor();
    const [provider] = await admin.organizations.listIdentityProviders({ orgId: org.id });
    assert.equal(provider.alias, 'northern');
    assert.deepEqual(provider.organizationLinks, [
      { organizationId: org.id, autoMembership: true, membershipType: 'UNMANAGED' },
    ]);
    console.log('Admin console linked an OpenID Connect provider to the organization');
    await page.goto(baseUrl + '/admin/master/console/#/master/identity-providers/oidc/northern/mappers');
    const mapperTypes = page.waitForResponse((r) =>
      new URL(r.url()).pathname.endsWith('/northern/mapper-types'),
    );
    await page.getByText('Add mapper', { exact: true }).first().click();
    assert.equal((await mapperTypes).status(), 200);
    await page.getByText('Advanced Claim to Group', { exact: true }).first().waitFor();
    await page.getByText('Regex Claim Values', { exact: true }).first().waitFor();
    console.log('Admin console rendered the provider mapper editor');
    const { id } = await admin.clients.create({
      clientId: 'invoice-api',
      serviceAccountsEnabled: true,
      authorizationServicesEnabled: true,
    });
    const target = baseUrl + '/admin/master/console/#/master/clients/' + id + '/authorization';
    await page.goto(target);
    await page.getByText('Scopes', { exact: true }).click();
    await page.getByRole('button', { name: 'Create authorization scope' }).click();
    await page.getByRole('textbox', { name: /^Name/ }).fill('publish');
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByText('publish', { exact: true }).waitFor();
    await page.goto(target);
    await page.getByText('Resources', { exact: true }).click();
    await page.getByRole('button', { name: 'Create resource' }).click();
    await page.getByRole('textbox', { name: /^Name/ }).fill('Draft');
    await page.getByRole('textbox', { name: /^Display name/ }).fill('Draft invoice');
    await page.getByLabel('Authorization scopes', { exact: false }).first().click();
    await page.getByText('publish', { exact: true }).last().click();
    await page.locator('#name').click();
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByText('Draft', { exact: true }).first().waitFor();
    const [item] = await admin.clients.listResources({ id });
    assert.equal(item.name, 'Draft');
    assert.deepEqual(
      item.scopes.map((s) => s.name),
      ['publish'],
    );
    console.log('Admin console created a resource and assigned an authorization scope');
    await page.goto(target.replace('/authorization', '/clientScopes'));
    await page.getByRole('tab', { name: 'Evaluate', exact: true }).click();
    const mapperRow = page.getByRole('row').filter({ hasText: 'username' }).first();
    await mapperRow.getByText('Token mapper', { exact: true }).waitFor();
    await page.getByRole('tab', { name: 'Generated access token' }).click();
    const filter = page.getByRole('combobox', { name: 'Type to filter' });
    await filter.click();
    await filter.fill('console-user');
    await page.getByRole('option', { name: 'console-user', exact: true }).click();
    const [subject] = await admin.users.find({ username: 'console-user', exact: true });
    for (const [label, typ] of [
      ['Generated access token', 'Bearer'],
      ['Generated ID token', 'ID'],
      ['Generated user info', undefined],
    ]) {
      if (typ !== 'Bearer') await page.getByRole('tab', { name: label, exact: true }).click();
      const editor = page.getByRole('tabpanel', { name: 'Evaluate' }).getByRole('textbox').last();
      await page.waitForFunction(
        ({ id, expected }) =>
          [...document.querySelectorAll('textarea')].some((t) => {
            if (!t.offsetWidth || !t.value.includes(id)) return false;
            try {
              const value = JSON.parse(t.value);
              return value.sub === id && value.typ === expected;
            } catch {
              return false;
            }
          }),
        { id: subject.id, expected: typ },
      );
      const payload = JSON.parse(await editor.inputValue());
      assert.equal(payload.preferred_username, 'console-user');
      assert.equal(payload.sub, subject.id);
      assert.equal(payload.typ, typ);
    }
    console.log('Admin console listed effective mappers and rendered access, ID and UserInfo previews');
    await page.goto(target.replace('/authorization', '/keys'));
    await page.getByRole('button', { name: 'Import', exact: true }).click();
    const pair = await generate([{ name: 'commonName', value: 'invoice-api' }], {
      algorithm: 'sha256',
      keySize: 2048,
    });
    await page.locator('input[type=file]').setInputFiles({
      name: 'client.pem',
      mimeType: 'application/x-pem-file',
      buffer: Buffer.from(pair.cert),
    });
    const imported = page.waitForResponse(
      (r) => r.url().includes('/certificates/') && r.request().method() === 'POST',
    );
    await page.getByRole('dialog').getByRole('button', { name: 'Import', exact: true }).click();
    assert.equal((await imported).status(), 200);
    const uploaded = await admin.clients.getKeyInfo({ id, attr: 'jwt.credential' });
    assert.equal(uploaded.certificate, new X509Certificate(pair.cert).raw.toString('base64'));
    console.log('Admin console imported a public client certificate');
    await page.goto(baseUrl + '/admin/master/console/#/master/realm-settings/keys');
    await page.getByText('RS256', { exact: true }).first().waitFor();
    await page.getByText('Providers', { exact: true }).click();
    await page.getByRole('button', { name: 'Add provider' }).click();
    await page.getByText('Realm key provider for rsa-generated', { exact: true }).last().click();
    await page.locator('input#name').fill('next-rsa');
    await page.locator('input[name="config.priority"]').fill('210');
    await page.locator('label[for="active"]').last().click();
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByText('next-rsa', { exact: true }).waitFor();
    const [staged] = await admin.components.find({ name: 'next-rsa' });
    const keyInfo = await admin.realms.getKeys({ realm: 'master' });
    const stagedKey = keyInfo.keys.find((k) => k.providerId === staged.id);
    assert.equal(stagedKey.status, 'PASSIVE');
    assert.equal(stagedKey.providerPriority, 210);
    assert.notEqual(stagedKey.kid, keyInfo.active.RS256);
    console.log('Admin console staged an RSA key while preserving the current signer');
    const [user] = await admin.users.find({ username: bootstrapAdmin.username, exact: true });
    await admin.organizations.addMember({ orgId: org.id, userId: user.id });
    const profile = await admin.users.getProfile();
    const both = ['admin', 'user'];
    await admin.users.updateProfile({
      ...profile,
      attributes: [
        ...profile.attributes,
        {
          name: 'office',
          displayName: 'Office',
          permissions: { view: both, edit: both },
          validations: { length: { max: 32 } },
        },
      ],
    });
    await page.goto(baseUrl + '/realms/master/account/');
    const firstName = page.getByRole('textbox', { name: 'First name' });
    await firstName.fill('Morgan');
    const office = page.getByRole('textbox', { name: 'Office' });
    await office.fill('Bremen');
    const saved = page.waitForResponse(
      (r) => r.request().method() === 'POST' && new URL(r.url()).pathname.includes('/account'),
    );
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    const result = await saved;
    assert.ok(result.ok());
    await firstName.waitFor();
    assert.equal(await firstName.inputValue(), 'Morgan');
    assert.equal(await office.inputValue(), 'Bremen');
    assert.deepEqual((await admin.users.findOne({ id: user.id })).attributes.office, ['Bremen']);
    await page.getByRole('link', { name: 'Organizations', exact: true }).click();
    await page.getByText('Bremen', { exact: true }).first().waitFor();
    const app = await admin.clients.findOne({ id });
    await admin.clients.update(
      { id },
      { ...app, consentRequired: true, name: 'Invoice App', alwaysDisplayInConsole: true },
    );
    const emailScope = (await admin.clients.listDefaultClientScopes({ id })).find((s) => s.name === 'email');
    const grant = await fetch(baseUrl + '/realms/master/account/applications/invoice-api/consent', {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + admin.accessToken,
        'content-type': 'application/json',
        accept: 'application/json',
      },
      body: JSON.stringify({ grantedScopes: [{ id: emailScope.id }] }),
    });
    assert.equal(grant.status, 200);
    const syncSecret = randomUUID();
    await admin.clients.create({
      clientId: 'sync',
      name: 'Photo Sync',
      secret: syncSecret,
      directAccessGrantsEnabled: true,
    });
    const syncToken = (fields) =>
      post(baseUrl + '/realms/master/protocol/openid-connect/token', {
        client_id: 'sync',
        client_secret: syncSecret,
        ...fields,
      });
    const offline = await syncToken({
      grant_type: 'password',
      ...bootstrapAdmin,
      scope: 'openid offline_access',
    });
    assert.equal(offline.status, 200);
    const { refresh_token } = await offline.json();
    await page.getByRole('link', { name: 'Applications', exact: true }).click();
    await page.locator('#toggle-invoice-api').waitFor();
    const applications = new URL(page.url()).hash;
    await page.reload();
    await page.locator('#toggle-invoice-api').click();
    assert.equal(new URL(page.url()).hash, applications);
    await page.getByText('Email address', { exact: true }).waitFor();
    await page
      .getByTestId('applications-list-item')
      .filter({ hasText: 'Invoice App' })
      .getByRole('button', { name: 'Remove access', exact: true })
      .click();
    const revoked = page.waitForResponse(
      (r) =>
        r.request().method() === 'DELETE' &&
        new URL(r.url()).pathname.endsWith('/applications/invoice-api/consent'),
    );
    await page.getByRole('dialog').getByRole('button', { name: 'Confirm' }).click();
    assert.equal((await revoked).status(), 204);
    await page.locator('#toggle-sync').click();
    const sync = page.getByTestId('applications-list-item').filter({ hasText: 'Photo Sync' });
    await sync
      .getByText(/Offline access/)
      .first()
      .waitFor();
    await sync.getByRole('button', { name: 'Remove access', exact: true }).click();
    const revokeOffline = page.waitForResponse(
      (r) =>
        r.request().method() === 'DELETE' && new URL(r.url()).pathname.endsWith('/applications/sync/consent'),
    );
    await page.getByRole('dialog').getByRole('button', { name: 'Confirm' }).click();
    assert.equal((await revokeOffline).status(), 204);
    assert.equal((await syncToken({ grant_type: 'refresh_token', refresh_token })).status, 400);
    assert.deepEqual(await admin.users.listConsents({ id: user.id }), []);
    console.log('Account console displayed and revoked application permissions');
    assert.deepEqual(errors, []);
    console.log(
      'Console sign-in, user and organization creation, membership, SSO and profile persistence passed',
    );
  } catch (error) {
    console.error(errors);
    throw error;
  }
} finally {
  await browser?.close();
  await server.close();
}
