import { copyFile, readFile, writeFile } from 'node:fs/promises';
import { automatic, browserApp, browserProvider, certificateConfig } from './x509-browser-contract.mjs';
import { deviceClient, pendingDevice } from './device.mjs';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { HOTP } from 'otpauth';
import { masterAdmin, tenant } from './fixture.mjs';
import { submit } from './forms.mjs';
import { fingerprint, tlsRequest } from './mtls-fixture.mjs';
import { execution } from './post-broker-contract.mjs';
import { methodMapper } from './role-method-contract.mjs';

export async function certificateFlowChecks(base, bootstrap, certs, replica) {
  const admin = await masterAdmin(base, bootstrap.username, bootstrap.password);
  await browserCertificateChecks(admin, base, certs, replica);
  const realm = 'certificate-check-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const api = admin.authenticationManagement;
    const flow = 'Certificate with OTP';
    const { id } = await api.createFlow({
      alias: flow,
      providerId: 'basic-flow',
      topLevel: true,
      builtIn: false,
    });
    const provider = 'direct-grant-auth-x509-username';
    const step = await execution(admin, flow, provider);
    const client_id = 'terminal';
    const redirect_uri = 'https://app.example.org/return';
    const app = await admin.clients.create({
      clientId: client_id,
      publicClient: true,
      redirectUris: [redirect_uri],
      directAccessGrantsEnabled: true,
      protocolMappers: [methodMapper],
      attributes: { 'tls.client.certificate.bound.access.tokens': 'true' },
      authenticationFlowBindingOverrides: { direct_grant: id },
    });
    const root = base + '/realms/' + realm + '/protocol/openid-connect/';
    const grant = (identity, params = {}, headers = {}) =>
      tlsRequest(
        certs.ca,
        root + 'token',
        identity,
        { client_id, scope: 'openid', grant_type: 'password', ...params },
        headers,
      );
    assert.equal((await grant(certs.alice)).json().error_description, 'Configuration is missing.');
    const defaults = {
      'x509-cert-auth.mapping-source-selection': "Subject's Alternative Name E-mail",
      'x509-cert-auth.mapper-selection': 'Username or Email',
      'x509-cert-auth.casubjectdn': 'CN=Test CA,O=Example',
      'default.reference.value': 'x509',
      'default.reference.maxAge': '3600',
    };
    const ref = await api.createConfig({ id: step, alias: 'Certificate identity', config: defaults });
    const configure = (overrides) =>
      api.updateConfig({ id: ref.id, alias: 'Certificate identity', config: { ...defaults, ...overrides } });
    assert.equal((await grant(certs.multiple)).status, 401);
    const ordinary = await grant(certs.alice);
    assert.equal(ordinary.status, 200);
    assert.deepEqual(decodeJwt(ordinary.json().access_token).cnf, { 'x5t#S256': fingerprint(certs.alice) });
    const refresh = { grant_type: 'refresh_token', refresh_token: ordinary.json().refresh_token };
    assert.equal((await grant(certs.other, refresh)).status, 401);
    assert.equal((await grant(certs.alice, refresh)).status, 200);
    await admin.clients.update(app, {
      attributes: { 'tls.client.certificate.bound.access.tokens': 'false' },
    });
    assert.equal(
      (
        await grant(
          undefined,
          { username: 'alice', password: alice.password },
          { 'x-forwarded-client-cert': 'CN=Worker' },
        )
      ).status,
      401,
    );
    for (const feature of ['ocsp', 'crl']) {
      await configure({ ['x509-cert-auth.' + feature + '-checking-enabled']: 'true' });
      assert.equal((await grant(certs.alice)).status, 401);
    }
    await configure({
      'x509-cert-auth.crl-checking-enabled': 'true',
      'x509-cert-auth.crldp-checking-enabled': 'true',
    });
    assert.equal((await grant(certs.alice)).status, 401);
    const { file, origin, hits } = certs.status;
    const local = (path) =>
      configure({ 'x509-cert-auth.crl-checking-enabled': 'true', 'x509-cert-auth.crl-relative-path': path });
    await local('employee.pem');
    await copyFile(file('good.pem'), file('employee.pem'));
    assert.equal((await grant(certs.alice)).status, 200);
    await copyFile(file('revoked.pem'), file('employee.pem'));
    assert.equal((await grant(certs.alice)).status, 401);
    const altered = await readFile(file('good.crl'));
    altered[altered.length - 1] ^= 1;
    await writeFile(file('employee.pem'), altered);
    assert.equal((await grant(certs.alice)).status, 401);
    await copyFile(file('good.pem'), file('employee.pem'));
    for (const path of [
      file('good.pem'),
      'issuing.crl',
      origin + '/other.crl',
      origin + '/redirect',
      origin.replace('127.0.0.1', 'localhost') + '/good.crl',
    ]) {
      hits.length = 0;
      await local(path);
      assert.equal((await grant(certs.alice)).status, 401);
      assert.ok(!hits.includes('/good.crl'));
    }
    for (const service of certs.status.directories) {
      await local(service.path('good') + '?certificateRevocationList;binary?base');
      assert.equal((await grant(certs.alice)).status, 200);
      for (const path of [
        service.path('good') + '?cn',
        service.path('good') + '??sub',
        service.path('good').replace('127.0.0.1', 'localhost'),
      ]) {
        await local(path);
        assert.equal((await grant(certs.alice)).status, 401);
      }
    }
    const checkOCSP = (uri, extra = {}) =>
      configure({
        'x509-cert-auth.ocsp-checking-enabled': 'true',
        'x509-cert-auth.ocsp-responder-uri': uri,
        ...extra,
      });
    await checkOCSP(origin + '/repeat');
    assert.equal((await grant(certs.alice)).status, 200);
    assert.equal((await grant(certs.alice)).status, 401);
    await checkOCSP(origin + '/different');
    assert.equal((await grant(certs.alice)).status, 401);
    await checkOCSP(origin + '/pinned');
    assert.equal((await grant(certs.alice)).status, 401);
    hits.length = 0;
    await checkOCSP(origin.replace('127.0.0.1', 'localhost') + '/good', {
      'x509-cert-auth.ocsp-fail-open': 'true',
    });
    assert.equal((await grant(certs.alice)).status, 401);
    assert.deepEqual(hits, []);
    for (const pattern of ['[', '(Worker)(, OU=Services)', 'Worker']) {
      await configure({
        'x509-cert-auth.mapping-source-selection': 'Match SubjectDN using regular expression',
        'x509-cert-auth.regular-expression': pattern,
      });
      assert.equal((await grant(certs.client)).status, 401);
    }
    await assert.rejects(
      admin.clients.update(app, { authenticationFlowBindingOverrides: { browser: id } }),
      (e) => e.response?.status === 400,
    );
    await assert.rejects(api.addExecutionToFlow({ flow, provider }), (e) => e.response?.status === 400);
    await assert.rejects(
      api.addExecutionToFlow({ flow, provider: 'direct-grant-validate-username' }),
      (e) => e.response?.status === 400,
    );
    const profile = await admin.users.getProfile();
    await admin.users.updateProfile({ ...profile, unmanagedAttributePolicy: 'ADMIN_EDIT' });
    const mapping = {
      'x509-cert-auth.mapper-selection': 'Custom Attribute Mapper',
      'x509-cert-auth.mapper-selection.user-attribute-name': 'mailCert',
    };
    const attrs = { mailCert: ['alice@example.org'] };
    await admin.users.update(
      { id: alice.id },
      { ...(await admin.users.findOne({ id: alice.id })), attributes: attrs },
    );
    await configure(mapping);
    assert.equal((await grant(certs.alice)).status, 200);
    const duplicate = await admin.users.create({ username: 'dupe', enabled: true, attributes: attrs });
    assert.equal((await grant(certs.alice)).status, 400);
    await admin.users.del(duplicate);
    await admin.users.updateProfile({ ...profile, unmanagedAttributePolicy: 'ENABLED' });
    assert.equal((await grant(certs.alice)).status, 400);
    await configure({});
    await admin.realms.update(
      { realm },
      { otpPolicyType: 'hotp', otpPolicyInitialCounter: 7, otpPolicyLookAheadWindow: 1 },
    );
    await admin.users.update({ id: alice.id }, { requiredActions: ['CONFIGURE_TOTP'] });
    assert.equal((await grant(certs.alice)).json().error_description, 'Account is not fully set up');
    await admin.clients.create({ clientId: 'otp-enrollment', redirectUris: [redirect_uri] });
    const start = await fetch(
      root +
        'auth?' +
        new URLSearchParams({
          client_id: 'otp-enrollment',
          redirect_uri,
          scope: 'openid',
          response_type: 'code',
        }),
      { redirect: 'manual' },
    );
    const setup = await submit(start, { username: 'alice', password: alice.password });
    const secret = (await setup.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
    assert.ok(secret);
    const device = new HOTP({ secret, counter: 7 });
    assert.equal((await submit(setup, { otp: device.generate(), userLabel: 'Phone' })).status, 302);
    await execution(admin, flow, 'direct-grant-validate-otp', 'REQUIRED', {
      'default.reference.value': 'otp',
      'default.reference.maxAge': '3600',
    });
    assert.equal((await grant(certs.alice)).status, 400);
    const totp = device.generate();
    const success = await grant(certs.alice, { totp });
    assert.equal(success.status, 200);
    assert.deepEqual(decodeJwt(success.json().access_token).amr, ['x509', 'otp']);
    assert.equal((await grant(certs.alice, { totp })).status, 400);
    const copy = 'Copied certificate flow';
    await api.copyFlow({ flow, newName: copy });
    await admin.clients.update(app, { authenticationFlowBindingOverrides: { direct_grant: '' } });
    await admin.realms.update({ realm }, { directGrantFlow: copy });
    assert.equal((await grant(undefined, { username: 'alice', password: alice.password })).status, 401);
    assert.equal((await grant(certs.alice, { otp: device.generate() })).status, 200);
  } finally {
    await admin.realms.del({ realm });
  }
}

async function browserCertificateChecks(admin, base, certs, replica) {
  const realm = 'browser-proof-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const api = admin.authenticationManagement;
    const flow = 'Certificate only';
    const { id } = await api.createFlow({
      alias: flow,
      providerId: 'basic-flow',
      topLevel: true,
      builtIn: false,
    });
    const config = {
      ...certificateConfig,
      'x509-cert-auth.mapping-source-selection': "Subject's Common Name",
    };
    const step = await execution(admin, flow, browserProvider, 'REQUIRED', config);
    const ref = (await api.getExecutions({ flow })).find((s) => s.id === step).authenticationConfig;
    const configure = (changes = {}) =>
      api.updateConfig({ id: ref, alias: 'Browser certificate', config: { ...config, ...changes } });
    const worker = await admin.users.create({
      username: 'worker',
      email: 'worker@example.org',
      firstName: 'Worker',
      lastName: 'Example',
      enabled: true,
    });
    const { app, browser, redeem } = await browserApp(admin, base, realm, certs, id);
    const login = browser(certs.client);
    const confirm = { login: 'true' };
    const start = async () => {
      const page = await login.start();
      assert.equal(page.status, 200);
      assert.match(page.text(), /id="kc-x509-login-info"/);
      return page;
    };
    const refused = async (response) => assert.equal((await response).status, 400);
    const { file } = certs.status;
    await copyFile(file('good.pem'), file('employee.pem'));
    await configure({
      'x509-cert-auth.crl-checking-enabled': 'true',
      'x509-cert-auth.crl-relative-path': 'employee.pem',
    });
    const beforeRevocation = await start();
    await copyFile(file('revoked.pem'), file('employee.pem'));
    await refused(login.submit(beforeRevocation, confirm, certs.client, replica));
    await refused(login.start());
    await copyFile(file('good.pem'), file('employee.pem'));
    await redeem(await login.submit(await start(), confirm, certs.client, replica), worker, ['x509']);
    await configure();
    await refused(browser(certs.client).submit(await start(), confirm));
    await refused(login.submit(await start(), confirm, null));
    await refused(login.submit(await start(), confirm, certs.renewed));
    await refused(login.submit(await start(), { authenticationExecution: step }));
    await refused(login.submit(await start(), { username: 'alice', password: alice.password }));
    const prior = await start();
    await configure({ [automatic]: 'true' });
    await refused(login.submit(prior, confirm));
    await configure();
    const disabled = await start();
    await admin.users.update(worker, { enabled: false });
    await refused(login.submit(disabled, confirm));
    await admin.users.update(worker, { enabled: true });
    const changed = await start();
    await admin.clients.update(app, { authenticationFlowBindingOverrides: { browser: null } });
    await refused(login.submit(changed, confirm));
    await admin.clients.update(app, { authenticationFlowBindingOverrides: { browser: id } });
    const page = await start();
    await redeem(await login.submit(page, { ...confirm, username: 'alice' }), worker, ['x509']);
    await refused(login.submit(page, confirm));
    assert.ok(replica && replica !== base);
    await redeem(await login.submit(await start(), confirm, certs.client, replica), worker, ['x509']);
    const pendingConfirmation = await start();
    const results = await Promise.all(
      [base, replica].map((node) => login.submit(pendingConfirmation, confirm, certs.client, node)),
    );
    assert.deepEqual(results.map((r) => r.status).sort(), [302, 400]);
    await redeem(
      results.find((r) => r.status === 302),
      worker,
      ['x509'],
    );
    console.log('Two HTTPS servers accepted a shared certificate confirmation exactly once.');
    await admin.clients.update(app, { consentRequired: true });
    await configure({ [automatic]: 'true' });
    const silent = async () => {
      const r = await login.start({ prompt: 'none', scope: 'openid email' });
      assert.equal(r.status, 302);
      assert.equal(new URL(r.headers.location).searchParams.get('error'), 'interaction_required');
    };
    await silent();
    const grant = async () => {
      const page = await login.start({ scope: 'openid email' });
      assert.match(page.text(), /id="kc-oauth-grant"/);
      return page;
    };
    await refused(login.submit(await grant(), { accept: 'true' }, certs.renewed));
    const cancel = await login.submit(await grant(), { cancel: 'true' });
    assert.equal(new URL(cancel.headers.location).searchParams.get('error'), 'access_denied');
    await redeem(await login.submit(await grant(), { accept: 'true' }), worker, ['x509']);
    assert.deepEqual(await admin.users.getCredentials(worker), []);
    await admin.clients.update(app, { consentRequired: false });
    await admin.realms.update(
      { realm },
      { browserFlow: flow, otpPolicyType: 'hotp', otpPolicyInitialCounter: 7, otpPolicyLookAheadWindow: 1 },
    );
    const device = await deviceClient(admin, base + '/realms/' + realm);
    const pending = await pendingDevice(device);
    const approval = await login.request(pending.verification_uri_complete);
    assert.match(approval.text(), /name="decision"/);
    assert.equal((await login.submit(approval, { decision: 'approve' })).status, 200);
    await execution(admin, flow, 'auth-otp-form', 'REQUIRED', {
      'default.reference.value': 'otp',
      'default.reference.maxAge': '3600',
    });
    await silent();
    const setup = await login.start();
    const secret = setup.text().match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
    assert.ok(secret, 'Expected certificate-only OTP enrollment');
    const token = new HOTP({ secret, counter: 7 });
    await redeem(await login.submit(setup, { otp: token.generate(), userLabel: 'Phone' }), worker);
    const challenge = await login.start();
    assert.match(challenge.text(), /id="kc-otp-login-form"/);
    const code = token.generate();
    await refused(login.submit(challenge, { otp: code }, null));
    await redeem(await login.submit(await login.start(), { otp: code }), worker, ['x509', 'otp']);
    assert.deepEqual(
      (await admin.users.getCredentials(worker)).map((c) => c.type),
      ['otp'],
    );
    const both = browser(certs.alice);
    const stacked = 'Certificate and password';
    for (const [alias, provider] of [
      ['Certificate and Password Form', 'auth-password-form'],
      [stacked, 'auth-username-password-form'],
    ]) {
      const second = await api.createFlow({
        alias,
        providerId: 'basic-flow',
        topLevel: true,
        builtIn: false,
      });
      await execution(admin, alias, browserProvider, 'REQUIRED', {
        ...certificateConfig,
        [automatic]: 'true',
      });
      await execution(admin, alias, provider, 'REQUIRED', {
        'default.reference.value': 'pwd',
        'default.reference.maxAge': '3600',
      });
      await admin.clients.update(app, { authenticationFlowBindingOverrides: { browser: second.id } });
      const password = await both.start();
      assert.match(password.text(), /id="kc-attempted-username">alice/);
      assert.doesNotMatch(password.text(), /name="username"/);
      const retry = await both.submit(password, { password: 'invalid' });
      assert.equal(retry.status, 200);
      await redeem(await both.submit(retry, { username: 'worker', password: alice.password }), alice, [
        'x509',
        'pwd',
      ]);
    }
    await execution(admin, stacked, 'auth-otp-form');
    const enroll = await both.submit(await both.start(), { password: alice.password });
    const seed = enroll.text().match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
    assert.ok(seed);
    await admin.users.resetPassword({
      id: alice.id,
      credential: { type: 'password', value: randomUUID(), temporary: false },
    });
    await refused(
      both.submit(enroll, { otp: new HOTP({ secret: seed, counter: 7 }).generate(), userLabel: 'Phone' }),
    );
  } finally {
    await admin.realms.del({ realm });
  }
}
