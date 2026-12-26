import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup, realm, redirect_uri, success } from './session-fixture.mjs';
import { submit } from './forms.mjs';
import { policy, profile, adminCall } from './client-policy-contract.mjs';
import { uriRule } from './uri-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

async function configure(admin, rule, match = policy('All', ['Checks'])) {
  await admin.clientPolicies.createProfiles({ profiles: [profile('Checks', rule)] });
  await admin.clientPolicies.updatePolicy({ policies: [match] });
}

test('Enabling secure-session rechecks the authorization request on an open sign-in form', async (t) => {
  const { admin, password, issuer, sessions } = await setup(t);
  const auth = issuer + '/protocol/openid-connect/auth?';
  const start = (extra) =>
    fetch(
      auth +
        new URLSearchParams({
          client_id: 'one',
          redirect_uri,
          response_type: 'code',
          scope: 'openid',
          state: 'saved',
          ...extra,
        }),
      { redirect: 'manual' },
    );
  const page = await start({});
  assert.equal(page.status, 200);
  await configure(admin, 'secure-session');
  const login = (page) => submit(page, { username: 'alice', password });
  assert.equal((await login(page)).status, 400);
  assert.deepEqual(await sessions(), []);
  const ok = await login(await start({ nonce: 'sent' }));
  assert.equal(ok.status, 302);
  assert.ok(new URL(ok.headers.get('location')).searchParams.get('code'));
});

test('Refresh suppression matches the original optional scope and follows live policy changes', async (t) => {
  const { admin, grant, refresh } = await setup(t);
  const ordinary = await success(await grant('one'));
  const scoped = await success(await grant('two', 'openid address'));
  const match = policy('Address', ['Checks'], 'client-scopes', { type: 'Optional', scopes: ['address'] });
  await configure(admin, 'suppress-refresh-token-rotation', match);
  assert.ok((await success(await refresh('one', ordinary))).refresh_token);
  const response = await success(await refresh('two', scoped));
  assert.equal(response.refresh_expires_in, 0);
  assert.equal(response.refresh_token, undefined);
  await admin.clientPolicies.updatePolicy({ policies: [] });
  assert.ok((await success(await refresh('two', scoped))).refresh_token);
});

test('Registration validates complete URI values before storing a client or consuming an initial access token', async (t) => {
  const { admin, issuer } = await setup(t);
  await configure(admin, uriRule(['redirectUris'], ['https://app[.]example/finish']));
  const { token } = await admin.realms.createClientsInitialAccess({ realm }, { count: 1 });
  const register = (uri) =>
    registrationRequest('POST', issuer + '/clients-registrations/default', token, {
      clientId: 'mobile',
      redirectUris: [uri],
    });
  assert.equal((await register(redirect_uri + '/extra')).status, 403);
  assert.deepEqual(await admin.clients.find({ clientId: 'mobile' }), []);
  assert.equal((await register(redirect_uri)).status, 201);
});

test('Multiple URI rules intersect and an accepted edit keeps every submitted URI', async (t) => {
  const { admin, clients } = await setup(t);
  await admin.clientPolicies.createProfiles({
    profiles: [
      profile(
        'Checks',
        uriRule(['redirectUris'], ['https://app[.]example/.*']),
        uriRule(['redirectUris'], ['https://.*/finish']),
      ),
    ],
  });
  await admin.clientPolicies.updatePolicy({ policies: [policy('All', ['Checks'])] });
  const save = (redirectUris) =>
    adminCall(admin, realm, 'clients/' + clients.one, { clientId: 'one', redirectUris });
  for (const other of ['https://other.example/finish', 'https://app.example/start']) {
    assert.equal((await save([redirect_uri, other])).status, 400);
  }
  assert.deepEqual((await admin.clients.findOne({ id: clients.one })).redirectUris, [redirect_uri]);
  const both = [redirect_uri, 'https://app.example/path/finish'];
  assert.equal((await save(both)).status, 204);
  assert.deepEqual((await admin.clients.findOne({ id: clients.one })).redirectUris, both);
});

test('The global FAPI 1 profiles can be enabled with secure-session', async (t) => {
  const { admin } = await setup(t);
  for (const name of ['fapi-1-baseline', 'fapi-1-advanced']) {
    const policies = [policy(name, [name])];
    await admin.clientPolicies.updatePolicy({ policies });
    assert.deepEqual((await admin.clientPolicies.listPolicies()).policies, policies);
  }
});
