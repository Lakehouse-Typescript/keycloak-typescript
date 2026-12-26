import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { fixture, tenant } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';

const alias = 'campus',
  realm = 'destination',
  clientId = 'portal',
  redirect_uri = 'https://app.example.org/finish';
async function example(t) {
  const { admin, baseUrl } = await fixture(t);
  const issuer = baseUrl + '/realms/' + realm,
    source = baseUrl + '/realms/source';
  const upstream = await tenant(admin, 'source');
  const target = issuer + '/broker/' + alias + '/endpoint';
  await admin.clients.create({ clientId: 'test-broker', publicClient: true, redirectUris: [target] });
  const resident = await tenant(admin, realm);
  await admin.clients.create({ clientId, redirectUris: [redirect_uri] });
  const providers = admin.identityProviders;
  const provider = {
    alias,
    providerId: 'oidc',
    enabled: true,
    trustEmail: true,
    config: { clientId: 'test-broker', issuer: source },
  };
  await providers.create(provider);
  const start = (options = { kc_idp_hint: alias }) =>
    fetch(
      issuer +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({
          client_id: clientId,
          response_type: 'code',
          scope: 'openid email profile',
          state: 'application-state',
          redirect_uri,
          ...options,
        }),
      { redirect: 'manual' },
    );
  async function begin() {
    const first = await start();
    assert.equal(first.status, 302);
    const remote = new URL(first.headers.get('location'));
    assert.equal(remote.origin + remote.pathname, source + '/protocol/openid-connect/auth');
    assert.equal(remote.searchParams.get('code_challenge_method'), 'S256');
    assert.ok(remote.searchParams.get('nonce'));
    assert.equal(remote.searchParams.get('redirect_uri'), target);
    const state = remote.searchParams.get('state');
    assert.ok(state && state !== 'application-state');
    const result = await submit(await fetch(remote), { username: 'alice', password: upstream.password });
    assert.equal(result.status, 302);
    const url = result.headers.get('location');
    assert.ok(url.startsWith(target + '?'));
    const resume = (withBrowser = true) =>
      fetch(url, { redirect: 'manual', headers: withBrowser ? { cookie: cookie(first) } : {} });
    return { resume };
  }
  return { admin, realm, issuer, provider, providers, resident, start, begin };
}
test('provider authorization is bound to its browser, identity provider and one use', async (t) => {
  const { providers, provider, begin, admin, resident } = await example(t);
  const first = await begin();
  assert.equal((await first.resume(false)).status, 400);
  const cancelled = await begin();
  await providers.update({ alias }, { ...provider, enabled: false });
  assert.equal((await cancelled.resume()).status, 400);
  await providers.update({ alias }, provider);
  const active = await begin();
  const prompt = await active.resume();
  assert.equal(prompt.status, 200);
  assert.match(await prompt.clone().text(), /Link your existing account/);
  assert.equal((await active.resume()).status, 400);
  const invalid = await submit(prompt, { username: 'alice', password: randomUUID() });
  assert.match(await invalid.clone().text(), /role="alert"/);
  assert.deepEqual(await admin.users.listFederatedIdentities({ id: resident.id }), []);
  const result = await submit(invalid, { username: 'alice', password: resident.password });
  assert.equal(result.status, 302);
  assert.equal(new URL(result.headers.get('location')).searchParams.get('state'), 'application-state');
  assert.equal((await admin.users.listFederatedIdentities({ id: resident.id })).length, 1);
});
test('a provider remains hidden when unavailable, with account linking subject to approval', async (t) => {
  const { providers, provider, start, resident, admin } = await example(t);
  await providers.update({ alias }, { ...provider, hideOnLogin: true });
  assert.doesNotMatch(await (await start({})).text(), /social-campus/);
  assert.equal((await start()).status, 302);
  await providers.update({ alias }, { ...provider, linkOnly: true });
  assert.equal((await start()).status, 400);
  const prompt = await submit(await start({ kc_action: 'idp_link:' + alias }), {
    username: 'alice',
    password: resident.password,
  });
  assert.match(await prompt.clone().text(), /kc-continue/);
  const cancelled = await submit(prompt, { 'cancel-aia': 'true' });
  assert.equal(cancelled.status, 302);
  assert.equal(new URL(cancelled.headers.get('location')).searchParams.get('kc_action_status'), 'cancelled');
  assert.deepEqual(await admin.users.listFederatedIdentities({ id: resident.id }), []);
  await providers.update(
    { alias },
    { ...provider, config: { ...provider.config, issuer: 'https://login.example.org' } },
  );
  assert.equal((await start()).status, 400);
  assert.doesNotMatch(await (await start({})).text(), /social-campus/);
});
test('the application redirect must remain registered across the external sign-in round trip', async (t) => {
  const { admin, begin, resident } = await example(t);
  const { resume } = await begin();
  const [client] = await admin.clients.find({ clientId });
  await admin.clients.update(
    { id: client.id },
    { ...client, redirectUris: ['https://app.example.org/changed'] },
  );
  assert.equal((await resume()).status, 400);
  assert.deepEqual(await admin.users.listFederatedIdentities({ id: resident.id }), []);
});

function template(target, value) {
  return {
    name: 'Name ' + target,
    identityProviderAlias: alias,
    identityProviderMapper: 'oidc-username-idp-mapper',
    config: { target, template: value, syncMode: 'FORCE' },
  };
}

test('template changes invalidate sign-in and local confirmation before a link is saved', async (t) => {
  const { begin, providers, resident, admin } = await example(t);
  const pending = await begin();
  const data = template('LOCAL', '${ALIAS}.${CLAIM.preferred_username}');
  const { id } = await providers.createMapper({ alias, identityProviderMapper: data });
  assert.equal((await pending.resume()).status, 400);
  const prompt = await (await begin()).resume();
  assert.match(await prompt.clone().text(), /Link your existing account/);
  await providers.updateMapper(
    { alias, id },
    { ...data, id, config: { ...data.config, template: 'student-${CLAIM.sub}' } },
  );
  const result = await submit(prompt, { username: 'alice', password: resident.password });
  assert.equal(result.status, 400);
  assert.deepEqual(await admin.users.listFederatedIdentities({ id: resident.id }), []);
  assert.equal((await admin.users.findOne({ id: resident.id })).username, 'alice');
});

test('linked broker IDs stay stable across mapper administration, partial import and local renames', async (t) => {
  const { begin, providers, resident, admin } = await example(t);
  const data = template('BROKER_ID', 'school-${CLAIM.sub}');
  const { id } = await providers.createMapper({ alias, identityProviderMapper: data });
  await providers.createMapper({
    alias,
    identityProviderMapper: template('LOCAL', '${ALIAS}.${CLAIM.email | localpart}'),
  });
  await providers.createMapper({
    alias,
    identityProviderMapper: template('BROKER_USERNAME', 'id-${CLAIM.preferred_username | uppercase}'),
  });
  const prompt = await (await begin()).resume();
  const result = await submit(prompt, { username: 'alice', password: resident.password });
  assert.equal(result.status, 302);
  const [link] = await admin.users.listFederatedIdentities({ id: resident.id });
  assert.match(link.userId, /^school-[a-f0-9-]+$/);
  assert.equal(link.userName, 'id-alice');
  assert.equal((await admin.users.findOne({ id: resident.id })).username, 'campus.alice');
  const changed = template('BROKER_ID', 'other-${CLAIM.sub}');
  const rejected = (e) => e.response.status === 400;
  await assert.rejects(providers.updateMapper({ alias, id }, { ...changed, id }), rejected);
  await assert.rejects(providers.delMapper({ alias, id }), rejected);
  await assert.rejects(
    admin.realms.partialImport({
      realm,
      rep: { ifResourceExists: 'OVERWRITE', identityProviderMappers: [changed] },
    }),
    rejected,
  );
  await providers.updateMapper({ alias, id }, { ...data, id, name: 'Stable subject' });
  assert.equal((await (await begin()).resume()).status, 302);
  assert.deepEqual(await admin.users.listFederatedIdentities({ id: resident.id }), [link]);
});

test('missing username template input leaves the directory unchanged', async (t) => {
  const { begin, providers, resident, admin } = await example(t);
  await providers.createMapper({
    alias,
    identityProviderMapper: template('LOCAL', 'staff-${CLAIM.missing}'),
  });
  assert.equal((await (await begin()).resume()).status, 400);
  assert.deepEqual(await admin.users.listFederatedIdentities({ id: resident.id }), []);
});
