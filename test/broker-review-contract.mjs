import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { cookie, submit } from './forms.mjs';
import { fixture, tenant } from './fixture.mjs';

export async function reviewSetup(admin, redirect_uri, cleanup = []) {
  const sourceRealm = 'source-' + randomUUID(),
    realm = 'local-' + randomUUID(),
    alias = 'school';
  const source = admin.baseUrl + '/realms/' + sourceRealm,
    issuer = admin.baseUrl + '/realms/' + realm;
  const endpoint = issuer + '/broker/' + alias + '/endpoint';
  const first = await tenant(admin, sourceRealm);
  cleanup.push(sourceRealm);
  const people = { alice: first };
  for (const username of ['river', 'sky', 'lee']) {
    const password = randomUUID();
    const { id } = await admin.users.create({
      username,
      firstName: 'River',
      lastName: 'Lane',
      email: username + '@example.org',
      emailVerified: true,
      enabled: true,
      credentials: [{ type: 'password', value: password, temporary: false }],
    });
    people[username] = { password, id };
  }
  const secret = randomUUID();
  await admin.clients.create({ clientId: 'school-broker', secret, redirectUris: [endpoint] });
  await admin.realms.create({ realm, enabled: true });
  cleanup.push(realm);
  admin.setConfig({ realmName: realm });
  await admin.clients.create({ clientId: 'portal', redirectUris: [redirect_uri] });
  const api = admin.authenticationManagement;
  const flow = 'first broker login',
    custom = 'School onboarding',
    key = 'update.profile.on.first.login';
  const initial = await api.getExecutions({ flow });
  const description = await api.getConfigDescription({ providerId: 'idp-review-profile' });
  assert.deepEqual(description.properties.find((p) => p.name === key).options, ['on', 'missing', 'off']);
  assert.equal(initial[0].providerId, 'idp-review-profile');
  assert.equal((await api.getConfig({ id: initial[0].authenticationConfig })).config[key], 'missing');
  await api.copyFlow({ flow, newName: custom });
  const copy = await api.getExecutions({ flow: custom });
  assert.notEqual(copy[0].authenticationConfig, initial[0].authenticationConfig);
  assert.deepEqual(
    copy.map((s) => s.providerId),
    initial.map((s) => s.providerId),
  );
  const config = await api.getConfig({ id: copy[0].authenticationConfig });
  async function mode(value) {
    await api.updateConfig({ ...config, config: { [key]: value } });
    assert.equal((await api.getConfig({ id: config.id })).config[key], value);
  }
  const defaults = await admin.users.getProfile();
  const required = async (enabled) =>
    admin.users.updateProfile(
      enabled
        ? {
            ...defaults,
            attributes: [
              ...defaults.attributes,
              {
                name: 'office',
                displayName: 'Office',
                required: { roles: ['user'] },
                permissions: { view: ['user', 'admin'], edit: ['user', 'admin'] },
                validations: { pattern: { pattern: '[A-Z]{2}[0-9]{3}' } },
              },
            ],
          }
        : defaults,
    );
  const imported = await admin.identityProviders.importFromUrl({
    providerId: 'oidc',
    fromUrl: source + '/.well-known/openid-configuration',
  });
  const provider = {
    alias,
    providerId: 'oidc',
    enabled: true,
    trustEmail: true,
    firstBrokerLoginFlowAlias: custom,
    config: {
      ...imported,
      clientId: 'school-broker',
      clientSecret: secret,
      defaultScope: 'openid email profile',
      syncMode: 'IMPORT',
    },
  };
  await admin.identityProviders.create(provider);
  const start =
    issuer +
    '/protocol/openid-connect/auth?' +
    new URLSearchParams({
      client_id: 'portal',
      response_type: 'code',
      scope: 'openid email profile',
      state: 'school-state',
      redirect_uri,
      kc_idp_hint: alias,
    });
  const find = async (username) => (await admin.users.find({ username, exact: true }))[0];
  return { realm, source, issuer, admin, provider, alias, start, people, mode, required, find };
}

export async function reviewFixture(t) {
  const { admin } = await fixture(t);
  const context = await reviewSetup(admin, 'https://campus.example.org/finish');
  const begin = async (username = 'alice') => {
    const first = await fetch(context.start, { redirect: 'manual' });
    assert.equal(first.status, 302);
    const upstream = await fetch(first.headers.get('location'));
    const callback = await submit(upstream, { username, password: context.people[username].password });
    assert.equal(callback.status, 302);
    return fetch(callback.headers.get('location'), {
      headers: { cookie: cookie(first) },
      redirect: 'manual',
    });
  };
  return { ...context, begin };
}
