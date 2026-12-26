import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fixture, post, tenant } from './fixture.mjs';
import {
  adminCall,
  confidential,
  rotating,
  profile,
  policy,
  auto,
  simultaneousRotations,
} from './client-policy-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';

const realm = 'applications';
const settings = {
  realm,
  enabled: true,
  clientProfiles: { profiles: [rotating] },
  clientPolicies: { policies: [confidential] },
};
const endpoint = (base) => base + '/realms/' + realm + '/protocol/openid-connect/token';
const rotated = (id) => 'clients/' + id + '/client-secret/rotated';

test('Concurrent rotations serialize and retain a single previous secret', async (t) => {
  const { baseUrl, bootstrapAdmin } = await fixture(t);
  await simultaneousRotations(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password);
});

test('Client policy and expiration state survive restart, are redacted in exports and expire independently', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'policy-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'identity.db') };
  const first = await fixture(null, { storage });
  let ref, original, current;
  try {
    const { admin } = first;
    await admin.realms.create({ ...settings, adminEventsEnabled: true, adminEventsDetailsEnabled: true });
    admin.setConfig({ realmName: realm });
    ref = await admin.clients.create({ clientId: 'worker', serviceAccountsEnabled: true });
    original = (await admin.clients.getClientSecret(ref)).value;
    current = (await admin.clients.generateNewClientSecret(ref)).value;
    const docs = JSON.stringify([
      await admin.clients.findOne(ref),
      await admin.clients.find(),
      await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true }),
      await adminCall(admin, realm, 'admin-events'),
    ]);
    assert.ok(!docs.includes(original) && !docs.includes(current));
  } finally {
    await first.server.close();
  }
  const { admin, baseUrl } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  admin.setConfig({ realmName: realm });
  assert.ok((await adminCall(admin, realm, rotated(ref.id))).data.value === original);
  const attrs = (await admin.clients.findOne(ref)).attributes;
  const expires = Number(attrs['client.secret.expiration.time']);
  const previousExpires = Number(attrs['client.secret.rotated.expiration.time']);
  assert.ok(expires > previousExpires);
  const issue = (client_secret) =>
    post(endpoint(baseUrl), { client_id: 'worker', client_secret, grant_type: 'client_credentials' });
  const time = t.mock.method(Date, 'now', () => previousExpires * 1000);
  try {
    assert.equal((await issue(original)).status, 401);
    assert.equal((await issue(current)).status, 200);
    time.mock.mockImplementation(() => expires * 1000);
    assert.equal((await issue(current)).status, 401);
  } finally {
    time.mock.restore();
  }
  await admin.clients.invalidateSecret(ref);
  assert.equal((await adminCall(admin, realm, rotated(ref.id))).status, 404);
  await admin.clients.update(ref, {
    attributes: { 'client.secret.expiration.time': '0', 'client.secret.rotated': 'untrusted' },
  });
  const updated = await admin.clients.findOne(ref);
  assert.equal(Number(updated.attributes['client.secret.expiration.time']), expires);
  assert.equal(updated.attributes['client.secret.rotated'], undefined);
});

test('A rotation policy keeps X.509 credentials private and both generations require a certificate', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  await admin.realms.create({ ...settings, adminEventsEnabled: true, adminEventsDetailsEnabled: true });
  admin.setConfig({ realmName: realm });
  const ref = await admin.clients.create({
    clientId: 'worker',
    clientAuthenticatorType: 'client-x509',
    serviceAccountsEnabled: true,
    attributes: { 'x509.subjectdn': 'CN=Worker', 'x509.casubjectdn': 'CN=Example' },
  });
  const previous = (await admin.clients.getClientSecret(ref)).value;
  const active = (await admin.clients.generateNewClientSecret(ref)).value;
  assert.ok(active && previous && active !== previous);
  assert.ok((await adminCall(admin, realm, rotated(ref.id))).data.value === previous);
  const docs = JSON.stringify([
    await admin.clients.findOne(ref),
    await admin.clients.find(),
    await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true }),
    await adminCall(admin, realm, 'admin-events'),
  ]);
  for (const value of [previous, active]) {
    assert.ok(!docs.includes(value));
    const form = { grant_type: 'client_credentials', client_id: 'worker' };
    assert.equal((await post(endpoint(baseUrl), { ...form, client_secret: value })).status, 401);
    const authorization = 'Basic ' + Buffer.from('worker:' + value).toString('base64');
    assert.equal((await post(endpoint(baseUrl), form, { authorization })).status, 401);
  }
  await admin.clients.invalidateSecret(ref);
  assert.equal((await adminCall(admin, realm, rotated(ref.id))).status, 404);
  assert.ok((await admin.clients.getClientSecret(ref)).value === active);
});

test('Dynamic registration rotates inside the renewal window and can preserve a management token by policy', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const extra = profile('Management', 'registration-access-token-rotation-disabled');
  const keep = policy('Keep management', [extra.name], 'client-updater-context', {
    'update-client-source': ['ByRegistrationAccessToken'],
  });
  await admin.realms.create({
    ...settings,
    clientProfiles: { profiles: [rotating, extra] },
    clientPolicies: { policies: [confidential, keep] },
  });
  const grant = await admin.realms.createClientsInitialAccess({ realm }, { count: 1 });
  const url = baseUrl + '/realms/' + realm + '/clients-registrations/openid-connect';
  const input = { grant_types: ['client_credentials'], response_types: [] };
  const res = await registrationRequest('POST', url, grant.token, input);
  assert.equal(res.status, 201);
  const {
    client_id,
    client_secret,
    client_secret_expires_at,
    registration_client_uri,
    registration_access_token,
  } = res.data;
  const edit = () =>
    registrationRequest('PUT', registration_client_uri, registration_access_token, {
      ...input,
      client_id,
      client_name: 'Updated',
    });
  const saved = await edit();
  assert.equal(saved.status, 200);
  assert.ok(
    saved.data.client_secret === client_secret &&
      saved.data.registration_access_token === registration_access_token,
  );
  const time = t.mock.method(Date, 'now', () => (client_secret_expires_at - 50) * 1000);
  try {
    const changed = await edit();
    assert.equal(changed.status, 200);
    assert.ok(changed.data.client_secret && changed.data.client_secret !== client_secret);
    assert.ok(changed.data.registration_access_token === registration_access_token);
    assert.ok(changed.data.client_secret_expires_at > client_secret_expires_at);
  } finally {
    time.mock.restore();
  }
});

test('Invalid alias conditions and profile changes fail atomically on import and update', async (t) => {
  const { admin } = await fixture(t);
  const rule = policy('Strong authentication', ['Proof'], 'identity-provider-alias', {
    identity_provider_aliases: ['partner'],
  });
  const draftProfile = profile('Proof', 'secure-ciba-session');
  const malformed = policy('Strong authentication', ['Proof'], 'identity-provider-alias', {
    identity_provider_aliases: [42],
  });
  const draft = { clientProfiles: { profiles: [draftProfile] }, clientPolicies: { policies: [malformed] } };
  await assert.rejects(
    admin.realms.create({ realm, enabled: true, ...draft }),
    (e) => e.response.status === 400,
  );
  assert.equal(await admin.realms.findOne({ realm }), null);
  await admin.realms.create({
    realm,
    enabled: true,
    ...draft,
    clientPolicies: { policies: [{ ...rule, enabled: false }] },
  });
  const put = (type, list) => adminCall(admin, realm, 'client-policies/' + type, { [type]: list });
  assert.equal((await put('policies', [malformed])).status, 400);
  assert.equal((await put('policies', [rule])).status, 204);
  const valid = profile('Proof', auto('pkce-enforcer'));
  assert.equal((await put('profiles', [valid])).status, 204);
  assert.equal((await put('policies', [policy('Strong authentication', ['Proof'])])).status, 204);
  assert.equal((await put('profiles', [profile('Proof', 'unknown-executor')])).status, 400);
  assert.equal((await put('profiles', [])).status, 400);
  assert.deepEqual((await admin.realms.findOne({ realm })).clientProfiles.profiles, [valid]);
});

test('Role checks distinguish policy editors, readers and client secret managers', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { id, password } = await tenant(admin, realm);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const app = await admin.clients.create({ clientId: 'server' });
  const cert = await admin.clients.create({ clientId: 'cert', clientAuthenticatorType: 'client-x509' });
  for (const [roleName, read, edit, credential] of [
    ['view-realm', 200, 403, 403],
    ['manage-realm', 200, 204, 403],
    ['view-clients', 403, 403, 403],
    ['manage-clients', 403, 403, 200],
  ]) {
    const role = await admin.clients.findRole({ id: management.id, roleName });
    const link = { id, clientUniqueId: management.id, roles: [role] };
    await admin.users.addClientRoleMappings(link);
    const grant = await post(endpoint(baseUrl), {
      client_id: 'admin-cli',
      username: 'alice',
      password,
      grant_type: 'password',
    });
    const token = (await grant.json()).access_token;
    const actor = { baseUrl, getAccessToken: () => token };
    const path = 'client-policies/profiles';
    assert.equal((await adminCall(actor, realm, path)).status, read);
    assert.equal((await adminCall(actor, realm, path, { profiles: [rotating] })).status, edit);
    assert.equal((await adminCall(actor, realm, 'clients/' + app.id + '/client-secret')).status, credential);
    const secretPath = 'clients/' + cert.id + '/client-secret';
    assert.equal((await adminCall(actor, realm, secretPath)).status, credential);
    assert.equal((await adminCall(actor, realm, secretPath, undefined, 'POST')).status, credential);
    assert.equal(
      (await adminCall(actor, realm, rotated(app.id), undefined, 'DELETE')).status,
      credential === 200 ? 204 : 403,
    );
    await admin.users.delClientRoleMappings(link);
    assert.equal((await adminCall(actor, realm, path)).status, 403);
  }
});

test('Existing clients pick up conditional browser and grant policies, new clients require HTTPS redirects', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { password } = await tenant(admin, realm);
  const redirect_uri = 'https://app.example.org/cb';
  const ref = await admin.clients.create({
    clientId: 'app',
    redirectUris: [redirect_uri],
    directAccessGrantsEnabled: true,
  });
  const client_secret = (await admin.clients.getClientSecret(ref)).value;
  const auth =
    baseUrl +
    '/realms/' +
    realm +
    '/protocol/openid-connect/auth?' +
    new URLSearchParams({ client_id: 'app', redirect_uri, response_type: 'code', scope: 'openid' });
  const direct = () =>
    post(endpoint(baseUrl), {
      client_id: 'app',
      client_secret,
      username: 'alice',
      password,
      grant_type: 'password',
    });
  assert.equal((await direct()).status, 200);
  const strict = profile(
    'Strict',
    auto('pkce-enforcer'),
    auto('reject-ropc-grant'),
    'secure-redirect-uris-enforcer',
  );
  await admin.realms.update(
    { realm },
    {
      clientProfiles: { profiles: [strict] },
      clientPolicies: {
        policies: [
          policy('Web', ['Strict'], 'client-access-type', { type: ['public'], 'is-negative-logic': true }),
        ],
      },
    },
  );
  const denied = await direct();
  assert.equal(denied.status, 400);
  assert.equal((await denied.json()).error, 'invalid_grant');
  const login = await fetch(auth, { redirect: 'manual' });
  assert.equal(new URL(login.headers.get('location')).searchParams.get('error'), 'invalid_request');
  await assert.rejects(
    admin.clients.create({ clientId: 'plain', redirectUris: ['http://app.example.org/cb'] }),
    (e) => e.response.status === 400,
  );
  assert.equal((await admin.clients.find({ clientId: 'plain' })).length, 0);
  const allowed = await admin.clients.create({ clientId: 'secure', redirectUris: [redirect_uri] });
  assert.equal((await admin.clients.findOne(allowed)).attributes['pkce.code.challenge.method'], 'S256');
});

test('Realm transfer preserves the allowed client authentication method and assigns fresh credentials', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  await admin.realms.create(settings);
  admin.setConfig({ realmName: realm });
  const key = 'client.secret.authentication.allowed.method';
  const ref = await admin.clients.create({
    clientId: 'service',
    serviceAccountsEnabled: true,
    attributes: { [key]: 'client_secret_post' },
  });
  const first = (await admin.clients.getClientSecret(ref)).value;
  const active = (await admin.clients.generateNewClientSecret(ref)).value;
  const snapshot = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: false });
  const app = snapshot.clients.find((c) => c.clientId === 'service');
  assert.equal(app.attributes[key], 'client_secret_post');
  assert.equal(app.secret, '**********');
  const copy = 'restore';
  await admin.realms.create({
    realm: copy,
    enabled: true,
    clientPolicies: snapshot.clientPolicies,
    clientProfiles: snapshot.clientProfiles,
    clients: [app],
  });
  admin.setConfig({ realmName: copy });
  const [restored] = await admin.clients.find({ clientId: 'service' });
  assert.equal(restored.attributes[key], 'client_secret_post');
  assert.ok(Number(restored.attributes['client.secret.expiration.time']) > 0);
  assert.equal(restored.attributes['client.secret.rotated.expiration.time'], undefined);
  const secret = (await admin.clients.getClientSecret({ id: restored.id })).value;
  assert.ok(secret !== first && secret !== active);
  const tokenUrl = baseUrl + '/realms/' + copy + '/protocol/openid-connect/token';
  const body = { grant_type: 'client_credentials', client_id: 'service' };
  assert.equal((await post(tokenUrl, { ...body, client_secret: secret })).status, 200);
  assert.equal(
    (
      await post(tokenUrl, body, {
        authorization: 'Basic ' + Buffer.from('service:' + secret).toString('base64'),
      })
    ).status,
    401,
  );
});
