import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post } from './fixture.mjs';

export const rotation = {
  'expiration-period': 600,
  'rotated-expiration-period': 120,
  'remaining-rotation-period': 60,
};
export function profile(name, ...executors) {
  return {
    name,
    executors: executors.map((item) =>
      typeof item === 'string' ? { executor: item, configuration: {} } : item,
    ),
  };
}
export function policy(name, profiles, condition = 'any-client', configuration = {}) {
  return { name, enabled: true, conditions: [{ condition, configuration }], profiles };
}
export const auto = (executor) => ({ executor, configuration: { 'auto-configure': true } });
export const rotating = profile('Periodic rotation', {
  executor: 'secret-rotation',
  configuration: rotation,
});
export const confidential = policy('Service credentials', [rotating.name], 'client-access-type', {
  type: ['confidential'],
});
export async function adminCall(admin, realm, path, body, method = body === undefined ? 'GET' : 'PUT') {
  const response = await fetch(admin.baseUrl + '/admin/realms/' + realm + '/' + path, {
    method,
    headers: {
      authorization: 'Bearer ' + (await admin.getAccessToken()),
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, data: text ? JSON.parse(text) : {} };
}
export async function clientPolicyContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'clients-' + randomUUID();
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  try {
    const request = (path, body) => adminCall(admin, realm, 'client-policies/' + path, body);
    const put = async (type, list, status = 204) =>
      assert.equal((await request(type, { [type]: list })).status, status);
    const get = async (type, global = false) => {
      const r = await request(type + (global ? '?include-global-' + type + '=true' : ''));
      assert.equal(r.status, 200);
      return r.data;
    };
    assert.deepEqual(await get('profiles'), { profiles: [] });
    assert.deepEqual(await get('policies'), { policies: [] });
    const catalog = await get('profiles', true);
    assert.ok(
      catalog.globalProfiles
        .find((p) => p.name === 'oauth-2-1-for-public-client')
        .executors.some((e) => e.executor === 'pkce-enforcer'),
    );
    assert.deepEqual((await get('policies', true)).globalPolicies, []);
    const web = profile(
      'Web applications',
      ...['pkce-enforcer', 'reject-ropc-grant', 'consent-required', 'full-scope-disabled'].map(auto),
    );
    const profiles = [rotating, web, profile('Deny', 'reject-request')];
    await admin.clientPolicies.createProfiles({ profiles });
    assert.deepEqual((await admin.clientPolicies.listProfiles()).profiles, profiles);
    await put('profiles', [web, web], 400);
    await put('profiles', [profile('Broken', 'not-an-executor')], 400);
    await put('profiles', [profile('Unbounded', 'secret-rotation')], 400);
    await put('profiles', [profile('fapi-1-baseline')], 400);
    assert.deepEqual((await get('profiles')).profiles, profiles);
    const rules = [
      confidential,
      policy('Interactive', [web.name], 'client-access-type', { type: ['public'] }),
    ];
    await admin.clientPolicies.updatePolicy({ policies: rules });
    assert.deepEqual((await admin.clientPolicies.listPolicies()).policies, rules);
    await put('policies', [policy('Mistyped', ['missing'])], 400);
    await put('policies', [policy('Unknown condition', [web.name], 'unknown')], 400);
    await put('policies', [confidential, confidential], 400);
    assert.deepEqual((await get('policies')).policies, rules);
    const browser = await admin.clients.create({
      clientId: 'public-web',
      publicClient: true,
      directAccessGrantsEnabled: true,
      fullScopeAllowed: true,
      consentRequired: false,
      redirectUris: ['https://portal.example.org/callback'],
    });
    const configured = await admin.clients.findOne(browser);
    assert.equal(configured.attributes['pkce.code.challenge.method'], 'S256');
    assert.equal(configured.consentRequired, true);
    assert.equal(configured.fullScopeAllowed, false);
    assert.equal(configured.directAccessGrantsEnabled, false);
    assert.equal(configured.attributes['client.secret.expiration.time'], undefined);
    const clientId = 'worker';
    const started = Math.floor(Date.now() / 1000);
    const ref = await admin.clients.create({ clientId, serviceAccountsEnabled: true, publicClient: false });
    const finished = Math.floor(Date.now() / 1000);
    const endpoint = baseUrl + '/realms/' + realm + '/protocol/openid-connect/token';
    const grant = (secret) =>
      post(endpoint, { grant_type: 'client_credentials', client_id: clientId, client_secret: secret });
    const secret = async () => (await admin.clients.getClientSecret(ref)).value;
    const previous = () => adminCall(admin, realm, 'clients/' + ref.id + '/client-secret/rotated');
    const before = await secret();
    assert.ok(before);
    assert.equal((await previous()).status, 404);
    const attrs = (await admin.clients.findOne(ref)).attributes;
    const lifetime =
      Number(attrs['client.secret.expiration.time']) - Number(attrs['client.secret.creation.time']);
    const period = rotation['expiration-period'];
    // Java 26.8.4 reads the clock once for creation and again in updatedSecretExpiration.
    const reference = process.env.REFERENCE_URL && new URL(process.env.REFERENCE_URL).origin === baseUrl;
    if (reference && finished > started)
      assert.ok(lifetime === period || lifetime === period + 1, 'Unexpected lifetime ' + lifetime);
    else assert.equal(lifetime, period);
    assert.equal((await grant(before)).status, 200);
    await admin.clients.update(ref, { name: 'Reports worker' });
    assert.ok((await secret()) === before);
    const next = (await admin.clients.generateNewClientSecret(ref)).value;
    assert.ok(next && next !== before);
    const saved = await previous();
    assert.equal(saved.status, 200);
    assert.equal(saved.data.type, 'secret');
    assert.ok(saved.data.value === before);
    assert.equal((await grant(before)).status, 200);
    assert.equal((await grant(next)).status, 200);
    await admin.clients.invalidateSecret(ref);
    assert.equal((await previous()).status, 404);
    assert.equal((await grant(before)).status, 401);
    assert.equal((await grant(next)).status, 200);
    const blocking = policy('Block service grants', ['Deny'], 'grant-type', {
      grant_types: ['client_credentials'],
    });
    await put('policies', [...rules, blocking]);
    const denied = await grant(next);
    assert.equal(denied.status, 400);
    assert.equal((await denied.json()).error, 'invalid_request');
    await put('policies', rules);
    assert.equal((await grant(next)).status, 200);
    for (const snapshot of [
      await admin.realms.findOne({ realm }),
      await admin.realms.export({ realm, exportGroupsAndRoles: false, exportClients: false }),
    ]) {
      assert.deepEqual(snapshot.clientProfiles.profiles, profiles);
      assert.deepEqual(snapshot.clientPolicies.policies, rules);
    }
    return 'Client policy catalogs, rule validation, browser settings, secret rotation and grant enforcement passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function simultaneousRotations(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'secrets-' + randomUUID();
  await admin.realms.create({
    realm,
    enabled: true,
    clientProfiles: { profiles: [rotating] },
    clientPolicies: { policies: [confidential] },
  });
  admin.setConfig({ realmName: realm });
  try {
    const ref = await admin.clients.create({ clientId: 'worker', serviceAccountsEnabled: true });
    for (let iteration = 0; iteration < 4; iteration++) {
      const initial = (await admin.clients.getClientSecret(ref)).value;
      const changes = await Promise.all([
        admin.clients.generateNewClientSecret(ref),
        admin.clients.generateNewClientSecret(ref),
      ]);
      const current = (await admin.clients.getClientSecret(ref)).value;
      const previous = (await adminCall(admin, realm, 'clients/' + ref.id + '/client-secret/rotated')).data
        .value;
      assert.ok(current && previous && current !== previous);
      assert.ok(changes.some((s) => s.value === current) && changes.some((s) => s.value === previous));
      assert.ok(initial !== current && initial !== previous);
      const login = (client_secret) =>
        post(baseUrl + '/realms/' + realm + '/protocol/openid-connect/token', {
          client_id: 'worker',
          client_secret,
          grant_type: 'client_credentials',
        });
      assert.equal((await login(initial)).status, 401);
      assert.equal((await login(previous)).status, 200);
      assert.equal((await login(current)).status, 200);
    }
    return 'Concurrent regeneration preserved only the immediately preceding client secret';
  } finally {
    await admin.realms.del({ realm });
  }
}
