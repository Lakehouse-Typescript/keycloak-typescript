import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { fixture, post, tenant } from './fixture.mjs';

test('organization groups and memberships stay within their own organization and realm', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { id: userId } = await tenant(admin);
  await admin.realms.update({ realm: 'teams' }, { organizationsEnabled: true });
  const { id: north } = await admin.organizations.create({
    name: 'north',
    domains: [{ name: 'north.example.org' }],
  });
  const { id: south } = await admin.organizations.create({
    name: 'south',
    domains: [{ name: 'south.example.org' }],
  });
  const { id: groupId } = await admin.organizations.groups(north).create({ name: 'staff' });
  await admin.organizations.groups(south).create({ name: 'staff' });
  await admin.organizations.addMember({ orgId: north, userId });
  await admin.organizations.groups(north).addMemberToOrgGroup({ groupId, userId });
  assert.equal(await admin.organizations.groups(south).findOne({ id: groupId }), null);
  assert.equal(await admin.groups.findOne({ id: groupId }), null);
  const headers = { authorization: 'Bearer ' + admin.accessToken, 'content-type': 'application/json' };
  const url = baseUrl + '/admin/realms/teams/organizations/';
  const collision = await fetch(url + south, {
    method: 'PUT',
    headers,
    body: JSON.stringify({ name: 'changed', alias: 'south', domains: [{ name: 'north.example.org' }] }),
  });
  assert.equal(collision.status, 400);
  const unchanged = await admin.organizations.findOne({ id: south });
  assert.equal(unchanged.name, 'south');
  assert.equal(unchanged.domains[0].name, 'south.example.org');
  await admin.organizations.delMember({ orgId: north, userId });
  await admin.organizations.addMember({ orgId: north, userId });
  assert.deepEqual(await admin.organizations.groups(north).listMembers({ id: groupId }), []);
  await admin.realms.create({ realm: 'branch', enabled: true, organizationsEnabled: true });
  admin.setConfig({ realmName: 'branch' });
  assert.equal(await admin.organizations.findOne({ id: north }), null);
  const { id: branch } = await admin.organizations.create({
    name: 'north',
    domains: [{ name: 'north.example.org' }],
  });
  assert.notEqual(branch, north);
  assert.equal(
    (
      await fetch(baseUrl + '/admin/realms/branch/organizations/' + branch + '/members', {
        headers,
        method: 'POST',
        body: JSON.stringify(userId),
      })
    ).status,
    404,
  );
});
test('organization memberships, admin history and localized messages survive restarts', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'identity-restart-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'realm.sqlite') };
  const first = await fixture(null, { storage });
  let secret, orgId, userId;
  try {
    const { admin } = first;
    ({ password: secret, id: userId } = await tenant(admin));
    await admin.realms.update(
      { realm: 'teams' },
      {
        organizationsEnabled: true,
        internationalizationEnabled: true,
        defaultLocale: 'en',
        supportedLocales: ['de', 'en'],
        adminEventsEnabled: true,
      },
    );
    await admin.realms.addLocalization(
      { realm: 'teams', selectedLocale: 'de', key: 'doLogIn' },
      'Anmelden & fortfahren',
    );
    ({ id: orgId } = await admin.organizations.create({ name: 'sales' }));
    await admin.organizations.addMember({ orgId, userId });
    await admin.clients.create({
      clientId: 'web',
      directAccessGrantsEnabled: true,
      publicClient: true,
      redirectUris: ['https://app.example/callback'],
    });
  } finally {
    await first.server.close();
  }
  const { admin, baseUrl } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  admin.setConfig({ realmName: 'teams' });
  assert.equal((await admin.organizations.getMember({ orgId, userId })).id, userId);
  assert.ok(
    (await admin.realms.findAdminEvents({ realm: 'teams' })).some((e) => e.resourceType === 'CLIENT'),
  );
  const issuer = baseUrl + '/realms/teams',
    endpoint = issuer + '/protocol/openid-connect/';
  const auth = new URL(endpoint + 'auth');
  auth.search = new URLSearchParams({
    client_id: 'web',
    redirect_uri: 'https://app.example/callback',
    response_type: 'code',
    scope: 'openid',
    code_challenge: 'x'.repeat(43),
    code_challenge_method: 'S256',
  });
  const page = await fetch(auth, { headers: { 'accept-language': 'de-AT,de;q=0.8,en;q=0.5' } });
  const html = await page.text();
  assert.ok(html.includes('lang="de"'));
  assert.ok(html.includes('Anmelden &amp; fortfahren'));
  const login = await post(endpoint + 'token', {
    client_id: 'web',
    username: 'alice',
    grant_type: 'password',
    password: secret,
    scope: 'openid organization:sales',
  });
  assert.equal(login.status, 200);
  const tokens = await login.json();
  const keys = createRemoteJWKSet(new URL(endpoint + 'certs'));
  assert.deepEqual((await jwtVerify(tokens.access_token, keys, { issuer })).payload.organization, ['sales']);
  await admin.organizations.delMember({ orgId, userId });
  const refresh = await post(endpoint + 'token', {
    client_id: 'web',
    grant_type: 'refresh_token',
    refresh_token: tokens.refresh_token,
  });
  assert.equal(refresh.status, 200);
  assert.equal(
    (await jwtVerify((await refresh.json()).access_token, keys, { issuer })).payload.organization,
    undefined,
  );
});
test('event history follows realm-specific retention, filters and detail settings', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { password } = await tenant(admin);
  const realm = 'teams';
  await admin.realms.updateConfigEvents(
    { realm },
    {
      eventsEnabled: true,
      eventsExpiration: 1,
      enabledEventTypes: ['LOGIN'],
      adminEventsEnabled: true,
      adminEventsDetailsEnabled: false,
    },
  );
  await admin.users.create({ username: 'new-user', email: 'new-user@example.org' });
  const records = await admin.realms.findAdminEvents({ realm });
  assert.ok(records.length);
  assert.ok(records.every((e) => e.representation === undefined));
  const endpoint = baseUrl + '/realms/teams/protocol/openid-connect/token';
  const login = await post(endpoint, {
    username: 'alice',
    password,
    grant_type: 'password',
    client_id: 'admin-cli',
  });
  const { refresh_token } = await login.json();
  assert.equal(
    (await post(endpoint, { grant_type: 'refresh_token', client_id: 'admin-cli', refresh_token })).status,
    200,
  );
  assert.deepEqual(
    (await admin.realms.findEvents({ realm })).map((e) => e.type),
    ['LOGIN'],
  );
  assert.deepEqual(await admin.realms.findEvents({ realm: 'master' }), []);
  await delay(1050);
  assert.deepEqual(await admin.realms.findEvents({ realm }), []);
});
