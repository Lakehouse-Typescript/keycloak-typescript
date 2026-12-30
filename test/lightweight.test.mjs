import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeJwt } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';
import { light, allowInfo, supportJwt, fixedClaim } from './lightweight-contract.mjs';
import { audienceMapper } from './exchange.mjs';
import { grantTokenId, tokenGrant } from '../dist/oidc/token-context.js';

async function setup(t, options = {}, attributes = {}, mappers = []) {
  const app = await fixture(t, options),
    { admin, baseUrl } = app;
  const alice = await tenant(admin),
    root = baseUrl + '/realms/teams/protocol/openid-connect/';
  const auth = { client_id: 'portal', client_secret: randomUUID() },
    recipient = { client_id: 'ledger', client_secret: randomUUID() };
  const api = await admin.clients.create({
    clientId: recipient.client_id,
    secret: recipient.client_secret,
    attributes: { [supportJwt]: 'true' },
  });
  const ref = await admin.clients.create({
    clientId: auth.client_id,
    secret: auth.client_secret,
    serviceAccountsEnabled: true,
    directAccessGrantsEnabled: true,
    attributes: { [light]: 'true', [supportJwt]: 'true', ...attributes },
    protocolMappers: [audienceMapper(recipient.client_id), ...mappers],
  });
  const issue = (fields) =>
    post(root + 'token', {
      ...auth,
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid email',
      ...fields,
    });
  const login = async () => {
    const r = await issue();
    assert.equal(r.status, 200);
    return r.json();
  };
  const introspect = async (token, client = recipient, accept = 'application/jwt') =>
    (await post(root + 'token/introspect', { ...client, token }, { accept })).json();
  const read = (token) => fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + token } });
  const refresh = (refresh_token) =>
    post(root + 'token', { ...auth, grant_type: 'refresh_token', refresh_token });
  return { ...app, alice, root, ref, api, auth, recipient, issue, login, introspect, read, refresh };
}
test('Lightweight and introspection mappers independently select claims and current user attributes', async (t) => {
  const { admin, alice, login, introspect } = await setup(t, {}, {}, [
    {
      name: 'subject',
      protocol: 'openid-connect',
      protocolMapper: 'oidc-sub-mapper',
      config: { 'lightweight.claim': 'true' },
    },
    {
      name: 'groups',
      protocol: 'openid-connect',
      protocolMapper: 'oidc-group-membership-mapper',
      config: {
        'claim.name': 'groups',
        'full.path': 'false',
        'lightweight.claim': 'true',
        'introspection.token.claim': 'false',
      },
    },
    {
      name: 'app roles',
      protocol: 'openid-connect',
      protocolMapper: 'oidc-usermodel-realm-role-mapper',
      config: { 'claim.name': 'app_roles', 'lightweight.claim': 'true', multivalued: 'true' },
    },
    fixedClaim('jwt', { 'introspection.token.claim': 'true' }),
    fixedClaim('detail', { 'introspection.token.claim': 'true' }),
  ]);
  const group = await admin.groups.create({ name: 'finance' });
  await admin.users.addToGroup({ id: alice.id, groupId: group.id });
  const pair = await login(),
    p = decodeJwt(pair.access_token);
  assert.equal(p.sub, alice.id);
  assert.deepEqual(p.groups, ['finance']);
  assert.ok(p.app_roles.length);
  assert.equal(p.realm_access, undefined);
  assert.equal(decodeJwt(pair.refresh_token).sub, alice.id);
  const before = await introspect(pair.access_token);
  assert.equal(before.detail, 'detail-value');
  assert.equal(before.groups, undefined);
  assert.equal(decodeJwt(before.jwt).jwt, undefined);
  await admin.users.update({ id: alice.id }, { email: 'changed@example.org' });
  const after = await introspect(pair.access_token);
  assert.equal(after.email, 'changed@example.org');
  assert.equal(decodeJwt(after.jwt).email, after.email);
  assert.equal(after.jti, p.jti);
});
test('Signed introspection requires an exact media type and the calling client setting', async (t) => {
  const { login, introspect, admin, api, refresh, auth } = await setup(t);
  const pair = await login();
  for (const accept of [
    '*/*',
    'application/json',
    'application/jwt, application/json',
    'application/jwt; q=1',
  ]) {
    const metadata = await introspect(pair.access_token, undefined, accept);
    assert.ok(metadata.active);
    assert.equal(metadata.jwt, undefined);
  }
  assert.deepEqual(await introspect(pair.access_token, auth), { active: false });
  const result = await introspect(pair.refresh_token, auth);
  assert.equal(decodeJwt(result.jwt).typ, 'Refresh');
  assert.equal((await refresh(result.jwt)).status, 400);
  assert.equal((await refresh(pair.refresh_token)).status, 200);
  await admin.clients.update(api, { attributes: { [supportJwt]: 'false' } });
  assert.equal((await introspect(pair.access_token)).jwt, undefined);
  assert.deepEqual(await introspect('invalid'), { active: false });
});
test('Lightweight grants retain their issuance context across restart, changes, rotation and revocation', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'kc-light-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'identity.db') },
    bootstrapAdmin = { username: 'admin', password: randomUUID() };
  const { admin, ref, login, introspect, read, refresh, server, baseUrl, root, auth } = await setup(
    undefined,
    { storage, bootstrapAdmin },
  );
  let pair;
  try {
    await admin.realms.update({ realm: 'teams' }, { revokeRefreshToken: true, refreshTokenMaxReuse: 0 });
    pair = await login();
    await admin.clients.update(ref, { attributes: { [light]: 'false' } });
  } finally {
    await server.close();
  }
  await fixture(t, { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) });
  assert.equal((await read(pair.access_token)).status, 401);
  const { jwt } = await introspect(pair.access_token);
  assert.equal((await read(jwt)).status, 401);
  const replacement = await (await refresh(pair.refresh_token)).json();
  assert.ok(decodeJwt(replacement.access_token).sub);
  assert.equal((await read(replacement.access_token)).status, 200);
  assert.equal((await post(root + 'revoke', { ...auth, token: pair.access_token })).status, 200);
  for (const value of [pair.access_token, jwt]) assert.deepEqual(await introspect(value), { active: false });
  const races = await Promise.all([refresh(replacement.refresh_token), refresh(replacement.refresh_token)]);
  assert.deepEqual(races.map((r) => r.status).sort(), [200, 400]);
  const rotated = await races.find((r) => r.ok).json();
  assert.equal((await read(rotated.access_token)).status, 401);
  assert.equal((await refresh(rotated.refresh_token)).status, 400);
});
test('Introspection and UserInfo compatibility settings are independent and scoped', async (t) => {
  const { admin, ref, auth, login, introspect, read } = await setup(t);
  const pair = await login();
  assert.deepEqual(await introspect(pair.access_token, auth), { active: false });
  await admin.clients.update(ref, {
    attributes: { [light]: 'true', 'allow.token.introspection.without.audience.check': 'true' },
  });
  assert.equal((await introspect(pair.access_token, auth)).active, true);
  assert.equal((await read(pair.access_token)).status, 401);
  await admin.clients.update(ref, {
    attributes: {
      [light]: 'true',
      [allowInfo]: 'true',
      'allow.token.introspection.without.audience.check': 'false',
    },
  });
  assert.equal((await read(pair.access_token)).status, 200);
  assert.deepEqual(await introspect(pair.access_token, auth), { active: false });
  const compat = await setup(t, {
    oidc: {
      allowUserinfoWithLightweightAccessToken: true,
      allowTokenIntrospectionWithoutAudienceCheck: true,
    },
  });
  const second = await compat.login();
  assert.equal((await compat.read(second.access_token)).status, 200);
  assert.equal((await compat.introspect(second.access_token, compat.auth)).active, true);
  assert.deepEqual(await compat.introspect(second.refresh_token), { active: false });
});
test('Offline and service-account refresh grants resolve the original session without a subject', async (t) => {
  const { issue, introspect, refresh, auth, admin, ref } = await setup(
    t,
    {},
    { 'client_credentials.use_refresh_token': 'true' },
  );
  const offline = await (await issue({ scope: 'openid offline_access' })).json();
  assert.equal(decodeJwt(offline.refresh_token).typ, 'Offline');
  const renewed = await (await refresh(offline.refresh_token)).json();
  assert.equal(decodeJwt(renewed.access_token).jti.slice(0, 7), 'ofltrt:');
  const svc = await (await issue({ grant_type: 'client_credentials', scope: 'openid' })).json();
  const service = await admin.clients.getServiceAccountUser(ref);
  assert.equal(decodeJwt(svc.access_token).jti.slice(0, 7), 'onltcc:');
  assert.equal(decodeJwt(svc.access_token).sub, undefined);
  assert.equal((await introspect(svc.refresh_token, auth)).sub, service.id);
  assert.equal((await refresh(svc.refresh_token)).status, 200);
});
test('One browser session can contain distinct grants with current and prior token IDs', () => {
  const id = randomUUID(),
    sign_in = randomUUID();
  const legacy = randomUUID() + '.' + Buffer.from(id.replaceAll('-', ''), 'hex').toString('base64url');
  assert.equal(tokenGrant(legacy, sign_in), id);
  assert.equal(tokenGrant(randomUUID(), sign_in), sign_in);
  for (const prefix of ['onltac:', 'onrtac:', 'ofltrt:', 'trltcc:', '']) {
    const token = grantTokenId({ id, sign_in }, prefix);
    assert.ok(token.length <= 64);
    assert.equal(tokenGrant(token, sign_in), id);
    assert.notEqual(token, grantTokenId({ id, sign_in }, prefix));
  }
});
