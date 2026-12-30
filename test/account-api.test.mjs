import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { fixture, tenant, post } from './fixture.mjs';
import { accountApiContract } from './account-api-contract.mjs';
import { metricRoute } from '../dist/observability/metric-routes.js';

test('Versioned and default account endpoints follow the Java access and profile contract', async (t) => {
  await accountApiContract((await fixture(t)).admin);
});

test('Versioned account requests use the original CORS rules and bounded metric names', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { id, password } = await tenant(admin);
  const issuer = baseUrl + '/realms/teams';
  const origin = 'https://profile.example';
  await admin.clients.create({
    clientId: 'profile',
    publicClient: true,
    directAccessGrantsEnabled: true,
    webOrigins: [origin],
  });
  const grant = await post(issuer + '/protocol/openid-connect/token', {
    client_id: 'profile',
    grant_type: 'password',
    username: 'alice',
    password,
  });
  const { access_token } = await grant.json();
  const [credential] = await admin.users.getCredentials({ id });
  const path = '/account/v1alpha1/credentials/' + credential.id + '/label';
  const url = issuer + path;
  const preflight = (origin) =>
    fetch(url, { method: 'OPTIONS', headers: { origin, 'access-control-request-method': 'PUT' } });
  const allowed = await preflight(origin);
  assert.equal(allowed.status, 204);
  assert.equal(allowed.headers.get('access-control-allow-methods'), 'PUT, OPTIONS');
  assert.equal((await preflight('https://outside.example')).status, 403);
  const update = await fetch(url, {
    method: 'PUT',
    headers: { origin, 'content-type': 'application/json', authorization: 'Bearer ' + access_token },
    body: JSON.stringify('Everyday'),
  });
  assert.equal(update.status, 204);
  assert.equal(update.headers.get('access-control-allow-origin'), origin);
  assert.equal((await admin.users.getCredentials({ id }))[0].userLabel, 'Everyday');
  assert.equal(
    metricRoute(new URL(url).pathname),
    '/realms/{realm}/account/v1alpha1/credentials/{credentialId}/label',
  );
  assert.equal(
    metricRoute('/realms/teams/account/v1alpha1/sessions/' + randomUUID()),
    '/realms/{realm}/account/v1alpha1/sessions/{id}',
  );
  assert.equal(metricRoute('/realms/teams/account/v99/' + randomUUID()), '/realms/{realm}/{extension}');
  const prior = await admin.users.listRealmRoleMappings({ id });
  await admin.users.delRealmRoleMappings({ id, roles: prior });
  const after = await fetch(issuer + '/account/v1alpha1/', {
    headers: { authorization: 'Bearer ' + access_token },
  });
  assert.equal(after.status, 403);
});
