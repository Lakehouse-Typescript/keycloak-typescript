import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { fixture, tenant, post } from './fixture.mjs';
import { credentialContract } from './account-credentials-contract.mjs';
import { metricRoute } from '../dist/observability/metric-routes.js';

test('Account credential discovery, labels and read-only access follow the Java contract', async (t) => {
  await credentialContract((await fixture(t)).admin);
});

test('Credential routes protect identity, isolate method preflights and hide identifiers from metrics', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const { id, password } = await tenant(admin);
  const issuer = baseUrl + '/realms/teams';
  const origin = 'https://settings.example';
  await admin.clients.create({ clientId: 'settings', webOrigins: [origin] });
  const token = await post(issuer + '/protocol/openid-connect/token', {
    username: 'alice',
    password,
    client_id: 'admin-cli',
    grant_type: 'password',
  });
  const { access_token } = await token.json();
  const root = issuer + '/account/credentials';
  for (const [suffix, method, route] of [
    ['', 'GET', ''],
    ['/' + randomUUID(), 'DELETE', '/{credentialId}'],
    ['/' + randomUUID() + '/label', 'PUT', '/{credentialId}/label'],
  ]) {
    const url = root + suffix;
    assert.equal(metricRoute(new URL(url).pathname), '/realms/{realm}/account/credentials' + route);
    assert.equal((await fetch(url, { method })).status, 401);
    const preflight = async (origin) =>
      fetch(url, { method: 'OPTIONS', headers: { origin, 'access-control-request-method': method } });
    const allowed = await preflight(origin);
    assert.equal(allowed.status, 204);
    assert.equal(allowed.headers.get('access-control-allow-methods'), method + ', OPTIONS');
    assert.equal((await preflight('https://unknown.example')).status, 403);
  }
  const [record] = await admin.users.getCredentials({ id });
  const label = root + '/' + record.id + '/label';
  const update = (body, type = 'application/json') =>
    fetch(label, {
      method: 'PUT',
      headers: { authorization: 'Bearer ' + access_token, 'content-type': type },
      body,
    });
  assert.equal((await update('plain', 'text/plain')).status, 415);
  assert.equal((await update(JSON.stringify('x'.repeat(256)))).status, 400);
  assert.equal((await update(JSON.stringify('a\0b'))).status, 400);
  const roles = await admin.users.listRealmRoleMappings({ id });
  await admin.users.delRealmRoleMappings({ id, roles });
  assert.equal((await update('"desk"')).status, 401);
  assert.equal((await admin.users.getCredentials({ id }))[0].userLabel, undefined);
});
