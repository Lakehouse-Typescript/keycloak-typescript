import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post, tenant } from './fixture.mjs';

export function sample(text, name, labels = {}) {
  const row = text
    .split('\n')
    .find(
      (line) =>
        (line.startsWith(name + '{') || line.startsWith(name + ' ')) &&
        Object.entries(labels).every(([key, value]) => line.includes(key + '=' + JSON.stringify(value))),
    );
  assert.ok(row, 'Missing ' + name + ' ' + JSON.stringify(labels));
  const result = Number(row.slice(row.lastIndexOf(' ') + 1));
  assert.ok(Number.isFinite(result));
  return result;
}
export const settings = {
  port: 0,
  health: 'management',
  metrics: { userEvents: true, userTags: ['realm', 'idp', 'clientId'], httpSlos: [5, 50, 500] },
};
export async function observabilityContract(base, management, username, password) {
  assert.notEqual(base, management);
  assert.equal((await fetch(base + '/metrics')).status, 404);
  assert.equal((await fetch(management + '/realms/master/.well-known/openid-configuration')).status, 404);
  for (const suffix of ['', '/ready', '/live', '/started']) {
    const url = management + '/health' + suffix;
    const response = await fetch(url);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const report = await response.json();
    assert.equal(report.status, 'UP');
    assert.ok(report.checks.every((c) => c.status === 'UP'));
    if (!suffix || suffix === '/ready') assert.ok(report.checks.some((c) => c.name.includes('database')));
    const head = await fetch(url, { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(await head.text(), '');
  }
  const url = management + '/metrics';
  const admin = await masterAdmin(base, username, password),
    realm = 'observe-' + randomUUID(),
    alice = await tenant(admin, realm);
  try {
    assert.equal((await admin.realms.getConfigEvents({ realm })).eventsEnabled, false);
    const client_id = 'app-' + randomUUID();
    await admin.clients.create({ clientId: client_id, publicClient: true, directAccessGrantsEnabled: true });
    const root = base + '/realms/' + realm + '/protocol/openid-connect/';
    const login = (fields = {}) =>
      post(root + 'token', {
        client_id,
        grant_type: 'password',
        username: 'alice',
        password: alice.password,
        scope: 'openid',
        ...fields,
      });
    const unknown = randomUUID();
    assert.equal((await login({ username: unknown })).status, 400);
    assert.equal((await login({ password: randomUUID() })).status, 400);
    assert.equal((await login({ client_id: unknown })).status, 401);
    const pair = await (await login()).json();
    assert.ok(pair.access_token);
    const refreshed = await (
      await post(root + 'token', {
        client_id,
        grant_type: 'refresh_token',
        refresh_token: pair.refresh_token,
      })
    ).json();
    assert.ok(refreshed.refresh_token);
    assert.equal((await admin.users.listSessions({ id: alice.id })).length, 1);
    assert.equal(
      (await post(root + 'logout', { client_id, refresh_token: refreshed.refresh_token })).status,
      204,
    );
    assert.equal((await admin.realms.findEvents({ realm })).length, 0);
    await fetch(base + '/realms/' + realm + '/.well-known/openid-configuration?test=' + unknown);
    const scrape = await fetch(url);
    assert.equal(scrape.status, 200);
    assert.match(scrape.headers.get('content-type'), /^application\/openmetrics-text/);
    const text = await scrape.text();
    assert.match(text, /# EOF\n?$/);
    for (const raw of [
      unknown,
      alice.id,
      alice.password,
      pair.access_token,
      pair.refresh_token,
      'alice@example.org',
    ])
      assert.ok(!text.includes(raw));
    const event = (event, error = '', id = client_id) =>
      sample(text, 'keycloak_user_events_total', { event, error, client_id: id, realm, idp: '' });
    for (const name of ['login', 'refresh_token', 'logout']) assert.equal(event(name), 1);
    assert.equal(event('login', 'invalid_user_credentials'), 1);
    assert.equal(event('login', 'user_not_found'), 1);
    assert.equal(event('login', 'client_not_found', 'unknown'), 1);
    for (const outcome of ['valid', 'invalid'])
      assert.equal(
        sample(text, 'keycloak_credentials_password_hashing_validations_total', {
          realm,
          outcome,
          algorithm: 'argon2',
        }),
        1,
      );
    for (const key of ['available', 'active', 'awaiting'])
      assert.ok(sample(text, 'agroal_' + key + '_count', { datasource: 'default' }) >= 0);
    assert.ok(sample(text, 'process_uptime_seconds') > 0);
    const tags = {
      method: 'POST',
      uri: '/realms/{realm}/protocol/{protocol}/token',
      status: '200',
      outcome: 'SUCCESS',
    };
    const key = 'http_server_requests_seconds';
    const total = sample(text, key + '_count', tags);
    assert.ok(total >= 3);
    assert.ok(sample(text, key + '_sum', tags) > 0);
    assert.ok(sample(text, key + '_max', tags) > 0);
    assert.ok(sample(text, key + '_count', { ...tags, status: '400', outcome: 'CLIENT_ERROR' }) >= 2);
    let previous = 0;
    for (const le of ['0.005', '0.05', '0.5', '+Inf']) {
      const n = sample(text, key + '_bucket', { ...tags, le });
      assert.ok(n >= previous);
      previous = n;
    }
    assert.equal(previous, total);
    for (const uri of [
      '/admin/realms/{realm}/users/{user-id}/sessions',
      '/realms/{realm}/.well-known/{alias}',
    ])
      assert.ok(sample(text, key + '_count', { uri }) >= 1);
    const plain = await fetch(url, { headers: { accept: 'text/plain; version=0.0.4' } });
    assert.match(plain.headers.get('content-type'), /^text\/plain/);
    const legacy = await plain.text();
    assert.match(legacy, /# TYPE keycloak_user_events_total counter/);
    assert.ok(!legacy.includes('# EOF'));
    assert.equal(sample(legacy, 'keycloak_user_events_total', { event: 'login', error: '', realm }), 1);
    assert.equal((await fetch(url, { headers: { accept: 'application/json' } })).status, 406);
    return 'Management listener, health, user and password metrics, HTTP timing and content negotiation passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
