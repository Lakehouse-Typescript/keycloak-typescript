import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import Fastify from 'fastify';
import { createKeycloakServer } from '../dist/index.js';
import { management, fromEnvironment } from '../dist/observability/management.js';
import { metricRoute } from '../dist/observability/metric-routes.js';
import { adminRoutes } from '../dist/observability/metric-admin-routes.js';
import { fixture, tenant, post } from './fixture.mjs';
import { observabilityContract, sample, settings } from './observability-contract.mjs';
import { certificates, tlsRequest } from './mtls-fixture.mjs';
const admin = { username: 'admin', password: randomUUID() };
const create = (options) => createKeycloakServer({ port: 0, bootstrapAdmin: admin, ...options });
const read = async (server) => (await fetch(server.managementAddress + '/metrics')).text();

test('Java management contract with health isolated from application traffic', async (t) => {
  const { bootstrapAdmin, server, baseUrl } = await fixture(t, { management: settings });
  assert.equal((await fetch(baseUrl + '/health')).status, 404);
  await observabilityContract(
    baseUrl,
    server.managementAddress,
    bootstrapAdmin.username,
    bootstrapAdmin.password,
  );
});
test('defaults preserve health probes without a management listener or application metrics', async (t) => {
  const { baseUrl, server } = await fixture(t);
  assert.equal(server.managementAddress, undefined);
  assert.equal((await fetch(baseUrl + '/metrics')).status, 404);
  for (const suffix of ['', '/started', '/ready', '/live']) {
    const r = await fetch(baseUrl + '/health' + suffix);
    assert.equal((await r.json()).status, 'UP');
  }
});
test('event tag filtering, metric isolation, bounded routes and separate text scrapes', async (t) => {
  const first = await fixture(t, { management: { port: 0, metrics: { userEvents: ['login'] } } });
  const second = await fixture(t, { management: { port: 0, metrics: true } });
  const realm = 'r-' + randomUUID();
  const alice = await tenant(first.admin, realm);
  const client_id = 'private-' + randomUUID();
  await first.admin.clients.create({
    clientId: client_id,
    publicClient: true,
    directAccessGrantsEnabled: true,
  });
  const token = first.baseUrl + '/realms/' + realm + '/protocol/openid-connect/token';
  const login = (password) => post(token, { grant_type: 'password', client_id, username: 'alice', password });
  const pair = await (await login(alice.password)).json();
  await login('bad');
  assert.equal(
    (await post(token, { client_id, grant_type: 'refresh_token', refresh_token: pair.refresh_token })).status,
    200,
  );
  const marker = randomUUID();
  for (const path of [
    '/unknown/',
    '/admin/realms/' + realm + '/users/',
    '/realms/' + realm + '/account/',
    '/realms/' + realm + '/protocol/openid-connect/',
  ])
    await fetch(first.baseUrl + path + marker + '?secret=' + marker);
  await fetch(first.server.managementAddress + '/' + marker);
  const text = await read(first.server);
  assert.match(text, /# TYPE http_server_requests_seconds summary/);
  assert.ok(!text.includes(marker));
  assert.ok(!text.includes(client_id));
  assert.ok(!text.includes('refresh_token'));
  const events = text
    .split('\n')
    .filter((l) => l.startsWith('keycloak_user_events_total') && l.includes(realm));
  assert.equal(events.length, 2);
  assert.ok(events.every((l) => !l.includes('idp=') && !l.includes('client_id=')));
  assert.equal(sample(text, 'keycloak_user_events_total', { realm, event: 'login', error: '' }), 1);
  assert.equal(
    sample(text, 'keycloak_user_events_total', { realm, event: 'login', error: 'invalid_user_credentials' }),
    1,
  );
  const other = await read(second.server);
  assert.ok(!other.includes('keycloak_user_events'));
  assert.ok(!other.includes(realm));
  assert.equal((await fetch(first.baseUrl + '/health/ready')).status, 200);
  await Promise.all(
    Array.from({ length: 12 }, async (_, index) => {
      const legacy = index % 2 === 0;
      const r = await fetch(first.server.managementAddress + '/metrics', {
        headers: { accept: legacy ? 'text/plain' : 'application/openmetrics-text' },
      });
      const body = await r.text();
      assert.equal(body.endsWith('# EOF\n'), !legacy);
      assert.equal(sample(body, 'keycloak_user_events_total', { event: 'login', realm, error: '' }), 1);
    }),
  );
});
test('every pinned admin API template maps back to a bounded route', () => {
  for (const suffix of adminRoutes) {
    const template = '/admin/realms' + suffix;
    const raw = template.replaceAll(/\{[^}]+\}/g, () => randomUUID());
    assert.equal(metricRoute(raw + '?token=' + randomUUID()), template);
  }
  assert.equal(metricRoute('/sensitive/path'), 'NOT_FOUND');
});
test('health and metrics placement supports prefixes, health-only and explicitly shared listeners', async (t) => {
  const health = await fixture(t, {
    management: { port: 0, health: 'management', relativePath: '/internal/v1/' },
  });
  assert.equal((await fetch(health.server.managementAddress + '/internal/v1/health/ready')).status, 200);
  for (const path of ['/health/ready', '/internal/v1/metrics', '/metrics'])
    assert.equal((await fetch(health.server.managementAddress + path)).status, 404);
  const shared = await fixture(t, { management: { legacy: true, metrics: true, health: false } });
  assert.equal(shared.server.managementAddress, undefined);
  assert.equal((await fetch(shared.baseUrl + '/health/ready')).status, 404);
  assert.equal((await fetch(shared.baseUrl + '/metrics')).status, 200);
  const app = await fixture(t, {
    management: { port: 0, metrics: { httpHistograms: true, httpSlos: [50, 50] }, health: 'application' },
  });
  assert.equal((await fetch(app.server.managementAddress + '/health/ready')).status, 404);
  assert.equal((await fetch(app.baseUrl + '/health/ready')).status, 200);
  const buckets = (await read(app.server))
    .split('\n')
    .filter((l) => l.startsWith('http_server_requests_seconds_bucket') && l.includes('uri="/health/ready"'));
  assert.equal(buckets.length, 70);
  assert.equal(buckets.filter((l) => l.includes('le="0.05"')).length, 1);
  assert.ok(buckets.some((l) => l.includes('le="0.001048576"')));
});
test('ready and aggregate report database outages, recovery and shutdown independently of live', async () => {
  const app = Fastify({ exposeHeadRoutes: false });
  let problem = true;
  const db = {
    async raw() {
      if (problem) throw Error('private database message');
    },
  };
  const monitor = management(app, db, '127.0.0.1');
  try {
    await monitor.listen();
    for (const url of ['/health', '/health/ready']) {
      const down = await app.inject(url);
      assert.equal(down.statusCode, 503);
      assert.equal(down.json().status, 'DOWN');
      assert.ok(!down.body.includes('private database message'));
    }
    assert.equal((await app.inject('/health/live')).statusCode, 200);
    problem = false;
    assert.equal((await app.inject('/health/ready')).statusCode, 200);
    monitor.drain();
    assert.equal((await app.inject('/health/ready')).statusCode, 503);
    assert.equal((await app.inject('/health/live')).statusCode, 200);
  } finally {
    await monitor.close();
    await app.close();
  }
});
test('management shares HTTPS and client certificate checks or uses its own TLS policy', async (t) => {
  const keys = await certificates();
  t.after(keys.cleanup);
  const https = { ...keys.server, ca: keys.ca, clientAuth: 'required' };
  for (const policy of [{}, { scheme: 'http' }, { https: { ...keys.server, clientAuth: 'none' } }]) {
    const server = await create({ https, management: { port: 0, metrics: true, ...policy } });
    try {
      const address = await server.listen();
      assert.match(address, /^https:/);
      const url = server.managementAddress + '/health/ready';
      if (policy.scheme === 'http') {
        assert.match(url, /^http:/);
        assert.equal((await fetch(url)).status, 200);
      } else {
        assert.match(url, /^https:/);
        if (!policy.https) await assert.rejects(tlsRequest(keys.ca, url));
        assert.equal((await tlsRequest(keys.ca, url, policy.https ? undefined : keys.client)).status, 200);
      }
    } finally {
      await server.close();
    }
  }
});
test('a failed management bind closes the application listener and releases its database', async () => {
  const busy = createServer();
  busy.listen(0, '127.0.0.1');
  await once(busy, 'listening');
  const port = busy.address().port;
  const server = await create({ management: { metrics: true, port } });
  try {
    await assert.rejects(server.listen(), { code: 'EADDRINUSE' });
    assert.equal(server.managementAddress, undefined);
  } finally {
    await server.close();
    await new Promise((r) => busy.close(r));
  }
  const next = await create({ management: { metrics: true, port } });
  await next.listen();
  const address = next.managementAddress;
  await next.close();
  assert.equal(next.managementAddress, undefined);
  await assert.rejects(fetch(address + '/health/live'));
});
test('invalid management settings fail during startup', async () => {
  for (const config of [
    { relativePath: '/internal/../app' },
    { relativePath: '/bad*' },
    { port: 65536 },
    { metrics: { httpSlos: [0] } },
    { metrics: { userTags: ['userId'] } },
  ])
    await assert.rejects(create({ management: config }));
  assert.throws(() => fromEnvironment({ KC_METRICS_ENABLED: 'yes' }));
  assert.throws(() => fromEnvironment({ KC_HTTP_MANAGEMENT_SCHEME: 'invalid' }));
});
test('CLI configures an isolated management path, event tags and histogram boundaries', async () => {
  const proc = spawn(process.execPath, ['dist/cli.js'], {
    env: {
      ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KC_'))),
      KC_BOOTSTRAP_ADMIN_USERNAME: admin.username,
      KC_BOOTSTRAP_ADMIN_PASSWORD: admin.password,
      KC_DB_URL: ':memory:',
      KC_HTTP_PORT: '0',
      KC_HTTP_MANAGEMENT_HOST: '127.0.0.1',
      KC_HTTP_MANAGEMENT_PORT: '0',
      KC_HTTP_MANAGEMENT_RELATIVE_PATH: '/observe',
      KC_METRICS_ENABLED: 'true',
      KC_HTTP_MANAGEMENT_HEALTH_ENABLED: 'true',
      KC_EVENT_METRICS_USER_ENABLED: 'true',
      KC_EVENT_METRICS_USER_TAGS: 'realm,clientId',
      KC_EVENT_METRICS_USER_EVENTS: 'login',
      KC_HTTP_METRICS_SLOS: '10, 20',
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  const timer = setTimeout(() => proc.kill('SIGTERM'), 15000);
  try {
    const input = createInterface({ input: proc.stdout })[Symbol.asyncIterator]();
    const base = (await input.next()).value.replace('Listening on ', '');
    const monitor = (await input.next()).value.replace('Management listening on ', '') + '/observe';
    assert.equal((await fetch(base + '/health/live')).status, 404);
    assert.equal((await fetch(monitor + '/health/ready')).status, 200);
    assert.equal(
      (
        await post(base + '/realms/master/protocol/openid-connect/token', {
          ...admin,
          grant_type: 'password',
          client_id: 'admin-cli',
        })
      ).status,
      200,
    );
    const text = await (await fetch(monitor + '/metrics')).text();
    assert.equal(
      sample(text, 'keycloak_user_events_total', { realm: 'master', client_id: 'admin-cli', event: 'login' }),
      1,
    );
    assert.ok(text.includes('le="0.02"'));
  } finally {
    clearTimeout(timer);
    if (proc.exitCode === null && proc.signalCode === null) {
      proc.kill('SIGTERM');
      await once(proc, 'exit');
    }
  }
});
