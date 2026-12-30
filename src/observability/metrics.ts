import { AsyncLocalStorage } from 'node:async_hooks';
import {
  Counter,
  Gauge,
  Histogram,
  Registry,
  Summary,
  type OpenMetricsContentType,
} from '@prometheus-io/client';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { DB } from '../database.js';
import { metricRoute } from './metric-routes.js';

export type EventTag = 'realm' | 'clientId' | 'idp';
export interface MetricsOptions {
  userEvents?: boolean | readonly string[];
  userTags?: readonly EventTag[];
  httpHistograms?: boolean;
  httpSlos?: readonly number[];
}

type UserEvent = {
  clientId?: string | undefined;
  error?: string | undefined;
  details?: Record<string, string>;
};
const current = new AsyncLocalStorage<ReturnType<typeof metrics>>();
export const requestMetrics = () => current.getStore();

function buckets(options: MetricsOptions) {
  const ms = options.httpSlos ?? [];
  if (ms.length > 128 || ms.some((v) => !Number.isSafeInteger(v) || v <= 0))
    throw Error('Use up to 128 positive millisecond values for HTTP metrics SLOs');
  const values = new Set(ms.map((v) => v / 1000));
  if (options.httpHistograms) {
    // Micrometer timer buckets use powers of four with steps one third of each power.
    values.add(0.001);
    values.add(30);
    for (let n = 4; n < 30e9; n *= 4) {
      const step = Math.floor(n / 3);
      for (let i = n; i < 4 * n - step; i += step) if (i > 1e6 && i < 30e9) values.add(i / 1e9);
    }
  }
  return [...values].sort((a, b) => a - b);
}
function accepts(header: string | undefined) {
  const choices = (header ?? '*/*')
    .toLowerCase()
    .split(',')
    .map((item) => {
      const [mime, ...params] = item.trim().split(/\s*;\s*/);
      const priority = Number(params.find((p) => p.startsWith('q='))?.slice(2) ?? 1);
      return { mime, priority };
    })
    .filter((c) => c.priority > 0)
    .sort((a, b) => b.priority - a.priority);
  for (const { mime } of choices) {
    if (mime === '*/*' || mime === 'application/*' || mime === 'application/openmetrics-text') return 'open';
    if (mime === 'text/*' || mime === 'text/plain') return 'text';
  }
}
function outcome(status: number) {
  return (
    ['UNKNOWN', 'INFORMATIONAL', 'SUCCESS', 'REDIRECTION', 'CLIENT_ERROR', 'SERVER_ERROR'][
      Math.floor(status / 100)
    ] ?? 'UNKNOWN'
  );
}

export function metrics(db: DB, options: MetricsOptions) {
  const registry = new Registry<OpenMetricsContentType>(Registry.OPENMETRICS_CONTENT_TYPE);
  const registers = [registry];
  const tags = new Set(options.userTags ?? ['realm']);
  if ([...tags].some((t) => !['realm', 'idp', 'clientId'].includes(t)))
    throw Error('Use realm, clientId or idp for user event tags');
  const events = Array.isArray(options.userEvents)
    ? new Set(options.userEvents.map((name: string) => name.toLowerCase()))
    : undefined;
  const enabled = (name: string) =>
    !!options.userEvents && (!events?.size || events.has(name.toLowerCase().replace(/_error$/, '')));
  const userLabels = ['event', 'error', ...Array.from(tags, (t) => (t === 'clientId' ? 'client_id' : t))];
  const users = options.userEvents
    ? new Counter({
        registers,
        name: 'keycloak_user_events',
        help: 'Keycloak user events',
        labelNames: userLabels,
      })
    : undefined;
  const passwords = new Counter({
    registers,
    name: 'keycloak_credentials_password_hashing_validations',
    help: 'Password validations',
    labelNames: ['algorithm', 'hashing_strength', 'realm', 'outcome'],
  });
  const limits = new Map<string, Set<string>>();
  const series = new Set<string>();
  function record(realm: string, type: string, event: UserEvent) {
    if (!users || !enabled(type)) return;
    const labels: Record<string, string> = {
      event: type.toLowerCase().replace(/_error$/, ''),
      error: event.error ?? '',
    };
    if (tags.has('realm')) labels.realm = realm;
    if (tags.has('clientId'))
      labels.client_id = event.clientId ?? (event.error === 'client_not_found' ? 'unknown' : '');
    if (tags.has('idp')) labels.idp = event.details?.identity_provider ?? '';
    for (const [key, value] of Object.entries(labels)) {
      const values = limits.get(key) ?? new Set<string>();
      if (value.length > 1024 || (!values.has(value) && values.size >= 10000)) return;
      values.add(value);
      limits.set(key, values);
    }
    const id = JSON.stringify(labels);
    if (series.size >= 50000 && !series.has(id)) return;
    series.add(id);
    users.inc(labels);
  }
  const startedAt = performance.timeOrigin / 1000;
  const pool = db.client.pool;
  for (const [name, method] of [
    ['active', 'numUsed'],
    ['available', 'numFree'],
    ['awaiting', 'numPendingAcquires'],
  ] as const)
    new Gauge({
      registers,
      name: 'agroal_' + name + '_count',
      help: 'Database connections ' + name,
      labelNames: ['datasource'],
      collect() {
        this.set({ datasource: 'default' }, pool[method]());
      },
    });
  for (const [name, help, value] of [
    ['process_uptime_seconds', 'Process uptime in seconds', () => process.uptime()],
    ['process_start_time_seconds', 'Process start timestamp in seconds', () => startedAt],
    ['process_resident_memory_bytes', 'Resident memory in bytes', () => process.memoryUsage.rss()],
    ['nodejs_heap_size_used_bytes', 'Used V8 heap in bytes', () => process.memoryUsage().heapUsed],
  ] as const)
    new Gauge({
      registers,
      name,
      help,
      collect() {
        this.set(value());
      },
    });
  const serverConnections = new Gauge({
    registers,
    name: 'http_server_active_connections',
    help: 'Number of opened connections to the HTTP server',
    labelNames: ['server_port'],
  });
  const active = new Gauge({
    registers,
    name: 'http_server_active_requests',
    help: 'HTTP requests currently being served',
    labelNames: ['server_port', 'url_scheme'],
  });
  const config = {
    registers,
    name: 'http_server_requests_seconds',
    help: 'HTTP server request processing time',
    labelNames: ['method', 'outcome', 'status', 'uri'],
  };
  const thresholds = buckets(options);
  const requests = thresholds.length
    ? new Histogram({ ...config, buckets: thresholds })
    : new Summary({ ...config, percentiles: [] });
  const maximum = new Gauge({ ...config, name: config.name + '_max' });
  const maxima = new Map<string, number>();
  function observe(app: FastifyInstance, management = false) {
    app.server.on('connection', (socket) => {
      const label = { server_port: String(socket.localPort) };
      serverConnections.inc(label);
      socket.once('close', () => serverConnections.dec(label));
    });
    app.addHook('onRequest', (req, reply, done) => {
      const started = performance.now();
      const connection = { server_port: String(req.socket.localPort), url_scheme: req.protocol };
      active.inc(connection);
      const finish = () => {
        reply.raw.off('close', finish);
        reply.raw.off('finish', finish);
        active.dec(connection);
        const status = reply.raw.writableFinished ? reply.statusCode : 499;
        const route = req.routeOptions.url;
        const uri =
          route && (management || route.startsWith('/health') || route === '/metrics')
            ? route
            : metricRoute(req.url);
        const labels = { method: req.method, outcome: outcome(status), status: String(status), uri };
        const elapsed = (performance.now() - started) / 1000;
        requests.observe(labels, elapsed);
        const key = JSON.stringify(labels);
        if (elapsed > (maxima.get(key) ?? -1)) {
          maximum.set(labels, elapsed);
          maxima.set(key, elapsed);
        }
      };
      reply.raw.once('finish', finish);
      reply.raw.once('close', finish);
      current.run(api, done);
    });
  }
  async function scrape(req: FastifyRequest, reply: FastifyReply) {
    const format = accepts(req.headers.accept);
    if (!format) return reply.code(406).send();
    const data = await registry.metrics();
    reply.header('Vary', 'Accept').header('Cache-Control', 'no-store');
    if (format === 'open') return reply.type(registry.contentType).send(data);
    // The legacy text format uses the sample name for counter metadata as well.
    const plain = data
      .replace(/^# HELP (\w+) (.*)\n# TYPE \1 counter$/gm, '# HELP $1_total $2\n# TYPE $1_total counter')
      .replace(/# EOF\n$/, '');
    return reply.type(Registry.PROMETHEUS_CONTENT_TYPE).send(plain);
  }
  const api = {
    observe,
    scrape,
    enabled,
    record,
    password(realm: string, valid: boolean, algorithm: string, strength: string) {
      passwords.inc({
        realm,
        outcome: valid ? 'valid' : 'invalid',
        algorithm,
        hashing_strength: strength,
      });
    },
  };
  return api;
}
