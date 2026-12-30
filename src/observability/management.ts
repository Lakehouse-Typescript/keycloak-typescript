import Fastify, { type FastifyInstance } from 'fastify';
import type { DB } from '../database.js';
import { metrics, type MetricsOptions, type EventTag } from './metrics.js';
import { httpsListener, type HttpsOptions } from '../certificates/mtls.js';

export interface ManagementOptions {
  host?: string;
  port?: number;
  relativePath?: string;
  scheme?: 'inherited' | 'http';
  https?: HttpsOptions;
  health?: 'management' | 'application' | 'both' | false;
  metrics?: boolean | MetricsOptions;
  legacy?: boolean;
}

export function fromEnvironment(env: NodeJS.ProcessEnv): ManagementOptions {
  function bool(key: string) {
    const value = env[key]?.toLowerCase();
    if (value !== undefined && value !== 'true' && value !== 'false')
      throw Error('Set ' + key + ' to true or false');
    return value === undefined ? undefined : value === 'true';
  }
  const list = (value?: string) =>
    value
      ?.split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  const enabled = bool('KC_METRICS_ENABLED') ?? false;
  const health = bool('KC_HEALTH_ENABLED');
  const healthLocation = bool('KC_HTTP_MANAGEMENT_HEALTH_ENABLED');
  const scheme = env.KC_HTTP_MANAGEMENT_SCHEME ?? 'inherited';
  if (scheme !== 'http' && scheme !== 'inherited')
    throw Error('Choose http or inherited for KC_HTTP_MANAGEMENT_SCHEME');
  const userEvents = bool('KC_EVENT_METRICS_USER_ENABLED');
  return {
    ...(env.KC_HTTP_MANAGEMENT_HOST ? { host: env.KC_HTTP_MANAGEMENT_HOST } : {}),
    ...(env.KC_HTTP_MANAGEMENT_PORT !== undefined ? { port: Number(env.KC_HTTP_MANAGEMENT_PORT) } : {}),
    ...(env.KC_HTTP_MANAGEMENT_RELATIVE_PATH ? { relativePath: env.KC_HTTP_MANAGEMENT_RELATIVE_PATH } : {}),
    legacy: bool('KC_LEGACY_OBSERVABILITY_INTERFACE') ?? false,
    scheme,
    health:
      health === false
        ? false
        : healthLocation === false
          ? 'application'
          : healthLocation === true
            ? 'management'
            : health || enabled
              ? 'both'
              : 'application',
    metrics: enabled && {
      userEvents: userEvents ? (list(env.KC_EVENT_METRICS_USER_EVENTS) ?? true) : false,
      userTags: (list(env.KC_EVENT_METRICS_USER_TAGS) ?? ['realm']) as EventTag[],
      httpHistograms: bool('KC_HTTP_METRICS_HISTOGRAMS_ENABLED') ?? false,
      httpSlos: (list(env.KC_HTTP_METRICS_SLOS) ?? []).map(Number),
    },
  };
}
export function management(
  app: FastifyInstance,
  db: DB,
  host: string,
  https?: HttpsOptions,
  config: ManagementOptions = {},
) {
  const collect = config.metrics ? metrics(db, config.metrics === true ? {} : config.metrics) : undefined;
  const health = config.health ?? (collect ? 'both' : 'application');
  const separate = !config.legacy && (!!collect || health === 'both' || health === 'management');
  const port = config.port ?? 9000;
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw Error('Invalid management port');
  const path = config.relativePath ?? '/';
  if (!/^\/(?:[\w.-]+\/)*[\w.-]*$/.test(path) || path.split('/').some((p) => p === '.' || p === '..'))
    throw Error('Invalid management relative path');
  const prefix = path.replace(/\/$/, '');
  if (config.scheme === 'http' && config.https) throw Error('Choose inherited for management HTTPS');
  const certificates = config.scheme === 'http' ? undefined : (config.https ?? https);
  const listener = separate
    ? Fastify({
        ...(certificates ? { https: httpsListener(certificates).options } : {}),
        requestTimeout: 10000,
        bodyLimit: 1024,
        exposeHeadRoutes: false,
      })
    : undefined;
  let address: string | undefined,
    draining = false,
    initialized = false;
  let pending: Promise<boolean> | undefined;
  async function checkDatabase() {
    // Polling during an outage shares one outstanding database operation.
    pending ??= Promise.resolve(db.raw('select 1'))
      .then(
        () => true,
        () => false,
      )
      .finally(() => {
        pending = undefined;
      });
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        pending,
        new Promise<boolean>((resolve) => {
          timer = setTimeout(() => resolve(false), 2000);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }
  function probes(target: FastifyInstance, root: string) {
    for (const part of ['', '/live', '/ready', '/started']) {
      target.route({
        method: ['GET', 'HEAD'],
        url: root + '/health' + part,
        handler: async (_req, reply) => {
          const checks: { name: string; status: string }[] = [];
          const add = (name: string, up: boolean) => checks.push({ name, status: up ? 'UP' : 'DOWN' });
          if (part === '' || part === '/ready') {
            add('Graceful Shutdown', !draining);
            add('Keycloak database connections async health check', await checkDatabase());
            add('Keycloak Initialized', initialized);
          } else if (part === '/started' && !initialized) add('Keycloak Initialized', false);
          const ok = checks.every((c) => c.status === 'UP');
          return reply
            .header('Cache-Control', 'no-store')
            .code(ok ? 200 : 503)
            .send({ status: ok ? 'UP' : 'DOWN', checks });
        },
      });
    }
  }
  collect?.observe(app);
  if (listener) collect?.observe(listener, true);
  if (health && (health !== 'management' || config.legacy)) probes(app, '');
  if (listener && health && health !== 'application') probes(listener, prefix);
  if (collect)
    (listener ?? app).route({
      method: ['GET', 'HEAD'],
      url: (listener ? prefix : '') + '/metrics',
      handler: collect.scrape,
    });
  return {
    get address() {
      return address;
    },
    async listen() {
      if (listener) address = await listener.listen({ host: config.host ?? host, port });
      initialized = true;
    },
    drain() {
      draining = true;
    },
    async close() {
      initialized = false;
      address = undefined;
      await listener?.close();
    },
  };
}
