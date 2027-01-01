import { enableVerifiableCredentials } from './oidc/vc-config.js';
import { configurePasswordLists, type PasswordBlacklistOptions } from './account/password-denylist.js';
import { resolve } from 'node:path';
import {
  readRealms,
  writeRealms,
  type RealmExport,
  type RealmImport,
  type RealmLocation,
} from './realm/realm-files.js';
import { enableAdminV2 } from './admin/admin-v2.js';
import { enableParameters } from './claims/parameterized-scopes.js';
import { configureKeyStores, type JavaKeyStores } from './certificates/java-keystore.js';
export type { RealmLocation } from './realm/realm-files.js';
export type { FlowOverrides } from './browser/flows.js';
export type { Mapper } from './claims/scopes.js';
export type { JavaKeyStores } from './certificates/java-keystore.js';
import { enableDocker } from './integrations/docker-config.js';
import { proxyTrust } from './certificates/proxy-trust.js';
import { KubernetesMetadata, type KubernetesClusterOptions } from './integrations/kubernetes-metadata.js';
export type { KubernetesClusterOptions } from './integrations/kubernetes-metadata.js';
import { enableFederation } from './broker/federated-config.js';
import { retryDirectoryRead } from './ldap/ldap-validation.js';
import { runDirectories } from './ldap/ldap-scheduler.js';
import { endpoint as ldapEndpoint } from './ldap/ldap-config.js';
import { NonceChallenge, requireNonce } from './oidc/dpop-nonce.js';
import { SmtpTokens } from './mail/smtp-oauth.js';
import { KeyCacheReset } from './providers/provider-key-cache.js';
import { management, type ManagementOptions } from './observability/management.js';
export type { ManagementOptions } from './observability/management.js';
export type { MetricsOptions, EventTag } from './observability/metrics.js';
import type { X509LookupOptions } from './certificates/x509-proxy.js';
export type { X509LookupOptions } from './certificates/x509-proxy.js';
import { forwardedCertificates, httpsListener, type HttpsOptions } from './certificates/mtls.js';
export type { HttpsOptions } from './certificates/mtls.js';
import { LogoutBatch } from './sessions/backchannel-logout.js';
import { ClientTypeError } from './clients/client-types.js';
import { workflowRunner } from './workflows/runner.js';
import { AdapterNotifications } from './clients/client-nodes.js';
import { ProfileError } from './account/user-profile.js';
import { realmKeys } from './realm/realm-keys.js';
import { approvedOrigins } from './providers/provider-url.js';
import type { EmailSender } from './mail/mail.js';
export type { EmailMessage, EmailSender } from './mail/mail.js';
import { purgeEvents } from './observability/events.js';
import { passwordHash } from './account/password-hash.js';
import { consoleApi } from './admin/console-api.js';
import { registerConsoles } from './admin/consoles.js';
import Fastify, { type FastifyRequest } from 'fastify';
import cookie from '@fastify/cookie';
import formbody from '@fastify/formbody';
import { connect, duplicate, type Storage, type DB } from './database.js';
import { createRealm, Directory, realmByName } from './model.js';
import { fail, found, HttpError, now, random } from './http.js';
import { Tokens } from './oidc/tokens.js';
import { oidc, type OidcOptions } from './oidc/oidc.js';
export type { OidcOptions } from './oidc/oidc.js';
import { admin } from './admin/admin.js';

export type { Storage } from './database.js';
export type { Client, User, Role, Group } from './model.js';
export type { PasswordBlacklistOptions } from './account/password-denylist.js';
export interface ServerOptions {
  passwordBlacklist?: PasswordBlacklistOptions;
  javaKeyStores?: JavaKeyStores;
  dockerDefaultAllowAll?: boolean;
  adminFineGrainedAuthz?: boolean;
  features?: readonly (
    | 'parameterized-scopes'
    | 'parameterized-scopes:v1'
    | 'docker'
    | 'docker:v1'
    | 'oid4vc-vci'
    | 'oid4vc-vci:v1'
    | 'client-types'
    | 'client-types:v1'
    | 'admin-fine-grained-authz:v1'
    | 'admin-fine-grained-authz:v2'
    | 'admin-fine-grained-authz'
  )[];
  workflowIntervalMs?: number;
  ldapSyncIntervalMs?: number;
  clientAdminOrigins?: readonly string[];
  clientJwksOrigins?: readonly string[];
  clientSectorOrigins?: readonly string[];
  clientRequestOrigins?: readonly string[];
  intentBindingOrigins?: readonly string[];
  cibaAuthenticationChannel?: string;
  cibaNotificationOrigins?: readonly string[];
  identityProviderOrigins?: readonly string[];
  kubernetesClusters?: readonly KubernetesClusterOptions[];
  sendEmail?: EmailSender;
  ldapOrigins?: readonly string[];
  ldapTlsCa?: readonly (string | Buffer)[];
  smtpTokenOrigins?: readonly string[];
  smtpTlsCa?: readonly (string | Buffer)[];
  storage?: Storage;
  importRealm?: RealmLocation;
  consoleDirectory?: string;
  bootstrapAdmin?: { username: string; password: string };
  hostname?: string;
  host?: string;
  port?: number;
  https?: HttpsOptions;
  x509CertificateLookup?: X509LookupOptions;
  /** Enable proxy-aware authentication conditions for explicit network peers. */
  proxyHeaders?: 'forwarded' | 'xforwarded';
  proxyTrustedAddresses?: readonly string[];
  management?: ManagementOptions;
  oidc?: OidcOptions;
  onError?: (error: unknown) => void;
}
function hostnameUrl(value?: string) {
  const hostname = value ? new URL(value) : undefined;
  if (
    hostname &&
    (hostname.pathname !== '/' ||
      hostname.username ||
      hostname.password ||
      hostname.search ||
      hostname.hash ||
      (hostname.protocol !== 'https:' &&
        !(hostname.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(hostname.hostname))))
  )
    throw Error('Use an HTTPS origin or a loopback HTTP origin');
  return hostname;
}
export async function createKeycloakServer(options: ServerOptions = {}) {
  const { fineGrained, clientTypes } = realmFeatures(options);
  const syncInterval = options.ldapSyncIntervalMs ?? 5000;
  if (!Number.isSafeInteger(syncInterval) || syncInterval < 0 || syncInterval > 2147483647)
    throw Error('Invalid LDAP sync interval');
  const interval = options.workflowIntervalMs ?? 500;
  if (!Number.isSafeInteger(interval) || interval < 0 || interval > 2147483647)
    throw Error('Invalid workflow interval');
  const channel = options.cibaAuthenticationChannel;
  if (channel !== undefined) {
    const url = new URL(channel);
    approvedOrigins([url.origin]);
    if (url.username || url.password || url.hash || !['https:', 'http:'].includes(url.protocol))
      throw Error('Invalid CIBA channel URL');
  }
  const ciba = {
    ...(channel ? { channel } : {}),
    notificationOrigins: approvedOrigins(options.cibaNotificationOrigins ?? []),
  };
  const ldap = {
    endpoints: new Set((options.ldapOrigins ?? []).map(ldapEndpoint)),
    ...(options.ldapTlsCa ? { ca: options.ldapTlsCa } : {}),
  };
  const mailDelivery = {
    sender: options.sendEmail,
    tokens: new SmtpTokens(approvedOrigins(options.smtpTokenOrigins ?? [])),
    ca: options.smtpTlsCa,
  };
  const adminOrigins = approvedOrigins(options.clientAdminOrigins ?? []);
  const jwksOrigins = approvedOrigins(options.clientJwksOrigins ?? []);
  const sectorOrigins = approvedOrigins(options.clientSectorOrigins ?? []);
  const intentOrigins = approvedOrigins(options.intentBindingOrigins ?? []);
  const requestOrigins = approvedOrigins(options.clientRequestOrigins ?? []);
  const origins = approvedOrigins(options.identityProviderOrigins ?? []);
  const clusters = new KubernetesMetadata(origins, options.kubernetesClusters);
  const host = options.host ?? '127.0.0.1',
    port = options.port ?? (options.https ? 8443 : 8080);
  const local = ['127.0.0.1', 'localhost', '::1'].includes(host);
  const hostname = hostnameUrl(options.hostname);
  if (!local && hostname?.protocol !== 'https:')
    throw Error('Set an HTTPS hostname for a non-loopback listener');
  if (options.https && hostname?.protocol === 'http:')
    throw Error('Use an HTTPS hostname for the HTTPS listener');
  const tls = options.https ? httpsListener(options.https, options.ldapTlsCa) : undefined;
  const forwarded = options.x509CertificateLookup
    ? forwardedCertificates(options.x509CertificateLookup, options.https, options.ldapTlsCa)
    : undefined;
  const markProxy = proxyTrust(options.proxyHeaders, options.proxyTrustedAddresses ?? []);
  const app = Fastify({
    ...(tls ? { https: tls.options } : {}),
    bodyLimit: 1024 * 1024,
    requestTimeout: 30000,
    exposeHeadRoutes: false,
  });
  const db = await connect(
    options.storage ?? { type: 'sqlite', filename: ':memory:' },
    options.oidc?.clientAuthFederated !== false,
  );
  // Top-level transactions inherit the LDAP connection settings.
  db.userParams.ldap = ldap;
  configureFeatures(db, options, fineGrained, clusters);
  let base = hostname?.origin ?? '';
  try {
    configurePasswordLists(db, options.passwordBlacklist);
    await configureKeyStores(db, options.javaKeyStores ?? {});
    const monitor = management(app, db, host, options.https, options.management);
    if (options.importRealm)
      await readRealms(
        db,
        options.importRealm,
        { typesEnabled: clientTypes, fineGrained, sectorOrigins, hostname: hostname?.origin },
        true,
      );
    if (!(await realmByName(db, 'master'))) {
      const credentials = options.bootstrapAdmin;
      if (!credentials?.username || !credentials.password)
        throw Error(
          'Set KC_BOOTSTRAP_ADMIN_USERNAME and KC_BOOTSTRAP_ADMIN_PASSWORD for the initial startup',
        );
      const key = await realmKeys('master');
      await db.transaction(async (tx) => {
        const dir = await createRealm(tx, { realm: 'master', enabled: true }, key);
        const user = await dir.user({
          username: credentials.username,
          enabled: true,
          credentials: [{ type: 'password', value: credentials.password }],
        });
        const role = found(await dir.byName('role', 'admin'), 'Admin role');
        await dir.link(user.id, role.id);
      });
    }
    const dummy = await passwordHash(random());
    app.addContentTypeParser(
      'application/yaml',
      { parseAs: 'string', bodyLimit: 262144 },
      (req, body, done) => {
        if (!/^\/admin\/realms\/[^/]+\/workflows(?:\/[^/?]+)?\/?(?:\?|$)/.test(req.url))
          return done(new HttpError(415, 'Unsupported media type'));
        done(null, body);
      },
    );
    const parseJSON = app.getDefaultJsonParser('error', 'error');
    app.removeContentTypeParser('application/json');
    app.addContentTypeParser('application/json', { parseAs: 'string' }, (req, body: string, done) => {
      if (req.method === 'POST' && body === '' && /^\/admin\/realms\/[^/]+\/workflows\//.test(req.url))
        return done(null, undefined);
      // The account console sends an empty DELETE with a JSON content type.
      if (req.method === 'DELETE' && body === '') return done(null, undefined);
      if (
        req.method === 'POST' &&
        body === '' &&
        /^\/admin\/realms\/[^/]+\/(?:clients\/[^/]+\/)?push-revocation\/?(?:\?|$)/.test(req.url)
      )
        return done(null, undefined);
      // The admin client sends provider aliases and member IDs as bare strings.
      if (
        req.method === 'POST' &&
        /^\/admin\/realms\/[^/]+\/organizations\/[^/]+\/identity-providers\/?(?:\?|$)/.test(req.url) &&
        /^\s*[\p{L}\p{N}_.~-]+\s*$/u.test(body)
      )
        return done(null, body.trim());
      if (
        req.method === 'POST' &&
        /^\/admin\/realms\/[^/]+\/organizations\/[^/]+\/members\/?(?:\?|$)/.test(req.url) &&
        /^\s*[a-f0-9-]{36}\s*$/i.test(body)
      )
        return done(null, body.trim());
      parseJSON(req, body, done);
    });
    app.addContentTypeParser(
      ['application/xml', 'application/samlmetadata+xml'],
      { parseAs: 'string' },
      (req, body: string, done) => {
        if (
          !/\/(client-description-converter|clients-registrations\/saml2-entity-descriptor)\/?(?:\?|$)/.test(
            req.url,
          )
        )
          return done(new HttpError(415, 'Unsupported media type'));
        done(null, body);
      },
    );
    app.addContentTypeParser(
      ['text/xml', 'application/soap+xml'],
      { parseAs: 'string', bodyLimit: 131072 },
      (req, body: string, done) => {
        if (req.method !== 'POST' || !/^\/realms\/[^/]+\/protocol\/saml\/resolve\/?(?:\?|$)/.test(req.url))
          return done(new HttpError(415, 'Unsupported media type'));
        done(null, body);
      },
    );
    await app.register(cookie);
    await app.register(formbody);
    app.addContentTypeParser(
      'multipart/form-data',
      { parseAs: 'buffer', bodyLimit: 262144 },
      async (req: FastifyRequest, body: Buffer) => {
        const certificate =
          /^\/admin\/realms\/[^/]+\/clients\/[^/]+\/certificates\/[^/]+\/upload(-certificate)?\/?(?:\?|$)/.test(
            req.url,
          );
        const invitation =
          /^\/admin\/realms\/[^/]+\/organizations\/[^/]+\/members\/invite-(existing-)?user\/?(?:\?|$)/.test(
            req.url,
          );
        const providerForm =
          /^\/admin\/realms\/[^/]+\/identity-provider\/(?:import-config|upload-certificate)\/?(?:\?|$)/.test(
            req.url,
          );
        if (req.method !== 'POST' || (!invitation && !certificate && !providerForm))
          fail(415, 'Unsupported form');
        if (invitation && body.length > 16384) fail(413, 'Invitation form is too large');
        const data: Record<string, string> = Object.create(null);
        const fields = await new Response(new Uint8Array(body), {
          headers: { 'content-type': req.headers['content-type']! },
        })
          .formData()
          .catch(() => fail(400, 'Invalid form'));
        if (certificate || providerForm) return fields;
        for (const [key, value] of fields) {
          if (typeof value !== 'string' || Object.hasOwn(data, key)) fail(400, 'Invalid invitation field');
          data[key] = value;
        }
        return data;
      },
    );
    app.addHook('onRequest', async (req, reply) => {
      markProxy(req);
      reply.headers({
        'cache-control': 'no-store',
        pragma: 'no-cache',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
        'x-frame-options': 'DENY',
        'content-security-policy':
          "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
      });
      if (options.oidc?.requireDPoPNonce) requireNonce(req);
      tls?.capture(req);
      if (forwarded) await forwarded(req);
    });
    const callbacks = new WeakMap<FastifyRequest, LogoutBatch>();
    function logoutBatch(req: FastifyRequest) {
      // A same-server broker can request logout even when no application origins are configured.
      const batch = new LogoutBatch(db, base, adminOrigins, options.onError, origins, jwksOrigins);
      callbacks.set(req, batch);
      return batch;
    }
    app.addHook('onSend', async (req, _reply, payload) => {
      await callbacks.get(req)?.send();
      return payload;
    });
    app.setErrorHandler((e, _req, reply) => {
      const error = e as Error & { code?: string; statusCode?: number };
      if (error instanceof NonceChallenge) return error.respond(db, _req, reply);
      if (error instanceof ClientTypeError)
        return reply.code(400).send({ errorMessage: error.message, params: error.params });
      if (error instanceof ProfileError) return reply.code(error.status).send(error.response());
      if (error instanceof HttpError) {
        if (error.status === 401)
          reply.header(
            'WWW-Authenticate',
            error.oauth === 'invalid_client'
              ? 'Basic realm="clients"'
              : /^DPoP /i.test(_req.headers.authorization ?? '')
                ? 'DPoP'
                : 'Bearer',
          );
        return reply
          .code(error.status)
          .send(
            error.oauth
              ? { error: error.oauth, error_description: error.message }
              : { errorMessage: error.message },
          );
      }
      if (duplicate(error)) return reply.code(409).send({ errorMessage: 'Resource already exists' });
      if (error.statusCode && error.statusCode >= 400 && error.statusCode < 500)
        return reply.code(error.statusCode).send({ errorMessage: 'Invalid request' });
      options.onError?.(e);
      return reply.code(500).send({ errorMessage: 'Internal server error' });
    });
    consoleApi(app, db, () => base, clientTypes, fineGrained, options.oidc?.jwtAuthorizationGrant !== false);
    if (options.consoleDirectory) await registerConsoles(app, db, () => base, options.consoleDirectory);
    app.route({
      method: ['GET', 'POST', 'PUT', 'DELETE'],
      url: '/admin/realms*',
      handler: async (req, reply) => {
        const tail = req.url.split('?', 1)[0]!.slice('/admin/realms'.length);
        if (tail && !tail.startsWith('/')) fail(404, 'Unknown resource');
        const path = tail.replace(/^\//, '').replace(/\/$/, '');
        let parts: string[];
        try {
          parts = path ? path.split('/').map(decodeURIComponent) : [];
        } catch {
          fail(400, 'Invalid administrative path');
        }
        if (parts.some((segment) => !segment || segment === '.' || segment === '..'))
          fail(404, 'Unknown resource');
        const batch = logoutBatch(req);
        const execute = () =>
          db.transaction((tx) =>
            admin(
              req,
              reply,
              tx,
              base,
              parts,
              mailDelivery,
              origins,
              clientTypes,
              fineGrained,
              batch,
              sectorOrigins,
              ldap,
            ),
          );
        const directorySearch =
          req.method === 'GET' &&
          ldap.endpoints.size > 0 &&
          (parts[1] === 'users' || parts.at(-1) === 'members' || parts.at(-1) === 'users');
        const output = await (directorySearch ? retryDirectoryRead(execute) : execute());
        if (output instanceof KeyCacheReset) {
          output.apply(origins, jwksOrigins);
          return reply.send();
        }
        if (output instanceof AdapterNotifications) return output.send(adminOrigins);
        if (output === null) return reply.send();
        return output;
      },
    });
    for (const url of ['/realms/:realm', '/realms/:realm/*'])
      app.route({
        method: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
        url,
        handler: async (req, reply) => {
          const { realm: name, '*': path = '' } = req.params as { realm: string; '*'?: string };
          const realm = found(await realmByName(db, name), 'Realm');
          return oidc(
            req,
            reply,
            new Tokens(
              new Directory(db, realm, logoutBatch(req), sectorOrigins, undefined, ldap),
              base + '/realms/' + encodeURIComponent(name),
              mailDelivery,
              origins,
              jwksOrigins,
              req.ip,
              requestOrigins,
              intentOrigins,
              ciba,
              req.headers['user-agent'],
            ),
            path,
            dummy,
            options.oidc,
          );
        },
      });
    const cleanup = async () => {
      await purgeEvents(db);
      await db('devices')
        .where('expires', '<', now() - 120)
        .del();
      for (const table of ['sessions', 'tickets', 'revoked', 'otp_uses', 'uma_refresh'])
        await db(table).where('expires', '<=', now()).del();
    };
    await cleanup();
    const timer = setInterval(() => cleanup().catch((error) => options.onError?.(error)), 60000).unref();
    const drain = workflowRunner(db, () => base, mailDelivery, options.onError);
    let syncTimer: NodeJS.Timeout | undefined;
    let syncing: Promise<number> | undefined;
    const runLdapSync = () => {
      if (!base) throw Error('Listen before running directory sync');
      return (syncing ??= runDirectories(db, ldap, options.onError).finally(() => {
        syncing = undefined;
      }));
    };
    let worker: NodeJS.Timeout | undefined;
    let pending: Promise<number> | undefined;
    const runWorkflows = () => {
      if (!base) throw Error('Listen before running workflows');
      return (pending ??= drain().finally(() => {
        pending = undefined;
      }));
    };
    app.addHook('onClose', async () => {
      mailDelivery.tokens.clear();
      clearInterval(syncTimer);
      clearInterval(worker);
      clearInterval(timer);
      try {
        await Promise.all([pending, syncing, monitor.close()]);
      } finally {
        await db.destroy();
      }
    });
    await app.ready();
    let closing: Promise<void> | undefined;
    const close = () => {
      if (!closing) {
        monitor.drain();
        closing = app.close();
      }
      return closing;
    };
    return {
      runWorkflows,
      runLdapSync,
      get managementAddress() {
        return monitor.address;
      },
      async listen() {
        const address = await app.listen({ host, port });
        base = hostname?.origin ?? address;
        try {
          await monitor.listen();
        } catch (error) {
          await app.close();
          throw error;
        }
        if (syncInterval && ldap.endpoints.size)
          syncTimer = setInterval(() => {
            if (!syncing) void runLdapSync().catch((error) => options.onError?.(error));
          }, syncInterval).unref();
        if (interval)
          worker = setInterval(() => {
            if (!pending) void runWorkflows().catch((error) => options.onError?.(error));
          }, interval).unref();
        return address;
      },
      close,
      [Symbol.asyncDispose]: close,
    };
  } catch (error) {
    await db.destroy();
    throw error;
  }
}

function realmFeatures(options: ServerOptions) {
  const fineGrained =
    options.adminFineGrainedAuthz !== false && !!options.features?.includes('admin-fine-grained-authz:v1');
  if (
    fineGrained &&
    options.features?.some((f) => f === 'admin-fine-grained-authz:v2' || f === 'admin-fine-grained-authz')
  )
    throw new Error('Select a single admin-fine-grained-authz version');
  const clientTypes = options.features?.some((f) => f === 'client-types' || f === 'client-types:v1') ?? false;

  return { fineGrained, clientTypes };
}
function configureFeatures(
  db: DB,
  options: ServerOptions,
  fineGrained: boolean,
  clusters: KubernetesMetadata,
) {
  if (!fineGrained && options.adminFineGrainedAuthz !== false) enableAdminV2(db);
  enableFederation(db, options.oidc, clusters);
  if (options.features?.some((f) => f === 'parameterized-scopes' || f === 'parameterized-scopes:v1'))
    enableParameters(db);
  if (options.features?.some((f) => f === 'oid4vc-vci' || f === 'oid4vc-vci:v1'))
    enableVerifiableCredentials(db);
  if (options.features?.some((f) => f === 'docker' || f === 'docker:v1'))
    enableDocker(db, options.dockerDefaultAllowAll === true);
}
export type { RealmExport, RealmImport, UserExportStrategy, RealmFileResult } from './realm/realm-files.js';
export async function migrateRealms(
  options: ServerOptions & { storage: Storage },
  command: { action: 'import'; options: RealmImport } | { action: 'export'; options: RealmExport },
) {
  const { fineGrained, clientTypes } = realmFeatures(options);
  const storage = options.storage;
  if (storage.type === 'sqlite' && storage.filename === ':memory:')
    throw Error('Offline migration requires persistent storage');
  if (
    storage.type === 'sqlite' &&
    command.action === 'export' &&
    command.options.file &&
    resolve(storage.filename) === resolve(command.options.file)
  )
    throw Error('Choose an export file separate from the database');
  const clusters = new KubernetesMetadata(
    approvedOrigins(options.identityProviderOrigins ?? []),
    options.kubernetesClusters,
  );
  const db = await connect(storage, options.oidc?.clientAuthFederated !== false);
  try {
    configurePasswordLists(db, options.passwordBlacklist);
    db.userParams.ldap = { endpoints: new Set((options.ldapOrigins ?? []).map(ldapEndpoint)) };
    configureFeatures(db, options, fineGrained, clusters);
    return command.action === 'export'
      ? await writeRealms(db, command.options, storage.type === 'sqlite' ? storage.filename : undefined)
      : await readRealms(db, command.options, {
          hostname: hostnameUrl(options.hostname)?.origin,
          typesEnabled: clientTypes,
          fineGrained,
          sectorOrigins: approvedOrigins(options.clientSectorOrigins ?? []),
        });
  } finally {
    await db.destroy();
  }
}
