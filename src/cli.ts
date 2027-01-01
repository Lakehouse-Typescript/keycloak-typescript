#!/usr/bin/env node
import { realmFileCommand } from './realm/realm-file-cli.js';
import { HttpError } from './http.js';
import { fromEnvironment } from './observability/management.js';
import { getCACertificates } from 'node:tls';
import { createRequire } from 'node:module';
import { basename, join } from 'node:path';
import { readFileSync, statSync, readdirSync, existsSync } from 'node:fs';
import { lookupProviders } from './certificates/x509-proxy.js';
import {
  type ServerOptions,
  type HttpsOptions,
  type KubernetesClusterOptions,
  type Storage,
  type X509LookupOptions,
} from './index.js';
const invokedName = process.argv[1]?.split(/[\\/]/).pop();
const cliName =
  invokedName === 'keycloak-ts' || invokedName === 'keycloak-typescript' ? invokedName : 'keycloak';
if (process.argv.length === 3 && process.argv[2] === '--version') {
  const { version } = createRequire(import.meta.url)('../package.json') as { version: string };
  console.log(version);
  process.exit(0);
}
if (process.argv[2] === 'help' || process.argv.slice(2).some((arg) => ['--help', '-h'].includes(arg))) {
  console.log(`Usage: ${cliName} [install-consoles]
       ${cliName} [start | start-dev] [--import-realm]
       ${cliName} export [--realm NAME] [--dir DIR | --file FILE] [--users STRATEGY] [--users-per-file N]
       ${cliName} import [--dir DIR | --file FILE] [--realm NAME] [--override true|false]

Directory user strategies include different_files (default), same_file, realm_file and skip.
Startup reads data/import and skips existing realms. Offline import replaces existing realms by default.
Offline exports contain private credentials. Store them in a protected directory.

Start the identity server or install the browser consoles.
Set KC_HTTP_HOST and KC_HTTP_PORT to select the listening address.
Set KC_METRICS_ENABLED=true and KC_HTTP_MANAGEMENT_PORT to expose metrics.
Set KC_HTTPS_CERTIFICATE_FILE and KC_HTTPS_CERTIFICATE_KEY_FILE for HTTPS.
Use KC_HTTPS_PORT, KC_HTTPS_CLIENT_AUTH and KC_TRUSTSTORE_PATHS to configure TLS.
Set KC_HTTPS_CRL_FILES and KC_HTTPS_REVOCATION_ORIGINS for certificate status checks.
Set KC_SPI_X509CERT_LOOKUP__PROVIDER to enable certificate forwarding from trusted proxies.

Options:
  -h, --help  Show this help
  --version   Print the installed version

Example:
  KC_HTTP_HOST=127.0.0.1 KC_HTTP_PORT=8081 ${cliName} start-dev`);
  process.exit(0);
}
const env = process.env;
const consoleDirectory = env.KC_CONSOLE_DIR ?? 'data/consoles';
let command;
try {
  if (process.argv[2] === 'install-consoles' && process.argv.length > 3)
    throw Error('Unexpected argument ' + process.argv[3]);
  command = realmFileCommand(process.argv.slice(2), env);
} catch (error) {
  console.error(
    cliName +
      ': ' +
      (error instanceof Error ? error.message : 'Invalid arguments') +
      '. Run ' +
      cliName +
      ' --help for usage.',
  );
  process.exit(2);
}
if (process.argv[2] === 'install-consoles') {
  const { installConsoles } = await import('./admin/consoles.js');
  await installConsoles(consoleDirectory);
  console.log('Installed Keycloak browser resources in ' + consoleDirectory);
  process.exit(0);
}
const { createKeycloakServer, migrateRealms } = await import('./index.js');
const vendor = env.KC_DB ?? 'sqlite';
function storage(): Storage {
  if (vendor === 'sqlite') return { type: 'sqlite', filename: env.KC_DB_URL ?? 'data/keycloak.sqlite' };
  if ((vendor === 'postgres' || vendor === 'mysql') && env.KC_DB_URL)
    return { type: vendor, url: env.KC_DB_URL };
  throw Error('Choose sqlite, postgres or mysql and set KC_DB_URL');
}
function trustCertificates() {
  const paths =
    env.KC_TRUSTSTORE_PATHS?.split(',')
      .map((p) => p.trim())
      .filter(Boolean) ?? [];
  return paths
    .flatMap((path) =>
      statSync(path).isDirectory()
        ? readdirSync(path, { recursive: true, encoding: 'utf8' })
            .filter((name) => /\.(pem|crt|cer)$/i.test(name))
            .map((name) => join(path, name))
        : [path],
    )
    .map((path) => readFileSync(path));
}
const list = (name: string) =>
  (env[name] ?? '')
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean);
function clusterOptions(): KubernetesClusterOptions[] {
  const file = env.KC_KUBERNETES_CLUSTERS_FILE;
  const names = [
    'KC_KUBERNETES_ISSUER',
    'KC_KUBERNETES_API_SERVER',
    'KC_KUBERNETES_TOKEN_FILE',
    'KC_KUBERNETES_CA_FILE',
    'KC_KUBERNETES_JWKS_URL',
    'KC_KUBERNETES_JWKS_CA_FILE',
    'KC_KUBERNETES_REALMS',
  ];
  const single = names.some((name) => env[name] !== undefined);
  if (file) {
    if (single) throw Error('Choose the Kubernetes cluster file or individual settings');
    try {
      const clusters: unknown = JSON.parse(readFileSync(file, 'utf8'));
      const allowed = new Set([
        'issuer',
        'apiServer',
        'tokenFile',
        'caFile',
        'jwksUrl',
        'jwksCaFile',
        'realms',
      ]);
      if (
        !Array.isArray(clusters) ||
        clusters.some(
          (c) =>
            !c ||
            typeof c !== 'object' ||
            typeof c.issuer !== 'string' ||
            Object.keys(c).some((k) => !allowed.has(k)),
        )
      )
        throw Error();
      return clusters;
    } catch {
      throw Error('Invalid KC_KUBERNETES_CLUSTERS_FILE');
    }
  }
  if (!single) return [];
  const issuer = env.KC_KUBERNETES_ISSUER;
  if (!issuer) throw Error('Set KC_KUBERNETES_ISSUER for the configured cluster');
  return [
    {
      issuer,
      ...(env.KC_KUBERNETES_API_SERVER !== undefined ? { apiServer: env.KC_KUBERNETES_API_SERVER } : {}),
      ...(env.KC_KUBERNETES_TOKEN_FILE !== undefined ? { tokenFile: env.KC_KUBERNETES_TOKEN_FILE } : {}),
      ...(env.KC_KUBERNETES_CA_FILE !== undefined ? { caFile: env.KC_KUBERNETES_CA_FILE } : {}),
      ...(env.KC_KUBERNETES_JWKS_URL !== undefined ? { jwksUrl: env.KC_KUBERNETES_JWKS_URL } : {}),
      ...(env.KC_KUBERNETES_JWKS_CA_FILE !== undefined ? { jwksCaFile: env.KC_KUBERNETES_JWKS_CA_FILE } : {}),
      ...(env.KC_KUBERNETES_REALMS !== undefined ? { realms: list('KC_KUBERNETES_REALMS') } : {}),
    },
  ];
}
function statusSources() {
  const files = list('KC_HTTPS_CRL_FILES');
  const crlFiles = Object.fromEntries(files.map((file) => [basename(file), file]));
  if (Object.keys(crlFiles).length !== files.length) throw Error('Use distinct CRL file names');
  return { crlFiles, revocationOrigins: list('KC_HTTPS_REVOCATION_ORIGINS') };
}

function proxyOptions(ca: Buffer[]): X509LookupOptions | undefined {
  const name = env.KC_SPI_X509CERT_LOOKUP__PROVIDER?.trim().toLowerCase();
  if (!name || name === 'default') return;
  const provider = lookupProviders.find((value) => value === name);
  if (!provider) throw Error('Unsupported KC_SPI_X509CERT_LOOKUP__PROVIDER');
  const setting = (option: string) =>
    env['KC_SPI_X509CERT_LOOKUP__' + provider.toUpperCase() + '__' + option];
  const flag = (option: string, fallback: boolean) => {
    const value = setting(option)?.toLowerCase();
    if (value === undefined) return fallback;
    if (!['true', 'false'].includes(value)) throw Error('Choose true or false for ' + option);
    return value === 'true';
  };
  const files = (name: string) => list(name).map((path) => readFileSync(path));
  const roots = files('KC_X509_CLIENT_CA_FILES');
  const lookup: X509LookupOptions = {
    provider,
    ca: roots.length ? roots : ca,
    intermediates: files('KC_X509_INTERMEDIATE_CERTIFICATE_FILES'),
    trustedProxyCertificates: files('KC_X509_PROXY_CERTIFICATE_FILES'),
    trustedAddresses: list('KC_PROXY_TRUSTED_ADDRESSES'),
    certificateChainLength: Number(setting('CERTIFICATE_CHAIN_LENGTH') ?? 1),
    certIsUrlEncoded: flag('CERT_IS_URL_ENCODED', true),
    trustProxyVerification: flag('TRUST_PROXY_VERIFICATION', false),
    ...statusSources(),
  };
  const client = setting('SSL_CLIENT_CERT'),
    chain = setting('SSL_CERT_CHAIN'),
    prefix = setting('SSL_CERT_CHAIN_PREFIX');
  if (client !== undefined) lookup.sslClientCert = client;
  if (chain !== undefined) lookup.sslCertChain = chain;
  if (prefix !== undefined) lookup.sslCertChainPrefix = prefix;
  return lookup;
}

function httpsOptions(ca: Buffer[], management = false): HttpsOptions | undefined {
  const prefix = management ? 'KC_HTTPS_MANAGEMENT_' : 'KC_HTTPS_';
  const cert = env[prefix + 'CERTIFICATE_FILE'],
    key = env[prefix + 'CERTIFICATE_KEY_FILE'],
    auth = env[prefix + 'CLIENT_AUTH'];
  if (management && !cert && !key && !auth) return;
  const clientAuth = auth ?? env.KC_HTTPS_CLIENT_AUTH;
  const passphrase =
    env[prefix + 'CERTIFICATE_KEY_FILE_PASSWORD'] ??
    env[prefix + 'KEY_STORE_PASSWORD'] ??
    (management && !cert ? env.KC_HTTPS_KEY_STORE_PASSWORD : undefined);
  if (!cert && !key && !env.KC_HTTPS_PORT && (!clientAuth || clientAuth === 'none') && !management) return;
  const certFile = cert ?? (!key && management ? env.KC_HTTPS_CERTIFICATE_FILE : undefined);
  const keyFile = key ?? (!cert && management ? env.KC_HTTPS_CERTIFICATE_KEY_FILE : undefined);
  if (!certFile || !keyFile)
    throw Error('Set both ' + prefix + 'CERTIFICATE_FILE and ' + prefix + 'CERTIFICATE_KEY_FILE');
  if (
    clientAuth !== undefined &&
    clientAuth !== 'none' &&
    clientAuth !== 'request' &&
    clientAuth !== 'required'
  )
    throw Error('Choose none, request or required for KC_HTTPS_CLIENT_AUTH');
  return {
    ...statusSources(),
    cert: readFileSync(certFile),
    key: readFileSync(keyFile),
    ...(ca.length ? { ca } : {}),
    ...(clientAuth ? { clientAuth } : {}),
    ...(passphrase ? { passphrase } : {}),
  };
}
const username = env.KC_BOOTSTRAP_ADMIN_USERNAME,
  password = env.KC_BOOTSTRAP_ADMIN_PASSWORD;
try {
  const nonce = env.KC_DPOP_NONCE_REQUIRED?.toLowerCase();
  if (nonce !== undefined && nonce !== 'true' && nonce !== 'false')
    throw Error('Set KC_DPOP_NONCE_REQUIRED to true or false');
  const ca = trustCertificates();
  const https = httpsOptions(ca);
  const x509CertificateLookup = proxyOptions(ca);
  const proxyHeaders = env.KC_PROXY_HEADERS || undefined;
  if (proxyHeaders !== undefined && proxyHeaders !== 'forwarded' && proxyHeaders !== 'xforwarded')
    throw Error('Choose forwarded or xforwarded for KC_PROXY_HEADERS');
  const management = fromEnvironment(env);
  const managementTls = httpsOptions(ca, true);
  if (managementTls) management.https = managementTls;
  const disabled = new Set((env.KC_FEATURES_DISABLED ?? '').split(',').map((s) => s.trim()));
  const enabled = (name: string) => !disabled.has(name) && !disabled.has(name + ':v1');
  const config: ServerOptions & { storage: Storage } = {
    ...(command?.action === 'start' && command.importRealm
      ? { importRealm: { dir: env.KC_IMPORT_DIR ?? 'data/import' } }
      : {}),
    ...(https ? { https } : {}),
    ...(x509CertificateLookup ? { x509CertificateLookup } : {}),
    ...(proxyHeaders ? { proxyHeaders, proxyTrustedAddresses: list('KC_PROXY_TRUSTED_ADDRESSES') } : {}),
    ...(existsSync(consoleDirectory) ? { consoleDirectory } : {}),
    storage: storage(),
    management,
    oidc: {
      requireDPoPNonce: nonce === 'true',
      jwtAuthorizationGrant: enabled('jwt-authorization-grant'),
      clientAuthFederated: enabled('client-auth-federated'),
      kubernetesServiceAccounts: enabled('kubernetes-service-accounts'),
      allowUserinfoWithLightweightAccessToken:
        env.KC_SPI_LOGIN_PROTOCOL__OPENID_CONNECT__ALLOW_USERINFO_WITH_LIGHTWEIGHT_ACCESS_TOKEN?.toLowerCase() ===
        'true',
      allowTokenIntrospectionWithoutAudienceCheck:
        env.KC_SPI_LOGIN_PROTOCOL__OPENID_CONNECT__ALLOW_TOKEN_INTROSPECTION_WITHOUT_AUDIENCE_CHECK?.toLowerCase() ===
        'true',
    },
    javaKeyStores: {
      ...(env.KC_KEYTOOL_PATH ? { keytool: env.KC_KEYTOOL_PATH } : {}),
      ...(env.KC_BCPROV_JAR ? { bouncyCastleProvider: env.KC_BCPROV_JAR } : {}),
    },
    dockerDefaultAllowAll: env.KC_DOCKER_DEFAULT_ALLOW_ALL?.toLowerCase() === 'true',
    adminFineGrainedAuthz:
      !disabled.has('admin-fine-grained-authz') && !disabled.has('admin-fine-grained-authz:v2'),
    features: (env.KC_FEATURES ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(
        (s) =>
          enabled('parameterized-scopes') ||
          !(s === 'parameterized-scopes' || s === 'parameterized-scopes:v1'),
      )
      .filter((s) => enabled('admin-fine-grained-authz') || s !== 'admin-fine-grained-authz:v1')
      .filter((s) => enabled('oid4vc-vci') || !(s === 'oid4vc-vci' || s === 'oid4vc-vci:v1'))
      .filter((s) => enabled('docker') || !(s === 'docker' || s === 'docker:v1'))
      .filter(
        (s) =>
          s === 'docker' ||
          s === 'docker:v1' ||
          s === 'oid4vc-vci' ||
          s === 'oid4vc-vci:v1' ||
          s === 'parameterized-scopes' ||
          s === 'parameterized-scopes:v1' ||
          s === 'client-types' ||
          s === 'client-types:v1' ||
          s === 'admin-fine-grained-authz' ||
          s === 'admin-fine-grained-authz:v2' ||
          s === 'admin-fine-grained-authz:v1',
      ),
    passwordBlacklist: {
      directory:
        env.KC_SPI_PASSWORD_POLICY__PASSWORD_BLACKLIST__BLACKLISTS_PATH ?? 'data/password-blacklists',
      checkIntervalSeconds: Number(
        env.KC_SPI_PASSWORD_POLICY__PASSWORD_BLACKLIST__CHECK_INTERVAL_SECONDS ?? 60,
      ),
      falsePositiveProbability: Number(
        env.KC_SPI_PASSWORD_POLICY__PASSWORD_BLACKLIST__FALSE_POSITIVE_PROBABILITY ?? 0.0001,
      ),
    },
    workflowIntervalMs: Number(env.KC_WORKFLOW_INTERVAL_MS ?? 500),
    ldapSyncIntervalMs: Number(env.KC_LDAP_SYNC_INTERVAL_MS ?? 5000),
    ldapOrigins: (env.KC_LDAP_ORIGINS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    ...(ca.length ? { ldapTlsCa: [...getCACertificates(), ...ca] } : {}),
    smtpTokenOrigins: (env.KC_SMTP_TOKEN_ORIGINS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    ...(ca.length ? { smtpTlsCa: [...getCACertificates(), ...ca] } : {}),
    clientAdminOrigins: (env.KC_CLIENT_ADMIN_ORIGINS ?? '')
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean),
    clientSectorOrigins: (env.KC_CLIENT_SECTOR_ORIGINS ?? '')
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean),
    ...(env.KC_SPI_CIBA_AUTH_CHANNEL__CIBA_HTTP_AUTH_CHANNEL__HTTP_AUTHENTICATION_CHANNEL_URI
      ? {
          cibaAuthenticationChannel:
            env.KC_SPI_CIBA_AUTH_CHANNEL__CIBA_HTTP_AUTH_CHANNEL__HTTP_AUTHENTICATION_CHANNEL_URI,
        }
      : {}),
    cibaNotificationOrigins: (env.KC_CIBA_NOTIFICATION_ORIGINS ?? '')
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean),
    intentBindingOrigins: (env.KC_INTENT_BINDING_ORIGINS ?? '')
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean),
    clientRequestOrigins: (env.KC_CLIENT_REQUEST_ORIGINS ?? '')
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean),
    clientJwksOrigins: (env.KC_CLIENT_JWKS_ORIGINS ?? '')
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean),
    kubernetesClusters: clusterOptions(),
    identityProviderOrigins: (env.KC_IDENTITY_PROVIDER_ORIGINS ?? '')
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean),
    host: env.KC_HTTP_HOST ?? '127.0.0.1',
    port: Number(https ? (env.KC_HTTPS_PORT ?? 8443) : (env.KC_HTTP_PORT ?? 8080)),
    ...(env.KC_HOSTNAME ? { hostname: env.KC_HOSTNAME } : {}),
    ...(username && password ? { bootstrapAdmin: { username, password } } : {}),
    onError: (error) => console.error('Request failed', error instanceof Error ? error.name : 'unknown'),
  };
  if (command && command.action !== 'start') {
    const result = await migrateRealms(config, command);
    console.log(JSON.stringify(result));
    process.exitCode = 0;
  } else {
    const server = await createKeycloakServer(config);
    try {
      console.log('Listening on ' + (await server.listen()));
      if (server.managementAddress) console.log('Management listening on ' + server.managementAddress);
      for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => void server.close());
    } catch (error) {
      await server.close();
      throw error;
    }
  }
} catch (error) {
  const offline = command?.action === 'import' || command?.action === 'export' || command?.importRealm;
  console.error(
    offline && !(error instanceof HttpError)
      ? 'Realm migration failed. Check the database and file paths.'
      : error instanceof Error
        ? error.message
        : 'Startup failed',
  );
  process.exitCode = 1;
}
