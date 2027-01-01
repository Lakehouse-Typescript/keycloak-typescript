# Keycloak server configuration and operation

[Project overview](README.md) · [Quick start](README.md#quick-start) · [CLI](README.md#command-line) · [Features](FEATURES.md)

- [Local server options](#local-server-options)
- [Move realms and users offline](#move-realms-and-users-offline)
- [Move realm configuration](#move-realm-configuration)
- [Realm operations](#realm-operations)
- [Embed the server](#embed-the-server)
- [Monitor the server](#monitor-the-server)
- [Configuration](#configuration)
- [Development](#development)
- [License](#license)

## Local server options

The installed command is `keycloak`. Its aliases are `keycloak-ts` and `keycloak-typescript`.

For a server with just the HTTP APIs and sign-in forms, use `npm run build` in place of the console installation step. The CLI loads the consoles whenever their asset directory is present.

Use the [account console](http://127.0.0.1:8080/realms/master/account/) to edit your administrator profile.

## Move realms and users offline

Stop the servers using the source and destination databases, and take a database backup before replacing any realm. Use a dedicated private directory for each export. Offline files include password hashes, OTP keys, recovery code hashes and client credentials. Keep them encrypted in transit and at rest.

The following commands move one realm between two SQLite files. Set `KC_DB` and `KC_DB_URL` for PostgreSQL or MySQL. From a source checkout you can run `node dist/cli.js` in place of `keycloak` after building.

```sh
KC_DB_URL=data/source.sqlite keycloak export --realm workspace --dir data/transfer --users-per-file 50
KC_DB_URL=data/destination.sqlite keycloak import --dir data/transfer --override false
```

The first command writes `workspace-realm.json` and numbered files such as `workspace-users-0.json`. The second preserves any existing destination realm. **Offline import replaces matching realms by default.** Set `--override false` to keep them. Each operation prints a JSON summary with the processed and skipped realms and the user count.

For a single JSON document, use `keycloak export --realm workspace --file data/workspace.json` and `keycloak import --file data/workspace.json --override false`. Omitting `--realm` exports all realms, including `master`. The file contains an array when exporting all realms.

| Directory option | Output |
| --- | --- |
| `--users different_files` | Numbered user files, 50 users each by default |
| `--users same_file` | A separate user file per populated realm |
| `--users realm_file` | Users inside the realm file |
| `--users skip` | Realm configuration with user records and memberships omitted |

To seed realms at startup, put JSON files in `data/import` or set `KC_IMPORT_DIR`, then run `keycloak start --import-realm`. Startup always preserves existing realms. Supply bootstrap settings on the first start when the import leaves `master` to be created locally.

An embedded application can use the same importer before starting a server.

```ts
import { migrateRealms } from 'keycloak-protocol';

const result = await migrateRealms(
  { storage: { type: 'sqlite', filename: 'data/destination.sqlite' } },
  { action: 'import', options: { dir: 'data/transfer', override: false } },
);
console.log(result.realms, result.skipped, result.users);
```

Passkeys and security keys keep their original relying party ID. For Java files with an empty relying party policy, supply the original origin through `KC_HOSTNAME`. Recovery sets keep their next unused code number. Regenerate older TypeScript sets tied to a local credential ID before export.

The [migration guide](docs/compatibility.md#offline-realm-files) describes supported credentials, organization data and restore checks. For configuration with masked credentials, use the administration API below.

## Move realm configuration

Use the official admin client to export settings from one server and create the realm on another. Select clients and groups explicitly to include their roles and mappings.

```js
const realm = 'workspace'
const settings = await source.realms.export({
  realm,
  exportClients: true,
  exportGroupsAndRoles: true,
})
await destination.realms.create(settings)
```

The export transfers realm configuration. To complete the move, provision users separately, issue fresh application credentials and configure SMTP and identity-provider secrets on the destination. Update application URLs and issuer trust for the destination server. Keep the export private because custom attributes, mapper settings and URLs can contain sensitive data.

To add resources to an existing realm, use a partial import. This example adds a group hierarchy and looks up a nested group by its full path.

```js
const report = await destination.realms.partialImport({
  realm,
  rep: {
    ifResourceExists: 'SKIP',
    groups: [{
      name: 'HQ',
      path: '/HQ',
      subGroups: [{ name: 'Data', path: '/HQ/Data' }],
    }],
  },
})
const team = await destination.realms.getGroupByPath({ realm, path: '/HQ/Data' })
```

Use `FAIL` to roll back the batch on a conflict, `SKIP` to keep existing resources or `OVERWRITE` to replace them. Replacement can change IDs and remove existing memberships, assignments and sessions. Include the relationships you want to restore in the same batch. The [transfer workflow](test/transfer-contract.mjs) shows how to import clients, roles, groups, users and identity providers together.

## Realm operations

### Let users choose a language

Enable internationalization and add at least two supported languages to show the language menu on the sign-in and registration pages.

```ts
await admin.realms.update(
  { realm: 'teams' },
  {
    internationalizationEnabled: true,
    supportedLocales: ['en', 'de', 'de-AT', 'fr'],
    defaultLocale: 'en',
  },
);
await admin.realms.addLocalization(
  { realm: 'teams', selectedLocale: 'de', key: 'doLogIn' },
  'Anmelden',
);
```

An application can request a starting language with `ui_locales=fr%20de`. A choice in the language menu takes precedence. The **Update User Locale** action saves that selection in the user’s `locale` attribute after authentication. Disable the action to keep new selections in the current browser. An existing profile preference still applies once the user signs in.

With the [consoles installed](README.md#start-locally), sign-in forms can use the bundled Keycloak messages. The localization API provides [realm-specific overrides](test/localization.mjs). For example, with the configuration above, Austrian German inherits the German sign-in label. See [language selection and fallback](docs/compatibility.md#language-selection-and-fallback) for the full order and test commands.

### Event history

Enable user and administrative event history independently through `events/config`. Set `eventsExpiration` in seconds and select the event types to keep. Administrative details are opt-in and can include personal data. The [event workflow](test/event-contract.mjs) demonstrates filtering and clearing each history.

## Embed the server

The library imports use the package name `keycloak-protocol`. After `npm run build`,
save this example as `discovery.mjs` in the repository root. Set
`KC_BOOTSTRAP_ADMIN_PASSWORD` in your shell and run `node discovery.mjs`.
The script prints the master realm's OpenID Connect discovery document and
closes the server. Port `0` lets the operating system choose an available port.

### Storage drivers

The library uses a fresh in-memory SQLite database by default. Pass a file path to persist realms, users, keys and sessions.

For a packaged installation, add the driver for your database in the same
project as `keycloak-protocol`. A development checkout installs both drivers
with `npm ci`.

| Storage | Install | `KC_DB` or `storage.type` | `KC_DB_URL` |
| --- | --- | --- | --- |
| SQLite | Included | `sqlite` | SQLite filename |
| PostgreSQL | `npm install pg` | `postgres` | PostgreSQL connection URL |
| MySQL | `npm install mysql2` | `mysql` | MySQL connection URL |

For an embedded PostgreSQL or MySQL server, set `storage.url` to the database connection URL.

```ts
import { createKeycloakServer } from 'keycloak-protocol';

const password = process.env.KC_BOOTSTRAP_ADMIN_PASSWORD;
if (!password) throw new Error('Set an initial administrator password');

const server = await createKeycloakServer({
  port: 0,
  storage: { type: 'sqlite', filename: ':memory:' },
  bootstrapAdmin: { username: 'admin', password },
});

try {
  const base = await server.listen();
  const response = await fetch(base + '/realms/master/.well-known/openid-configuration');
  console.log(await response.json());
} finally {
  await server.close();
}
```

In TypeScript, `await using server = await createKeycloakServer(options)`
also runs the shutdown sequence on scope exit. It drains the management
listener and waits for in-flight work before releasing the database.
Concurrent calls to `close()` and async disposal share one shutdown promise.

## Monitor the server

Use `GET` or `HEAD` on `/health/started` for startup, `/health/live` for liveness and `/health/ready` for readiness. The combined report is at `/health`. A ready server returns 200. During a database outage readiness returns 503 and liveness stays up, so the orchestrator can pause traffic while the database recovers.

To run a local [management interface](https://www.keycloak.org/server/management-interface) on an initialized server, enable metrics and set the bind address. This example places all monitoring endpoints on loopback port 9000.

```sh
KC_METRICS_ENABLED=true \
KC_HTTP_MANAGEMENT_HOST=127.0.0.1 \
KC_HTTP_MANAGEMENT_HEALTH_ENABLED=true \
KC_EVENT_METRICS_USER_ENABLED=true \
KC_EVENT_METRICS_USER_EVENTS=login,logout,refresh_token \
KC_HTTP_METRICS_SLOS=5,50,500 \
npm start
```

Point Prometheus at `127.0.0.1:9000/metrics`. Restrict access to trusted monitoring clients. The listener serves OpenMetrics by default and Prometheus text with `Accept: text/plain`. To measure failed logins per second over five minutes, use the following PromQL query.

```promql
sum by (realm) (rate(keycloak_user_events_total{event="login",error!=""}[5m]))
```

In an embedded server, use `management: { port: 0, metrics: { userEvents: ['login', 'logout'] } }` to request an available management port. Read `server.managementAddress` after `await server.listen()`. Calling `server.close()` stops both listeners.

By default the application serves health checks and metrics are off. Enabling metrics adds a separate listener with health checks. Set `KC_HTTP_MANAGEMENT_HEALTH_ENABLED=true` to move probes to that listener or `false` to keep them on the application alone. [Management options and metric labels](docs/compatibility.md#management-interface) describe TLS, route templates, filters and dashboard compatibility.

## Configuration

| Variable | Purpose | Default |
| --- | --- | --- |
| `KC_HTTP_HOST` | Listener bind address | `127.0.0.1` |
| `KC_HTTP_PORT` | HTTP port | `8080` |
| `KC_METRICS_ENABLED` | Enable the management metrics endpoint | `false` |
| `KC_HTTP_MANAGEMENT_HOST` | Management listener address | Application host |
| `KC_HTTP_MANAGEMENT_PORT` | Management listener port | `9000` |
| `KC_HTTP_MANAGEMENT_RELATIVE_PATH` | Management endpoint prefix | `/` |
| `KC_EVENT_METRICS_USER_ENABLED` | Count user events | `false` |
| `KC_EVENT_METRICS_USER_TAGS` | Additional grouping dimensions | `realm` |
| `KC_HTTPS_CERTIFICATE_FILE` | Server certificate chain in PEM format | Empty |
| `KC_HTTPS_CERTIFICATE_KEY_FILE` | Server private key in PEM format | Empty |
| `KC_HTTPS_KEY_STORE_PASSWORD` | Passphrase for an encrypted PEM private key | Empty |
| `KC_HTTPS_PORT` | Port when using the HTTPS listener | `8443` |
| `KC_TRUSTSTORE_PATHS` | Comma-separated PEM CA files or directories for HTTPS client certificates, SMTP TLS and LDAP TLS | Empty |
| `KC_LDAP_ORIGINS` | Comma-separated approved LDAP server URLs including scheme and optional port | Empty |
| `KC_LDAP_SYNC_INTERVAL_MS` | Interval between checks for scheduled LDAP imports in milliseconds, or `0` for manual polling | `5000` |
| `KC_SMTP_TOKEN_ORIGINS` | Comma-separated HTTPS origins for SMTP OAuth token requests. Loopback HTTP is available for local tests. | Empty |
| `KC_HTTPS_CLIENT_AUTH` | `none`, `request` or `required` | `request` with configured roots, otherwise `none` |
| `KC_SPI_X509CERT_LOOKUP__PROVIDER` | Client certificate source. Use `default` for the TLS socket or select a proxy provider. | `default` |
| `KC_PROXY_TRUSTED_ADDRESSES` | Comma-separated immediate proxy addresses or CIDRs for certificate forwarding | Empty |
| `KC_X509_PROXY_CERTIFICATE_FILES` | Comma-separated PEM files containing trusted proxy leaf certificates, one per file | Empty |
| `KC_X509_CLIENT_CA_FILES` | Comma-separated PEM files of trust anchors for forwarded client certificates | Listener trust store |
| `KC_X509_INTERMEDIATE_CERTIFICATE_FILES` | Comma-separated intermediate CA files for building forwarded client chains | Empty |
| `KC_HTTPS_CRL_FILES` | Comma-separated paths to PEM or DER lists. Each file name must be unique. | Empty |
| `KC_HTTPS_REVOCATION_ORIGINS` | Comma-separated HTTPS origins for CRLs and OCSP and LDAP or LDAPS origins for CRLs. Loopback HTTP is available for local tests. | Empty |
| `KC_HOSTNAME` | Public issuer origin | Local listener origin |
| `KC_DB` | `sqlite`, `postgres` or `mysql` | `sqlite` |
| `KC_DB_URL` | SQLite filename or database connection URL | `data/keycloak.sqlite` for SQLite |
| `KC_FEATURES` | Comma-separated feature names, including `docker`, `client-types` and `admin-fine-grained-authz:v1` | Empty |
| `KC_KEYTOOL_PATH` | Absolute path to JDK keytool for Java archives | Search `PATH` |
| `KC_BCPROV_JAR` | Absolute path to a trusted Bouncy Castle provider JAR for BCFKS | Empty |
| `KC_DOCKER_DEFAULT_ALLOW_ALL` | Add the Allow All mapper to new registry clients when the mapper list is omitted | `false` |
| `KC_DPOP_NONCE_REQUIRED` | Require a server nonce in DPoP proofs by default | `false` |
| `KC_FEATURES_DISABLED` | Comma-separated feature names to disable, including `jwt-authorization-grant`, `client-auth-federated` and `kubernetes-service-accounts` | Empty |
| `KC_WORKFLOW_INTERVAL_MS` | Milliseconds between scheduler checks, or `0` for manual execution | `500` |
| `KC_IDENTITY_PROVIDER_ORIGINS` | Comma-separated HTTPS origins for external providers and public cluster metadata | Empty |
| `KC_KUBERNETES_ISSUER` | Exact HTTPS issuer for one configured Kubernetes cluster | Empty |
| `KC_KUBERNETES_API_SERVER` | HTTPS API base for cluster discovery and signing keys | Cluster issuer |
| `KC_KUBERNETES_TOKEN_FILE` | Absolute path to a projected token for API access | Anonymous access |
| `KC_KUBERNETES_CA_FILE` | Absolute path to the cluster CA bundle in PEM format | Runtime trust store |
| `KC_KUBERNETES_REALMS` | Comma-separated realm names authorized to use this cluster | All realms |
| `KC_KUBERNETES_JWKS_URL` | Exact HTTPS signing key URL advertised by the cluster | API base plus `/openid/v1/jwks` |
| `KC_KUBERNETES_JWKS_CA_FILE` | Absolute path to a PEM CA bundle for a separate signing key origin | Runtime trust store |
| `KC_KUBERNETES_CLUSTERS_FILE` | Path to a JSON array of [cluster settings](docs/compatibility.md#private-kubernetes-metadata). Choose this file or the individual cluster variables. | Empty |
| `KC_CLIENT_ADMIN_ORIGINS` | Comma-separated trusted origins for adapter administration and back-channel logout | Empty |
| `KC_CONSOLE_DIR` | Verified browser resource cache | `data/consoles` |
| `KC_BOOTSTRAP_ADMIN_USERNAME` | Initial master administrator | Supplied at first boot |
| `KC_BOOTSTRAP_ADMIN_PASSWORD` | Initial password | Supplied at first boot |

Use a dedicated database for this implementation's schema. Choose a stable public HTTPS origin for deployments behind a TLS proxy and restrict the listener to the proxy network. Protect the database and backups as key material. They contain private signing keys, client and SMTP secrets, Argon2id and PBKDF2 password hashes, authenticator secrets and session state. Keep token and credential values out of application logs.

## Development

Install the OpenSSL command-line tools for the HTTPS fixtures in `npm test` and `npm run test:mtls`.

```sh
npm run lint
npm test
npm run test:browser
npm run test:mtls
npm run test:x509-proxy
npm run test:lightweight
npm run test:pairwise
npm run test:management
npm run test:admin-v2
npm run test:admin-v2-console
npm run test:profile
npm run test:passkeys
npm run test:otp
npm run test:action-age
npm run test:assurance
npm run test:password-policy
npm run test:session-count
npm run test:session-timeouts
npm run test:remember-me
npm run test:browser-logout
npm run test:frontchannel-logout
npm run test:backchannel-logout
npm run test:recovery -- --exhaust
npm run test:email
npm run test:broker
npm run test:broker-logout
npm run test:broker-logout -- --external
npm run test:broker -- --access
npm run test:broker -- --notes
npm run test:broker-review
npm run test:broker-post
npm run test:broker-post -- --methods
npm run test:saml
npm run test:saml-frontchannel
npm run test:saml-backchannel
npm run test:saml-incoming
npm run test:saml-broker
npm run test:consoles
```

See [compatibility and verification](docs/compatibility.md) for the Java comparison, SQL checks and browser prerequisites.

### Trace a session deadline

Refreshing a session moves the idle deadline within the client and SSO
lifetimes. The tests follow those limits through a timeout change, migration
and restart.

```sh
npm run build
node --test test/session-timeouts.test.mjs
```

## License

Apache-2.0. See [LICENSE](LICENSE). Keycloak is a trademark of Red Hat, Inc. Console resources come from upstream Keycloak releases and retain their respective licenses. The client type, client policy and identity provider mapper catalogs adapt the provider metadata and global definitions from Keycloak 26.8.4 under Apache-2.0.
