# Keycloak TypeScript — OpenID Connect and SAML server

Run a Keycloak-compatible identity server in Node.js to test OpenID Connect, SAML, and service accounts. Create a realm, register a client, and try browser sign-in from your TypeScript application.

[Quick start](#start-locally) · [Preview claims](#preview-claims-for-a-user) · [Session timeouts](#set-application-session-timeouts) · [Features](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/FEATURES.md) · [Connect an application](#connect-an-application) · [Compatibility](docs/compatibility.md) · [Development](#development)

This independent implementation targets Keycloak 26.8.4. The current release is for development and interoperability testing. [Compatibility and verification](docs/compatibility.md) describes the workflows covered so far.

## Start locally

The installed command is `keycloak`. Its aliases are `keycloak-ts` and `keycloak-typescript`.

Use Node.js 22.15 or later. From the repository root, install the dependencies and prepare the official browser consoles.

```sh
npm ci
npm run consoles
```

For the initial startup, choose an administrator password. This example uses Bash and prompts with input hidden.

```bash
read -rs -p 'Initial administrator password: ' admin_password
echo
KC_BOOTSTRAP_ADMIN_USERNAME=admin KC_BOOTSTRAP_ADMIN_PASSWORD="$admin_password" npm start
unset admin_password
```

Open the [admin console](http://127.0.0.1:8080/admin/master/console/) and sign in as `admin`. Create a realm for your application. Open the [account console](http://127.0.0.1:8080/realms/master/account/) to edit your administrator profile.

For subsequent runs, use `npm start`. The CLI reopens `data/keycloak.sqlite` and uses the administrator account saved there. Bootstrap credentials apply when the server creates the master realm. See [offline migration](#move-realms-and-users-offline) for realm files and startup import.

For a server with just the HTTP APIs and sign-in forms, use `npm run build` in place of the console installation step. The CLI loads the consoles whenever their asset directory is present.

## Connect an application

For a browser client, enable standard flow and set your redirect URLs and web origins. Use authorization code flow with PKCE S256. To see the server's issuer, signing keys URL and supported grants, open the realm's discovery document.

```sh
curl --fail http://127.0.0.1:8080/realms/master/.well-known/openid-configuration
```

For this local run, the discovery document’s `issuer` is
`http://127.0.0.1:8080/realms/master`. When you create an application realm,
replace `master` in the discovery URL with its name and use the returned
issuer in the client configuration.

For a command-line client, enable OAuth 2.0 Device Authorization Grant. The CLI can display a short code and a verification URL so the user can approve access in a browser.

For an automated example, [the client workflow](test/contract.mjs) provisions a realm, assigns roles through a group, verifies signed tokens, refreshes the session and signs out. [The browser workflow](scripts/browser.mjs) uses the official JavaScript adapter with a separate application origin.

### Authorize a client for the Admin REST API

The built-in `admin-cli` and `security-admin-console` clients receive lightweight access tokens by default. Their `kc-admin-api` scope adds the issuing realm's admin URL to the signed audience. For example, a token issued by `https://login.example.org/realms/teams` targets `https://login.example.org/admin/realms/teams`.

**Upgrade change.** Custom administration clients now need the `kc-admin-api` scope and its audience. Add the scope as a default for dedicated automation. For a client that also runs ordinary application tasks, assign it as optional and request `scope=kc-admin-api` when administering the realm. Request a fresh token after assigning the scope.

This example grants an existing service account read access to users. Run it with an authenticated admin client in the target realm. The `directory-reader` client has service accounts enabled and **Full scope allowed** turned off.

```js
const [reader] = await admin.clients.find({ clientId: 'directory-reader' });
const [management] = await admin.clients.find({ clientId: 'realm-management' });
const audience = (await admin.clientScopes.find()).find(scope => scope.name === 'kc-admin-api');
const service = await admin.clients.getServiceAccountUser({ id: reader.id });
const viewUsers = await admin.clients.findRole({ id: management.id, roleName: 'view-users' });

await admin.clients.addDefaultClientScope({ id: reader.id, clientScopeId: audience.id });
await admin.clients.addClientScopeMappings({ id: reader.id, client: management.id }, [viewUsers]);
await admin.users.addClientRoleMappings({
  id: service.id,
  clientUniqueId: management.id,
  roles: [viewUsers],
});
```

Use a client credentials grant to obtain the token, then call `GET /admin/realms/teams/users`. A 401 response calls for checking the issuer, token lifetime, audience and scope. For a 403 response, check both the service account's roles and the client's role scope mappings.

Applications that read user claims can use their own OpenID Connect client. To keep full access tokens on a built-in admin client, set its `client.use.lightweight.access.token.enabled` attribute to `"false"`. See [admin token compatibility](docs/compatibility.md#admin-api-tokens) for migration and verification details.

### Request MicroProfile JWT claims

New OpenID Connect clients can request `scope=openid microprofile-jwt`. In the Admin Console, add **microprofile-jwt** as an optional client scope to give an existing client the same choice.

| Claim | Example | Source |
| --- | --- | --- |
| `upn` | `"alice"` | Username |
| `groups` | `["researcher", "reviewer"]` | Realm roles available to the client, including roles inherited through group membership |

Use **Full scope allowed** and the client's role scope mappings to control which roles reach the application. With lightweight access tokens, read these claims from the ID token, UserInfo or token introspection.

Enabling a service account adds the **service_account** default scope. A client credentials grant can then include `client_id`, `clientHost` and `clientAddress` in regular access tokens and ID tokens. Both address fields use the request IP seen by the server. Review this scope when deciding which applications receive connection details. Upgrades preserve existing client scope assignments.

See [scope compatibility](docs/compatibility.md#microprofile-jwt-and-service-account-scopes) for refresh behavior and comparison commands.

### Approve sign-in on another device

Client-Initiated Backchannel Authentication (CIBA) lets a confidential application start sign-in while the user approves on another device. Set `cibaAuthenticationChannel` on the embedded server to the HTTPS endpoint of your trusted authenticator. For the CLI, set `KC_SPI_CIBA_AUTH_CHANNEL__CIBA_HTTP_AUTH_CHANNEL__HTTP_AUTHENTICATION_CHANNEL_URI`. Loopback HTTP works for local tests.

Enable the grant on the client, then use the published backchannel authentication endpoint. This example uses a confidential client with a secret from your application's secret store.

```js
await admin.clients.create({
  clientId: 'checkout',
  secret: clientSecret,
  standardFlowEnabled: false,
  attributes: { 'oidc.ciba.grant.enabled': 'true' },
});

const issuer = 'https://accounts.example.org/realms/teams';
const config = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
const send = async (url, fields) => {
  const body = new URLSearchParams({
    client_id: 'checkout',
    client_secret: clientSecret,
    ...fields,
  });
  return (await fetch(url, { method: 'POST', body })).json();
};
const pending = await send(config.backchannel_authentication_endpoint, {
  scope: 'openid profile',
  login_hint: 'alice',
  binding_message: 'Order-42',
});
if (pending.error) throw Error(pending.error);
```

Display the same binding message on both devices. The authenticator verifies the signed bearer token against the realm's public keys, checks the issuer, audience and expiry, and returns HTTP 201 to acknowledge delivery. After authenticating the user and collecting their decision, it sends that bearer token in the authorization header of a JSON POST to `{issuer}/protocol/openid-connect/ext/ciba/auth/callback`. Send `{"status":"SUCCEED"}`, `{"status":"CANCELLED"}` or `{"status":"UNAUTHORIZED"}`.

In poll mode, wait at least `pending.interval` seconds between attempts. Send each request with the original client credentials.

```js
const result = await send(config.token_endpoint, {
  grant_type: 'urn:openid:params:grant-type:ciba',
  auth_req_id: pending.auth_req_id,
});
```

Continue on `authorization_pending`, increase the interval on `slow_down`, and finish on success, denial or expiry. For ping delivery and signed requests, see [backchannel authentication](docs/compatibility.md#backchannel-authentication). Run `npm run test:ciba` for an end-to-end example with a local authenticator.

### Choose a realm’s client authentication methods

In **Authentication → Flows**, the **clients** flow determines how applications identify themselves at the token endpoint and related endpoints. Each application keeps its own credential type. For example, a service registered for a private key JWT still needs its private key when the flow also accepts shared secrets.

1. Duplicate **clients** and open the copy.
2. Set the methods you accept to **Alternative**. Set the others to **Disabled**. To require a single method, set that method to **Required**.
3. Choose **Action → Bind flow → Client authentication flow** and save. Check the **Used by** column to confirm the realm binding. To restore the original policy, bind **clients** again.

**Keep an administrator signed in while testing changes.** Try the policy in a separate realm and keep a working administration path through the master realm. Public applications, including the admin console, use **Client Id and Secret** to identify themselves by client ID. Keep that execution available for those applications.

To offer several methods, mark them **Alternative**. A **Required** method takes precedence over all alternatives. If several are **Required**, the first in priority order handles authentication by itself. Keep at least one compatible method active. Disabling every method blocks new client authentication, including new console sign-ins.

| Execution | Client setting | Typical application |
| --- | --- | --- |
| Client Id and Secret | `client-secret` | Public client ID, HTTP Basic or form secret |
| Signed JWT | `client-jwt` | Service with a private signing key |
| Signed JWT with Client Secret | `client-secret-jwt` | Service that signs assertions with a shared secret |
| X509 Certificate | `client-x509` | Service with a client certificate |
| Signed JWT - Federated | `federated-jwt` | Workload with an external issuer, when enabled |

For automation, use `admin.realms.update({ realm }, { clientAuthenticationFlow: 'Service methods' })` after preparing a copy named **Service methods**. The binding applies to the next client authentication request. Existing realms receive the built-in flow on upgrade. If an existing flow already uses the name **clients**, the upgrade gives the built-in flow a distinct name.

Run `npm run test:client-auth-flow` for the [method checks](test/client-auth-flow-contract.mjs). With the [official consoles](scripts/client-auth-console.mjs) installed, `npm run test:client-auth-console` edits a test realm in Chrome and verifies the result with signed service requests.

### Authenticate a service with a signed JWT

A confidential service can authenticate with a private key or a shared secret. Each request carries a fresh [client assertion](https://www.rfc-editor.org/rfc/rfc7523#section-2.2). The service account's roles determine what the resulting access token can do.

This example uses an authenticated admin client for the `teams` realm and a PS256 key pair. Load `privateKey` and `publicKey` as Web Crypto keys in the service. Register the public key with a stable key ID and keep the private key in the service's key store.

```js
import { exportJWK } from 'jose';
import * as oidc from 'openid-client';

const clientId = 'reports-worker';
const kid = 'reports-1';
const alg = 'PS256';
const jwks = { keys: [{ ...(await exportJWK(publicKey)), alg, kid, use: 'sig' }] };
await admin.clients.create({
  clientId,
  clientAuthenticatorType: 'client-jwt',
  serviceAccountsEnabled: true,
  standardFlowEnabled: false,
  attributes: {
    'use.jwks.string': 'true',
    'jwks.string': JSON.stringify(jwks),
    'token.endpoint.auth.signing.alg': alg,
  },
});

const config = await oidc.discovery(
  new URL('https://accounts.example.org/realms/teams'),
  clientId,
  { token_endpoint_auth_method: 'private_key_jwt', token_endpoint_auth_signing_alg: alg },
  oidc.PrivateKeyJwt({ key: privateKey, kid }),
);
const tokens = await oidc.clientCredentialsGrant(config);
```

For shared secrets, use `clientAuthenticatorType: 'client-secret-jwt'`, pin `HS256`, and pass `oidc.ClientSecretJwt(secret)` with `token_endpoint_auth_method: 'client_secret_jwt'`. The [rotation policy](#rotate-client-secrets-with-a-grace-period) allows a rolling deployment to use both secrets during the grace period.

For [dynamic registration](#register-an-application-dynamically), send the same token endpoint metadata and include the public `jwks` object for `private_key_jwt`. The [browser example](scripts/client-assertion.mjs) uses both methods for pushed authorization, code exchange, refresh and logout.

### Authenticate a workload with an external issuer

A service can use a signed JWT from its identity provider to authenticate as a local client. Each realm maps the provider alias and the exact external subject to one confidential client. The access token identifies the local service account.

For public Kubernetes metadata, allow the cluster’s HTTPS origin in `KC_IDENTITY_PROVIDER_ORIGINS` or `identityProviderOrigins`. For [private metadata](#read-private-kubernetes-metadata), register the cluster in the server configuration. Use the issuer URL from the cluster and a projected service account token whose audience is the destination realm issuer. This example uses an authenticated admin client in the `teams` realm.

```js
await admin.identityProviders.create({
  alias: 'production',
  providerId: 'kubernetes',
  enabled: true,
  config: { issuer: 'https://cluster.example.org' },
});
await admin.clients.create({
  clientId: 'report-worker',
  serviceAccountsEnabled: true,
  clientAuthenticatorType: 'federated-jwt',
  attributes: {
    'jwt.credential.issuer': 'production',
    'jwt.credential.sub': 'system:serviceaccount:reports:worker',
  },
});
```

Read the current projected token inside the workload for each request. Set `projectedToken` to that value and keep it private.

```js
const issuer = 'https://accounts.example.org/realms/teams';
const response = await fetch(issuer + '/protocol/openid-connect/token', {
  method: 'POST',
  body: new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: 'report-worker',
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: projectedToken,
  }),
});
if (!response.ok) throw new Error('Workload authentication failed');
const { access_token } = await response.json();
```

For OpenID Connect, select an `oidc` or `keycloak-oidc` provider and set `supportsClientAssertions` to `'true'`. Set its `issuer` and configure a pinned public key or an approved JWKS URL. Map its alias and subject with the same two client attributes. Use a fresh assertion with a unique `jti` for every request. See [issuer settings and verification](docs/compatibility.md#federated-client-authentication) for audience options, key rotation and lifetime limits.

### Read private Kubernetes metadata

The server uses its own service account to read [Kubernetes issuer discovery and signing keys](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#service-account-issuer-discovery). Give that account read access to `/.well-known/openid-configuration` and `/openid/v1/jwks`. Its token has the Kubernetes API as its audience. The workload presents a separate token with the destination realm as its audience.

Set `issuer` to the exact value your cluster puts in the token’s `iss` claim. Use the same value in the realm’s Kubernetes provider. Set `apiServer` to the HTTPS address reachable from the server. This example uses the [service account volume](https://kubernetes.io/docs/tasks/run-application/access-api-from-pod/) mounted in the server pod.

```js
import { createKeycloakServer } from 'keycloak-protocol';

const mount = '/var/run/secrets/kubernetes.io/serviceaccount';
const server = await createKeycloakServer({
  kubernetesClusters: [
    {
      issuer: 'https://kubernetes.default.svc.cluster.local',
      apiServer: 'https://kubernetes.default.svc',
      tokenFile: mount + '/token',
      caFile: mount + '/ca.crt',
      realms: ['teams'],
    },
  ],
});
await server.listen();
```

The server reads the mounted files on each metadata fetch, so projected token rotation works while the server runs. Embedded applications can supply `tokenProvider(signal)` to return a fresh token. The server keeps these settings outside realm exports. See [cluster settings](docs/compatibility.md#private-kubernetes-metadata) for a separate signing key endpoint and cache behavior.

### Authorize a linked user with a JWT

A confidential client can submit a signed assertion from a trusted issuer to obtain a short-lived access token for a linked user. The client authenticates separately with its own credentials.

This example uses an authenticated admin client, an existing local `userId`, and an issuer that publishes a signing key with ID `campus-1`. Load the issuer's public key in PEM format into `publicKeyPem`. Verify that the external subject belongs to the local user before linking them.

```js
const alias = 'campus';
await admin.identityProviders.create({
  alias,
  providerId: 'jwt-authorization-grant',
  enabled: true,
  config: {
    issuer: 'https://campus.example.org',
    useJwksUrl: 'false',
    publicKeySignatureVerifier: publicKeyPem,
    publicKeySignatureVerifierKeyId: 'campus-1',
    jwtAuthorizationGrantAssertionSignatureAlg: 'RS256',
    jwtAuthorizationGrantLimitAccessTokenExp: 'true',
  },
});
await admin.users.addToFederatedIdentity({
  id: userId,
  federatedIdentityId: alias,
  federatedIdentity: { identityProvider: alias, userId: 'student-01', userName: 'Alice' },
});
await admin.clients.create({
  clientId: 'reports',
  secret: clientSecret,
  standardFlowEnabled: false,
  attributes: {
    'oauth2.jwt.authorization.grant.enabled': 'true',
    'oauth2.jwt.authorization.grant.idp': alias,
  },
});
```

Have the issuer sign a fresh JWT with its issuer URL, subject `student-01`, the destination realm issuer as the single audience, a unique `jti`, and recent `iat` and `exp` timestamps. Send that JWT as `assertion` to the realm's token endpoint.

```js
const response = await fetch(tokenEndpoint, {
  method: 'POST',
  body: new URLSearchParams({
    client_id: 'reports',
    client_secret: clientSecret,
    grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    assertion,
    scope: 'openid email',
  }),
});
const result = await response.json();
if (!response.ok) throw Error(result.error_description ?? result.error);
```

The response contains an access token and, for `openid`, an ID token. Each request uses a transient session. Obtain a new assertion for the next grant. See [JWT authorization grants](docs/compatibility.md#jwt-authorization-grants) for issuer selection, JWKS rotation, consent and provider policies.

### Authenticate a service with mutual TLS

Use the built-in HTTPS listener to authenticate services with certificates. Set the server certificate chain, private key and trusted client CA files in PEM format. The listener uses port 8443 by default. In `request` mode, browsers can visit the sign-in page anonymously and services can present a certificate. Use `required` when every caller has a trusted certificate.

```sh
export KC_HTTPS_CERTIFICATE_FILE=/etc/identity/server-chain.pem
export KC_HTTPS_CERTIFICATE_KEY_FILE=/etc/identity/server.key
export KC_TRUSTSTORE_PATHS=/etc/identity/client-ca.pem
export KC_HTTPS_CLIENT_AUTH=request
export KC_HOSTNAME=https://accounts.example.org:8443
npm start
```

For an embedded server, pass `https: { cert, key, ca, clientAuth: 'request' }` to `createKeycloakServer`. Supply PEM strings or buffers. With TLS pass-through, the listener takes the caller’s identity directly from the verified TLS connection. For TLS termination at a trusted gateway, configure [certificate forwarding](#forward-client-certificates-from-a-trusted-proxy).

Register the service in the `teams` realm using an authenticated admin client. Match the leaf subject and trust anchor to your certificates. This example also binds the issued tokens to the presented certificate.

```js
await admin.clients.create({
  clientId: 'reports-worker',
  clientAuthenticatorType: 'client-x509',
  serviceAccountsEnabled: true,
  standardFlowEnabled: false,
  attributes: {
    'x509.subjectdn': 'CN=Reports,OU=Services,O=Example',
    'x509.casubjectdn': 'CN=Service Root,O=Example',
    'x509.allow.regex.pattern.comparison': 'false',
    'tls.client.certificate.bound.access.tokens': 'true',
  },
});
```

```sh
curl --fail --cert reports-chain.pem --key reports.key --cacert server-ca.pem \
  --data-urlencode client_id=reports-worker \
  --data-urlencode grant_type=client_credentials \
  https://accounts.example.org:8443/realms/teams/protocol/openid-connect/token
```

To change the permitted certificate subject, open **Clients → reports-worker → Credentials** in the admin console. Select **X509 Certificate**, enter the leaf and CA subject names, choose exact matching and save. The next service grant uses the saved settings. Client managers can rotate the stored secret independently. The service authenticates with its certificate while X.509 is selected.

For [certificate-bound tokens](docs/compatibility.md#mutual-tls), present the same leaf certificate when using the token. A replacement certificate with the same subject can start a fresh grant. Resource servers verify the signed token and compare its `cnf["x5t#S256"]` value with the SHA-256 thumbprint of the peer certificate.

### Forward client certificates from a trusted proxy

Use this option when a reverse proxy terminates mutual TLS. The default listener reads the certificate from its own TLS connection. Selecting a lookup provider switches the source of the caller’s identity to the certificate the proxy forwards.

Configure the proxy to verify the client certificate during TLS negotiation. It must remove all incoming instances of the certificate and chain headers on every request, then set fresh values from that connection only when the client authenticated. Restrict access to the backend listener to the proxy network and protect the connection with mutual TLS. See [RFC 9440](https://www.rfc-editor.org/rfc/rfc9440.html#section-2.4) and [Keycloak’s reverse proxy guide](https://www.keycloak.org/server/reverseproxy).

This example accepts RFC 9440 headers from one gateway. The backend authenticates the gateway using its CA and exact leaf certificate. It checks the forwarded client certificate against a separate CA.

```sh
export KC_HOSTNAME=https://accounts.example.org
export KC_HTTPS_CERTIFICATE_FILE=/etc/identity/server-chain.pem
export KC_HTTPS_CERTIFICATE_KEY_FILE=/etc/identity/server.key
export KC_HTTPS_CLIENT_AUTH=required
export KC_TRUSTSTORE_PATHS=/etc/identity/gateway-ca.pem
export KC_SPI_X509CERT_LOOKUP__PROVIDER=rfc9440
export KC_PROXY_TRUSTED_ADDRESSES=192.0.2.8
export KC_X509_PROXY_CERTIFICATE_FILES=/etc/identity/gateway.pem
export KC_X509_CLIENT_CA_FILES=/etc/identity/employee-ca.pem
export KC_SPI_X509CERT_LOOKUP__RFC9440__CERTIFICATE_CHAIN_LENGTH=3
npm start
```

For an embedded server, supply these options to `createKeycloakServer`. Each certificate or key variable holds PEM data.

```ts
const server = await createKeycloakServer({
  hostname: 'https://accounts.example.org',
  https: { cert, key, ca: gatewayCA, clientAuth: 'required' },
  x509CertificateLookup: {
    provider: 'rfc9440',
    trustedAddresses: ['192.0.2.8'],
    trustedProxyCertificates: [gatewayCertificate],
    ca: employeeCA,
    certificateChainLength: 3,
  },
  storage,
});
```

Choose at least one trust check. When both are configured, the connection must pass both. During proxy certificate rotation, list the old and new leaves together until every gateway uses the replacement. Anonymous browser requests stay anonymous even when the proxy authenticates to the server.

The same settings support `nginx`, `apache`, `haproxy`, `envoy` and `traefik`. See the [provider formats and verification tests](docs/compatibility.md#forwarded-client-certificates) for header names, chain options and Java comparisons.

### Sign in a user with an X.509 certificate

Use the [HTTPS listener](#authenticate-a-service-with-mutual-tls) with a dedicated CA that verifies the identities it issues. A direct grant can select a user from the leaf certificate. OAuth client authentication and token binding have separate settings. For example, a public terminal can authenticate an employee with a certificate and bind the resulting tokens to that certificate.

This example uses the email address in the certificate’s subject alternative name. Enable email login in the realm and provision a unique matching email on each account. Set the CA subject to the root CA in the listener’s trust store.

```js
const api = admin.authenticationManagement;
const flow = 'Employee certificate';
const { id } = await api.createFlow({
  alias: flow, topLevel: true, builtIn: false, providerId: 'basic-flow',
});
const step = await api.addExecutionToFlow({
  flow, provider: 'direct-grant-auth-x509-username',
});
await api.createConfig({
  id: step.id,
  alias: 'Employee email',
  config: {
    'x509-cert-auth.mapping-source-selection': "Subject's Alternative Name E-mail",
    'x509-cert-auth.mapper-selection': 'Username or Email',
    'x509-cert-auth.casubjectdn': 'CN=Employee Root,O=Example',
    'x509-cert-auth.extendedkeyusage': '1.3.6.1.5.5.7.3.2',
    'default.reference.value': 'x509',
    'default.reference.maxAge': '3600',
  },
});
await admin.clients.create({
  clientId: 'terminal',
  publicClient: true,
  standardFlowEnabled: false,
  directAccessGrantsEnabled: true,
  authenticationFlowBindingOverrides: { direct_grant: id },
  attributes: { 'tls.client.certificate.bound.access.tokens': 'true' },
});
```

```sh
curl --fail --cert employee-chain.pem --key employee.key --cacert server-ca.pem \
  --data-urlencode client_id=terminal \
  --data-urlencode grant_type=password \
  --data-urlencode scope=openid \
  https://accounts.example.org:8443/realms/teams/protocol/openid-connect/token
```

Keycloak uses `grant_type=password` for this flow. The certificate identifies the account. To require another factor, add **Password** or **OTP** as a required execution after **X509/Validate Username** and include `password` or `totp` in the form. Enroll the authenticator before the first OTP grant. See [certificate identity mappings](docs/compatibility.md#x509-user-authentication) for all ten sources, custom attributes and certificate policies.

### Offer certificate sign-in in the browser

Use the [HTTPS listener](#authenticate-a-service-with-mutual-tls) with `clientAuth: 'request'` to let employees choose between a client certificate and a password. Configure the browser to present a certificate from your employee CA. This example keeps existing single sign-on sessions first, then offers certificate confirmation before the password form.

```js
const api = admin.authenticationManagement;
const flow = 'Employee browser';
await api.copyFlow({ flow: 'browser', newName: flow });
const { id } = (await api.getFlows()).find((item) => item.alias === flow);
const step = await api.addExecutionToFlow({
  flow, provider: 'auth-x509-client-username-form',
});
await api.createConfig({
  id: step.id,
  alias: 'Employee browser email',
  config: {
    'x509-cert-auth.mapping-source-selection': "Subject's Alternative Name E-mail",
    'x509-cert-auth.mapper-selection': 'Username or Email',
    'x509-cert-auth.casubjectdn': 'CN=Employee Root,O=Example',
    'default.reference.value': 'x509',
    'default.reference.maxAge': '3600',
  },
});
const row = (await api.getExecutions({ flow })).find((item) => item.id === step.id);
await api.updateExecution({ flow }, { ...row, requirement: 'ALTERNATIVE' });
await api.raisePriorityExecution({ id: step.id });
await admin.clients.create({
  clientId: 'employee-portal',
  publicClient: true,
  redirectUris: ['https://portal.example.org/callback'],
  attributes: { 'pkce.code.challenge.method': 'S256' },
  authenticationFlowBindingOverrides: { browser: id },
});
```

**Continue** signs in as the account shown next to the certificate subject. **Ignore** opens the password form. **Try another way** lists both methods. A browser without a matching certificate opens the password form directly. Set `x509-cert-auth.confirmation-page-disallowed` to `'true'` in the execution config to sign in automatically when the certificate matches.

For certificate-only access, create a top-level flow and set the X.509 execution to `REQUIRED`. To require OTP as well, add `auth-otp-form` as a required step in the same flow after the certificate. The [browser compatibility notes](docs/compatibility.md#x509-user-authentication) describe execution order, confirmation and additional factors.

### Check whether a user certificate has been revoked

Enable revocation checks on the X.509 execution for browser sign-in or direct grants. The listener operator chooses which certificate revocation lists (CRLs) and status services are available. Realm administrators choose which checks apply to each flow.

```sh
export KC_HTTPS_CRL_FILES=/etc/identity/employee.pem
export KC_HTTPS_REVOCATION_ORIGINS=https://status.example.org
```

For an embedded server, add `crlFiles: { 'employee.pem': '/etc/identity/employee.pem' }` and `revocationOrigins: ['https://status.example.org']` to `https`. Add these fields to the execution’s existing `config` to check both the signed list and the Online Certificate Status Protocol (OCSP) responder.

```js
const statusChecks = {
  'x509-cert-auth.crl-checking-enabled': 'true',
  'x509-cert-auth.crl-relative-path': 'employee.pem',
  'x509-cert-auth-crl-abort-if-non-updated': 'true',
  'x509-cert-auth.ocsp-checking-enabled': 'true',
  'x509-cert-auth.ocsp-responder-uri': 'https://status.example.org/ocsp',
  'x509-cert-auth.ocsp-fail-open': 'false',
};
```

Replace the list atomically before its next update time. Each server reads the current list when it checks a certificate, including when the user confirms a browser sign-in. For certificates that advertise status services, enable `x509-cert-auth.crldp-checking-enabled` alongside CRL checking to use distribution points. Leave the responder URI blank to use the OCSP address in the certificate. Approve each service origin on every replica.

For a directory-hosted list, add the server origin, such as `ldaps://directory.example.org:636`, to the approved revocation origins. Set `x509-cert-auth.crl-relative-path` to a single entry such as `ldaps://directory.example.org/cn=Employee%20CRL,dc=example,dc=org`. Publish the signed DER list in `certificateRevocationList;binary` with anonymous read access. Configure LDAPS trust with `ldapTlsCa` or the CLI trust store.

See [certificate status checks](docs/compatibility.md#certificate-status-checks) for issuer validation, responder trust, time limits and error handling.

### Bind tokens to a client key with DPoP

[Demonstrating Proof of Possession](https://www.rfc-editor.org/rfc/rfc9449.html) lets a service check that a caller holds the key used to request an access token. Each call carries a fresh signed proof for its HTTP method and target URL. Public clients also use the same key when refreshing their tokens.

Set the client attribute `dpop.bound.access.tokens` to `"true"` to require proofs. Dynamic registration accepts `dpop_bound_access_tokens: true`. Clients with the default settings can opt in by sending a proof at the token endpoint. Use HTTPS and configure the public issuer origin so the server and application use the same URLs.

For a public client named `portal`, keep the key pair with the application session for the lifetime of the grant. The following example uses `openid-client` and authorization code flow with PKCE.

```js
import * as oidc from 'openid-client';

const config = await oidc.discovery(
  new URL('https://accounts.example.org/realms/teams'),
  'portal',
  { token_endpoint_auth_method: 'none' },
  oidc.None(),
);
const keyPair = await oidc.randomDPoPKeyPair('ES256');
const DPoP = oidc.getDPoPHandle(config, keyPair);
const pkceCodeVerifier = oidc.randomPKCECodeVerifier();
const expectedState = oidc.randomState();
const expectedNonce = oidc.randomNonce();
const start = oidc.buildAuthorizationUrl(config, {
  redirect_uri: 'https://app.example.org/callback',
  scope: 'openid email',
  state: expectedState,
  nonce: expectedNonce,
  code_challenge_method: 'S256',
  code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
  dpop_jkt: await DPoP.calculateThumbprint(),
});
```

Send the browser to `start`. At the callback, restore the session values, reconstruct the DPoP handle from the saved key pair and pass the complete callback URL as a `URL` object.

```js
const grant = await oidc.authorizationCodeGrant(
  config,
  callbackUrl,
  { pkceCodeVerifier, expectedState, expectedNonce },
  undefined,
  { DPoP },
);
const profile = await oidc.fetchUserInfo(config, grant.access_token, grant.claims().sub, { DPoP });
const renewed = await oidc.refreshTokenGrant(config, grant.refresh_token, undefined, { DPoP });
```

For pushed authorization, pass `{ DPoP }` as the third argument to `buildAuthorizationUrlWithPAR`. The realm carries the proof's key thumbprint through sign-in and checks it at code redemption. The [Chrome workflow](scripts/dpop.mjs) exercises both paths. See [binding and policy behavior](docs/compatibility.md#dpop-token-binding) for confidential clients and refresh-only binding.

#### Require a server nonce in DPoP proofs

To request a fresh server contribution to DPoP proofs, set `KC_DPOP_NONCE_REQUIRED=true` or pass `oidc: { requireDPoPNonce: true }` to `createKeycloakServer`. The default matches Keycloak 26.8.4. To enable the feature for a single realm, use the admin client.

```js
const realm = 'teams';
const current = await admin.realms.findOne({ realm });
await admin.realms.update(
  { realm },
  { attributes: { ...current.attributes, 'dpop.nonce.required': 'true' } },
);
```

Set the attribute to `'false'` to turn challenges off for that realm or to `''` to inherit the server default. The client’s DPoP binding policy still determines when a proof is required.

The `openid-client` example above handles retries with its DPoP handle. For a custom client, read `DPoP-Nonce` when the server returns `use_dpop_nonce`. Retry the original request with a freshly signed proof, a new `jti` and the supplied value in the proof’s `nonce` claim. Keep separate values for the authorization server and protected resources. The OpenID Connect sign-in nonce retains its own value throughout the flow. See [challenge behavior](docs/compatibility.md#dpop-nonce-challenges) for expiry and response codes.

### Push authorization requests

With [pushed authorization requests](https://www.rfc-editor.org/rfc/rfc9126), the application sends its sign-in parameters directly to the realm. The browser opens a short URL containing just the client ID and a temporary request URI.

For a public client named `portal`, register the callback below and use `openid-client` to discover the endpoint and prepare the redirect.

```js
import * as oidc from 'openid-client';

const config = await oidc.discovery(
  new URL('https://accounts.example.org/realms/teams'),
  'portal',
  { token_endpoint_auth_method: 'none' },
  oidc.None(),
);
const pkceCodeVerifier = oidc.randomPKCECodeVerifier();
const expectedState = oidc.randomState();
const expectedNonce = oidc.randomNonce();
const authorizationUrl = await oidc.buildAuthorizationUrlWithPAR(config, {
  redirect_uri: 'https://app.example.org/callback',
  scope: 'openid email',
  state: expectedState,
  nonce: expectedNonce,
  code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
  code_challenge_method: 'S256',
});
```

Save the verifier, state and nonce in the user's session before redirecting the browser to `authorizationUrl`. At the callback, load those values for this sign-in and pass the full callback URL as a `URL` object.

```js
const tokens = await oidc.authorizationCodeGrant(config, callbackUrl, {
  pkceCodeVerifier,
  expectedState,
  expectedNonce,
});
```

To require this flow for one application, set the client attribute `require.pushed.authorization.requests` to `"true"`. For dynamic registration, send `"require_pushed_authorization_requests": true`. Each request URI accepts new visits for 60 seconds by default and supports one successful sign-in. See the [browser example](scripts/par.mjs) for a form POST callback.

### Sign authorization requests

A [JWT-secured authorization request](https://www.rfc-editor.org/rfc/rfc9101) lets the realm verify which application sent the sign-in parameters. Keep the signing key in the application backend. Register the corresponding public key on the client.

This example uses an ES256 key pair, the official admin client and the `openid-client` configuration from the previous section. The application loads `privateKey` and `publicKey` as Web Crypto keys. Include any existing client keys when replacing the key set.

```js
import { exportJWK } from 'jose';

const kid = 'portal-1';
const signing = { ...await exportJWK(publicKey), kid, use: 'sig', alg: 'ES256' };
await admin.clients.update({ id }, {
  attributes: {
    'use.jwks.string': 'true',
    'jwks.string': JSON.stringify({ keys: [signing] }),
    'request.object.signature.alg': 'ES256',
    'request.object.required': 'request or request_uri',
  },
});
```

For each sign-in, create fresh state, nonce and verifier values as above. Sign the parameters and push the resulting JWT to the realm.

```js
const signed = await oidc.buildAuthorizationUrlWithJAR(config, {
  redirect_uri: 'https://app.example.org/callback',
  scope: 'openid email',
  state: expectedState,
  nonce: expectedNonce,
  code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
  code_challenge_method: 'S256',
}, { key: privateKey, kid });
const redirect = await oidc.buildAuthorizationUrlWithPAR(config, signed.searchParams);
```

Redirect the browser to `redirect` and redeem the code as above. For a client that allows inline delivery, use `signed` directly. To keep the request contents private in the browser, the [Chrome example](scripts/request-object.mjs) encrypts the signed JWT with the realm's public encryption key.

To host signed requests on an application server, register each exact URL in the client's `request.uris` attribute, separated by `##`. Set `KC_CLIENT_REQUEST_ORIGINS` to the approved comma-separated HTTPS origins, or pass `clientRequestOrigins` to the embedded server. Local tests can use loopback HTTP. Each hosted URL must return the compact JWT directly.

### Verify a signed authorization response

With JWT Secured Authorization Response Mode (JARM), the realm signs the callback for your client. It puts the code or error, state, issuer, audience and expiration in a single `response` value. The client can verify the result before exchanging the code.

Enable JARM on your `openid-client` configuration before building the sign-in URL. Create fresh verifier, state and nonce values for each sign-in and save them in the browser's application session as in the [pushed request example](#push-authorization-requests).

```js
oidc.useJwtResponseMode(config);
const signInUrl = oidc.buildAuthorizationUrl(config, {
  redirect_uri: 'https://app.example.org/callback',
  scope: 'openid email',
  code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
  code_challenge_method: 'S256',
  state: expectedState,
  nonce: expectedNonce,
});
```

At the callback, pass the full URL and saved values to `oidc.authorizationCodeGrant` with the same configuration. The library verifies the signed response and checks state. The `jwt` mode returns the response in the query string for code flow.

For an encrypted callback, add the application's public encryption key to its registered JWKS. Set `authorization.encrypted.response.alg` to `RSA-OAEP-256` and `authorization.encrypted.response.enc` to `A256GCM`. Keep the corresponding private key on the application server and enable decryption once when configuring the client.

```js
oidc.enableDecryptingResponses(config, ['A256GCM'], {
  key: encryptionPrivateKey,
  kid: 'portal-encryption-1',
});
```

Use the same key ID in the registered JWKS. The [browser example](scripts/authorization-response.mjs) combines signed pushed requests with encrypted responses over query strings, fragments and form POST.

### Connect an implicit or hybrid client

For new browser applications, use authorization code flow with S256. For an application that already receives tokens in its browser callback, enable **Implicit flow** in the client's capability settings. Keep **Standard flow** enabled as well when the application requests a code.

| Flow | Client settings | What the browser receives |
| --- | --- | --- |
| Implicit | `implicitFlowEnabled: true` | An ID token, an access token or both |
| Hybrid | `implicitFlowEnabled: true` and `standardFlowEnabled: true` | A code plus an ID token, an access token or both |

The default response mode for these flows is a URL fragment. Register an exact callback URL and the application's web origin. The official JavaScript adapter reads the fragment, checks the nonce and clears the callback parameters. In hybrid mode it then redeems the code with PKCE.

```js
import Keycloak from 'keycloak-js';

const client = new Keycloak({
  url: 'https://accounts.example.org',
  realm: 'teams',
  clientId: 'portal',
});
const signedIn = await client.init({
  flow: 'hybrid',
  pkceMethod: 'S256',
  onLoad: 'login-required',
  scope: 'email',
});
if (signedIn) {
  const profile = await client.loadUserInfo();
  const email = document.querySelector('#email');
  if (email) email.textContent = profile.email ?? '';
}
```

Use `flow: 'implicit'` for an implicit-only application. Refresh tokens come from the token endpoint after code redemption. Keep tokens in memory and let the adapter manage the browser callback. See the [Chrome comparison](scripts/implicit.mjs) for both configurations.

### Detect logout in another tab

The OpenID Connect discovery document publishes `check_session_iframe`. With the official JavaScript adapter, register the application's origin under **Web origins** and keep the adapter’s hidden iframe mounted. Update the content inside your application’s root element when the user signs in or out.

```ts
import Keycloak from 'keycloak-js';

const keycloak = new Keycloak({
  url: 'http://127.0.0.1:8080',
  realm: 'teams',
  clientId: 'portal',
});
const status = document.querySelector('#status')!;
keycloak.onAuthLogout = () => {
  status.textContent = 'Signed out';
};
const signedIn = await keycloak.init({ onLoad: 'check-sso', pkceMethod: 'S256' });
status.textContent = signedIn ? 'Signed in' : 'Signed out';
```

**Upgrade change.** The iframe checks the client and origin once, then reads the browser’s session cookie locally. Browser logout updates other tabs on their next check. An administrator can end a session while the browser still holds its cookie. Token refresh and introspection check server-side state. Use [back-channel logout](#notify-applications-when-a-user-signs-out) for server notifications.

Use HTTPS in deployment and a loopback address for local development. The [two-tab example](scripts/session-frame.mjs) also checks silent sign-in and the browser’s response when it blocks storage access.

### Sign out of a browser session

Register the application's return URL under **Valid post logout redirect URIs**. With the adapter above, call `await keycloak.logout({ redirectUri: 'https://app.example.org/signed-out' })` from the sign-out button.

Applications using OpenID Connect directly can send a GET or a form POST to the discovery document’s `end_session_endpoint`. Send the signed ID token as `id_token_hint` to identify the sign-in. To ask for confirmation instead, send `client_id` and the registered `post_logout_redirect_uri`. The server returns the optional `state` value to the application.

**Upgrade change.** Browser logout with an ID token and an omitted return URL now shows a signed-out page with HTTP 200. Refresh-token logout continues to return HTTP 204. See [browser logout behavior](docs/compatibility.md#openid-connect-browser-logout) for the confirmation rules and client settings.

## Apply client types

Enable the experimental client types feature with `KC_FEATURES=client-types` or pass `features: ['client-types']` to `createKeycloakServer`. Keycloak’s four built-in types are `oidc`, `saml`, `sla` and `service-account`. For example, create a background worker with the official JavaScript admin client.

```js
const { id } = await admin.clients.create({
  clientId: 'report-worker',
  type: 'service-account',
});
const account = await admin.clients.getServiceAccountUser({ id });
```

The worker uses client credentials. The type enables its service account and disables browser redirects. Include the same `type` when updating a typed client. To define shared settings for a realm, use [the client types API](docs/compatibility.md#client-types).

## Register an application dynamically

Use the official admin client to create an initial access token. Give each deployment a short window and a registration count. The example registers a service that authenticates with a client secret. Set `issuer` to the HTTPS issuer URL of the same realm.

```js
import * as oidc from 'openid-client';

const ticket = await admin.realms.createClientsInitialAccess({ realm }, { count: 1, expiration: 300 });
const config = await oidc.dynamicClientRegistration(
  new URL(issuer),
  {
    client_name: 'Reports',
    grant_types: ['client_credentials'],
    response_types: [],
    token_endpoint_auth_method: 'client_secret_post',
  },
  undefined,
  { initialAccessToken: ticket.token },
);
const registration = config.clientMetadata();
const access = await oidc.clientCredentialsGrant(config);
```

Store the client secret and registration access token in a secret manager. Use the registration token as a bearer credential at `registration.registration_client_uri`. GET reads the client, PUT updates it and returns a replacement token, and DELETE removes the client. Include the original `client_id` in an update. An administrator can issue a replacement with `admin.clients.generateRegistrationAccessToken({ id })`, using the internal client ID.

The [registration workflow](test/registration-contract.mjs) also demonstrates Keycloak JSON and SAML service provider metadata. The [compatibility notes](docs/compatibility.md#dynamic-client-registration) cover policy settings and callback URLs.

### Limit registration to trusted hosts

The registration service checks the caller and the URLs submitted for the client separately. This example allows registration and management from the deployment server at `192.0.2.40`. It requires client URLs on `apps.example.org` or its subdomains. Replace the example address and domain with your own.

```js
const { id: parentId } = await admin.realms.findOne({ realm });
await admin.components.create({
  parentId,
  name: 'Application URLs',
  providerType: 'org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy',
  providerId: 'trusted-hosts',
  subType: 'authenticated',
  config: {
    'trusted-hosts': ['*.apps.example.org'],
    'host-sending-registration-request-must-match': ['false'],
    'client-uris-must-match': ['true'],
  },
});
await admin.components.create({
  parentId,
  name: 'Deployment server',
  providerType: 'org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy',
  providerId: 'trusted-hosts',
  subType: 'authenticated',
  config: {
    'trusted-hosts': ['192.0.2.40'],
    'host-sending-registration-request-must-match': ['true'],
    'client-uris-must-match': ['false'],
  },
});
```

Each component must pass. The source address comes from the network connection. For a reverse proxy deployment, configure the address the server sees on that connection. The URL check compares hostnames directly, including the host of each registered request and logout URI.

## Preview claims for a user

In the admin console, open **Clients → your client → Client scopes → Evaluate**. Choose a user and optional scopes. The mapper list shows where each claim comes from. The role view shows which realm or client roles the application may receive. The three generated examples show the access token, ID token and UserInfo payloads for that user.

The [evaluation example](test/evaluation-contract.mjs) uses the official admin client to compare these payloads with a real sign-in. To preview a specific audience, pass the target application's client ID to `evaluateGenerateAccessToken`. The preview uses the application's internal ID in `id` and the user's internal ID in `userId`.

```js
const example = await admin.clients.evaluateGenerateAccessToken({
  id: application.id,
  userId: user.id,
  scope: 'openid finance',
  audience: 'ledger',
})
```

A scope with role mappings contributes claims when the user has at least one matching role. This includes inherited roles. New realms provide optional `phone` and `address` scopes. Existing realms keep their assigned scopes and previously exposed profile fields during the mapper upgrade.

### Ask for access to specific projects

Enable the Keycloak preview feature with `KC_FEATURES=parameterized-scopes` or pass `features: ['parameterized-scopes']` to `createKeycloakServer`. A parameterized scope lets one client request a particular value, such as `project:blue`.

This example assumes an authenticated admin client, an existing OpenID Connect client with consent enabled and its internal ID in `clientId`.

```js
const project = await admin.clientScopes.create({
  name: 'project',
  protocol: 'openid-connect',
  attributes: {
    'is.parameterized.scope': 'true',
    'parameterized.scope.type': 'custom',
    'parameterized.scope.regexp': '[a-z]{2,20}',
    'include.in.token.scope': 'true',
    'display.on.consent.screen': 'true',
    'consent.screen.text': 'Read project {0}',
  },
  protocolMappers: [{
    name: 'Projects',
    protocol: 'openid-connect',
    protocolMapper: 'oidc-parameterized-scope-mapper',
    config: {
      'claim.name': 'projects',
      'jsonType.label': 'String',
      'access.token.claim': 'true',
      'introspection.token.claim': 'true',
    },
  }],
});
await admin.clients.addOptionalClientScope({ id: clientId, clientScopeId: project.id });
```

Request `scope=openid project:blue` at sign-in. The user sees **Read project blue** and the application receives `"projects": ["blue"]` in its regular access token. A later request for `openid project:blue project:red` prompts for red separately. Check project membership in the application before returning data. The claim records which values the client requested and the user approved.

See [parameter types and consent](docs/compatibility.md#parameterized-client-scopes) for supported types, mapper behavior and refresh checks.

### Request individual claims during sign-in

Add the **Claims parameter Token** mapper to an application or a client scope. Turn on **Add to ID token** and **Add to userinfo**. For an application with only the `basic` default scope, this request places the given name in the ID token and the email address in UserInfo.

```js
const url = oidc.buildAuthorizationUrl(config, {
  redirect_uri,
  scope: 'openid',
  code_challenge,
  code_challenge_method: 'S256',
  state,
  nonce,
  claims: JSON.stringify({
    id_token: { given_name: { essential: true } },
    userinfo: { email: { essential: true } },
  }),
});
```

Other enabled mappers continue to supply their usual fields. Each authorization keeps its own selection through refresh. See the [pushed request](scripts/par.mjs) and [signed request](scripts/request-object.mjs) examples.

To carry a display hint such as a report label, add **Claims parameter with value ID Token** and set the claim name to `request.label`. Request `'request.label': { essential: true, value: 'Quarterly report' }` inside `id_token`. Treat this string as application input. Use server-managed roles and verified identity fields for access decisions.

For a fixed field alongside the tokens, enable **Add to access token response** on a hardcoded claim mapper. With the name `app.lifetime`, type `int` and value `17`, the application can read `grant.app.lifetime` as a number. Each token destination has its own switch.

### Map nested token claims

Use a dot in a protocol mapper's claim name to group related fields. This example adds a numeric `total` to the `billing` object in the access token.

```js
await admin.clients.addProtocolMapper(
  { id: application.id },
  {
    name: 'Invoice total',
    protocol: 'openid-connect',
    protocolMapper: 'oidc-hardcoded-claim-mapper',
    config: {
      'claim.name': 'billing.total',
      'claim.value': '42',
      'jsonType.label': 'int',
      'access.token.claim': 'true',
    },
  },
);
```

The result is `{"billing":{"total":42}}`. Set a regex policy's `targetClaim` to `billing.total` and its pattern to `42` to match this value. A JSON claim with a list of invoice lines supports paths such as `receipt.lines[0].cost`.

**Upgrade change.** New tokens use nested objects for dotted mapper names. To keep a single key named `billing.total`, enter `billing\.total` in the admin console or use `'billing\\.total'` in JavaScript. Review existing mappers and their consumers together. The [shared workflow](test/authorization-attributes-contract.mjs) compares token issuance, UserInfo, introspection, renewal and authorization previews.

### Give each application a private subject

Use a [pairwise subject](https://openid.net/specs/openid-connect-core-1_0.html#PairwiseAlg) when applications should identify the same person independently. Each application stores the issuer and its own `sub` together as the account key. Review shared attributes such as email and username, which can also identify a person across applications.

For a client whose redirect URLs share one host, add the mapper with an empty configuration. The server creates and stores a random salt for that mapper.

```js
await admin.clients.addProtocolMapper(
  { id: application.id },
  {
    protocol: 'openid-connect',
    name: 'Private subject',
    protocolMapper: 'oidc-sha256-pairwise-sub-mapper',
    config: {},
  },
)
```

With [dynamic registration](#register-an-application-dynamically), send `subject_type: "pairwise"`. For redirects on multiple hosts, publish a [sector document](https://openid.net/specs/openid-connect-registration-1_0.html#SectorIdentifierValidation) containing a JSON array of all the redirect URLs. Set `KC_CLIENT_SECTOR_ORIGINS=https://login.example.org` or pass `clientSectorOrigins: ['https://login.example.org']` to the server. Supply the full document URL as `sector_identifier_uri` during registration or as `config.sectorIdentifierUri` in the mapper.

Keep the sector host and salt stable across deployments. Changing either can give a returning user a new account key. For applications that intentionally share identities, use a common sector host and a shared client scope containing the mapper. See [subject handling and migration](docs/compatibility.md#pairwise-subjects).

### Keep profile data out of access tokens

Use a lightweight access token when the receiving API can call the realm for current claims. For example, a browser application can receive an ID token for the signed-in user while the reports API retrieves roles and email through introspection.

This example uses an authenticated admin client, a registered `reports-api` confidential client and the internal ID of the browser application. Preserve any other application attributes when updating it.

```js
const current = await admin.clients.findOne({ id: application.id });
await admin.clients.update({ id: application.id }, {
  attributes: {
    ...current.attributes,
    'client.use.lightweight.access.token.enabled': 'true',
  },
});
await admin.clients.addProtocolMapper({ id: application.id }, {
  name: 'Reports audience',
  protocol: 'openid-connect',
  protocolMapper: 'oidc-audience-mapper',
  config: {
    'included.client.audience': 'reports-api',
    'access.token.claim': 'true',
    'lightweight.claim': 'true',
    'introspection.token.claim': 'true',
  },
});
```

The reports API authenticates to the realm over HTTPS. Keep its credentials on the server. Use the introspection endpoint from the trusted issuer's discovery document.

```js
const response = await fetch(metadata.introspection_endpoint, {
  method: 'POST',
  body: new URLSearchParams({
    client_id: 'reports-api',
    client_secret: reportsSecret,
    token: accessToken,
  }),
});
if (!response.ok) throw new Error('Introspection failed');
const result = await response.json();
if (result.active !== true) throw new Error('Inactive token');
```

Check the required roles, scopes and any proof binding before serving the request. Enable **Add to lightweight access token** on each mapper the application needs locally. To use UserInfo with these tokens, set `allow.userinfo.with.lightweight.access.token` to `"true"` on the issuing client and request `openid`. The [compatibility guide](docs/compatibility.md#lightweight-access-tokens) covers claim selection, the signed introspection option and client policies.

## Ask users to approve application access

Enable **Consent required** in the client's settings. For new clients with this option, the server defaults to restricted role scope. Assign the roles the application needs through its scope mappings. Use the browser authorization code flow for interactive approval.

For each client scope, enable **Display on consent screen** and set **Consent screen text** to a short explanation of what the application can do. A photo application might request an optional `gallery` scope labeled “Read photos”. The first request for that scope shows the label, and subsequent requests reuse the user's approval.

Users can open **Applications** in the account console to review permissions. **End application session** signs them out of that application while keeping their choices. **Remove access** revokes the grant and ends the application's sessions. Other applications stay signed in.

The [browser example](scripts/consent.mjs) requests an additional permission, checks silent sign-in and verifies revocation. The [account and admin example](test/consent-contract.mjs) shows how to list and update grants.

## Remember a browser sign-in

Enable **Remember me** under **Realm settings → Login** to offer a checkbox on the sign-in form. Users who select it can return in a new browser session until their idle or absolute deadline. For example, the following realm update gives remembered sign-ins a seven-day idle timeout and a thirty-day maximum.

```ts
await admin.realms.update(
  { realm },
  {
    rememberMe: true,
    ssoSessionIdleTimeoutRememberMe: 604800,
    ssoSessionMaxLifespanRememberMe: 2592000,
  },
);
```

The two timeouts use seconds. A value of `0` inherits the corresponding ordinary SSO timeout. The application’s own session limits still apply. Explicit browser logout clears the sign-in cookies and the saved username. After an idle timeout the form can still suggest the username, which the browser stores for up to one year. An explicit OpenID Connect `login_hint` takes precedence.

**Upgrade change.** New ordinary sign-ins now use a session-only identity cookie. Earlier versions set a persistent cookie for every sign-in. The realm defaults to `rememberMe: false`, and existing sessions keep their recorded deadlines. Enable the option for users who want sign-in to survive a browser restart.

## Set application session timeouts

Set **Client session idle** and **Client session max** in **Realm settings → Sessions**. The Admin REST fields are `clientSessionIdleTimeout` and `clientSessionMaxLifespan`, in seconds. A value of `0` inherits the matching single sign-on (SSO) timeout.

For example, give an application 10 minutes of idle time and an hour of total use, with five-minute access tokens. Choose values within the realm’s SSO limits.

```ts
const client = await admin.clients.findOne({ id });
await admin.clients.update({ id }, {
  attributes: {
    ...client?.attributes,
    'client.session.idle.timeout': '600',
    'client.session.max.lifespan': '3600',
    'access.token.lifespan': '300',
  },
});
```

A refresh extends the idle deadline up to the original maximum. An application that joins an existing sign-in starts its own clock. After that application times out, the browser can sign in silently while SSO remains active.

**Upgrade change.** Access and ID tokens now use the configured token lifespan and the absolute session limits. Their signed expiry can fall after the idle deadline. The server checks the live session on UserInfo and introspection requests. Services that verify tokens locally should choose a token lifespan that fits their access policy.

## Limit concurrent sign-ins

Add **User session count limiter** to an authentication flow to cap each user's online sessions. A browser that opens several applications counts once for the realm and once for each connected client. Each password grant starts a separate session. Existing offline grants stay available.

1. In **Authentication → Flows**, duplicate the **browser** flow. Inside its **forms** subflow, add **User session count limiter** after the sign-in steps and set it to **Required**.
2. Open the execution settings. For example, choose a realm limit of `3` and a client limit of `1`. Set either value to `0` to leave that limit open.
3. Choose **Deny new session** to keep existing sign-ins and show a message to the user. Choose **Terminate oldest session** to make room by signing out the least recently active sessions.
4. Bind the copy as the realm's **Browser flow**. For password grants, add the same execution after credential validation in a copy of **direct grant** and bind it as the **Direct grant flow**.

Each flow opts in separately. A limiter in the forms subflow runs during interactive authentication. An existing single sign-on cookie can skip that subflow. To apply the policy after external sign-in, include the execution in the identity provider's **Post login flow**.

The [admin client example](test/session-count.mjs) shows the execution settings and both behavior values. The [browser workflow](scripts/session-count.mjs) shows how to check limits, list connected clients and end a shared sign-in.

## Suspend an account or end its sessions

To suspend access temporarily, turn off **Enabled** in the user's settings or use the `disable-user` workflow step. The realm keeps the user's online and offline sessions until their normal deadlines. Enabling the account again lets the user resume with credentials that are still valid.

**Upgrade change.** Earlier versions ended sessions automatically on disablement. To require a fresh sign-in after re-enablement, disable the account and then sign it out explicitly. With the admin client configured for the user's realm, pass the user's ID to both calls.

```ts
await admin.users.update({ id }, { enabled: false });
await admin.users.logout({ id });
```

The second call ends online and offline sessions and sends configured logout notifications. Applications that validate access tokens locally can continue to accept them until expiry. Use token introspection when access decisions need current account status.

### Let users sign out their own devices

Open **Account security → Device activity** to review the current browser and other sessions. Expand a session to see its IP address, applications, start time and expiry. Choose **Sign out** on the session you want to end.

For API access, send `Accept: application/json` and a bearer token with `view-profile` or `manage-account` on the account client. Sign-out requires `manage-account`. The [session example](test/account-logout-contract.mjs) checks the result through UserInfo and event history.

| Request under `/realms/{realm}/account` | Effect |
| --- | --- |
| `GET /sessions` | List online sessions and their applications. |
| `GET /sessions/devices` | Group online and offline sessions by operating system and version. |
| `DELETE /sessions/{id}` | End the user's online and offline sessions with this ID. Repeated requests return HTTP 204. |
| `DELETE /sessions` | End other sessions, including offline sessions. |
| `DELETE /sessions?current=true` | End every session for the user, including the caller. |

Session timestamps use Unix seconds. The `current` flag identifies the session used to call the API. Device labels come from the browser header at sign-in. Treat them as a display aid. Several devices can share the same operating system and version.

**Linked sessions.** A browser that requests offline access during an existing sign-in shares its public session ID with the offline grant. Explicitly ending the offline session also closes that browser sign-in. This applies even when calling `DELETE /sessions` from the linked browser. Ordinary browser sign-out preserves offline access.

### Manage verifiable credential grants

Enable `KC_FEATURES=oid4vc-vci` and set `verifiableCredentialsEnabled: true` on the realm. Administrators can grant a credential scope and refresh the stored profile snapshot. Users can review and revoke their grants in **Verifiable credentials** in the Account Console. See the [API, privacy and transfer guide](docs/compatibility.md#verifiable-credential-management) for the supported operations and current wallet integration scope.

## Suspend an application or a realm

Turn off **Enabled** for a client to suspend that application. The `disable-client` workflow step has the same effect. Other applications can continue using a shared browser sign-in. Enabling the client again allows its unexpired grants to resume.

Turning off **Enabled** for a realm stops new sign-ins, token issuance, refresh and introspection. Discovery, signing keys and SAML metadata stay public. Valid access tokens still work for UserInfo and authenticated account reads. Users and administrators can still sign out existing sessions.

**Upgrade change.** Earlier versions deleted the client's or realm's sessions automatically. Both now retain online and offline sessions through suspension. For permanent revocation, end the affected sessions explicitly. For example, to retire a user's access across all applications, call `admin.users.logout({ id })`. To end a single sign-in, use `admin.realms.deleteSession({ realm, session, isOffline })`. Ending a shared browser sign-in closes every connected application. The account console's **End application session** action affects just the selected application.

## Notify applications when a user signs out

Use [OpenID Connect Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html) to close an application's local session when the user signs out of the realm. Set `KC_CLIENT_ADMIN_ORIGINS=https://app.example.org` or pass `clientAdminOrigins: ['https://app.example.org']` to the server. The origin list also controls adapter administration callbacks. For local development, use an HTTP loopback origin with its port.

Configure the client through the admin API with these settings.

```ts
const logoutSettings = {
  frontchannelLogout: false,
  attributes: {
    'backchannel.logout.url': 'https://app.example.org/oidc/logout',
    'backchannel.logout.session.required': 'true',
    'backchannel.logout.revoke.offline.tokens': 'false',
  },
};
```

The receiver gets a form POST with one `logout_token` field. Verify its signature with the realm's published keys, check the issuer, audience, signing algorithm, times and logout event, and reject a nonce. Track the token ID (`jti`) for replay protection. Match the session ID (`sid`) to the original ID token, or use the issuer and subject to close that user's sessions when the client requests subject-only logout. Return HTTP 200 or 204 after processing.

Applications connected through the same browser sign-in now see the same `sid` and `session_state`. Each grant keeps its own refresh token. The [browser example](scripts/backchannel-logout.mjs) verifies callbacks for two applications, including a repeat authorization.

### Notify applications through the browser

Use front-channel logout when the application clears its session through a browser request. Configure each participating OpenID Connect client with an absolute callback URL.

```ts
await admin.clients.update(
  { id: clientId },
  {
    frontchannelLogout: true,
    attributes: {
      'frontchannel.logout.url': 'https://app.example.org/oidc/browser-logout',
      'frontchannel.logout.session.required': 'true',
    },
  },
);
```

Here `clientId` is the internal ID returned by `admin.clients.create`. The browser loads the callback in a hidden iframe. Allow the realm’s origin to embed this page. Match the `iss` and `sid` query parameters to the issuer and session ID saved at sign-in, clear the matching local session and return a small response. Browser privacy settings can limit iframe access to cookies.

The logout page lists the participating applications. When a return URL is registered and requested, the browser follows it after the frames finish loading. Users can also select **Continue**. The [Chrome workflow](scripts/frontchannel-logout.mjs) shows a shared sign-in with both browser and server callbacks.

## Limit scopes during token exchange

Enable standard token exchange on the requesting client and include that client in the original access token’s audience. The following realm policy limits each exchange to scopes carried by the original token. It keeps the current profiles and policies.

```js
const limited = {
  name: 'Limit exchanged scopes',
  executors: [{ executor: 'downscope-assertion-grant-enforcer', configuration: {} }],
};
const { profiles } = await admin.clientPolicies.listProfiles();
await admin.clientPolicies.createProfiles({ profiles: [...profiles, limited] });
const { policies } = await admin.clientPolicies.listPolicies();
await admin.clientPolicies.updatePolicy({
  policies: [...policies, {
    name: 'Scope limits for exchange',
    enabled: true,
    conditions: [{
      condition: 'grant-type',
      configuration: { grant_types: ['urn:ietf:params:oauth:grant-type:token-exchange'] },
    }],
    profiles: [limited.name],
  }],
});
```

For example, a token with `openid profile email` can request `openid`. If the receiving client has `profile` and `billing` as visible default scopes, the exchange keeps `profile` and drops `billing`. Explicitly requesting `billing` returns HTTP 400 with `invalid_scope`. Default scopes marked hidden, such as `basic` and `roles`, keep their mappers.

See [scope restrictions](docs/compatibility.md#token-exchange-scope-restrictions) for mapper selection, UserInfo and introspection.

## Rotate refresh tokens

Enable **Revoke Refresh Token** in the realm’s token settings to issue a replacement on each renewal. With the admin client, use the following settings for single use.

```ts
await admin.realms.update({ realm }, { revokeRefreshToken: true, refreshTokenMaxReuse: 0 });
```

Save the replacement before starting the next renewal. If several requests need fresh access at once, have them await the same renewal. Each independently issued grant has its own rotation history, including each UMA requesting party token. A replacement keeps its family’s `reuse_id`.

**Retry behavior changed.** A reuse limit of one permits the first renewal and one retry with the same token. Use the most recent replacement. Exceeding the limit or presenting a stale token ends that application’s session for the affected sign-in, including its other tabs. Other applications keep their sessions. The application can authorize again through the browser’s active SSO session.

Run `npm run test:refresh-rotation` to check two applications sharing a sign-in in Chrome. The [API example](test/refresh-rotation-contract.mjs) includes ordinary, offline and permission grants.

## Keep an application connected after sign-out

Use `offline_access` for a background task that runs on behalf of a user. Request it during authorization and include `openid` for OpenID Connect. An application with **Consent required** enabled shows **Offline Access** on the approval screen. The user needs the `offline_access` realm role, and the client needs that role in scope. New realms include the role through their default role and assign the matching client scope as optional.

Store the returned refresh token in a protected server-side store. Renew access through the token endpoint before the idle deadline and save the refresh token returned with each successful renewal. The [offline access example](test/offline-contract.mjs) covers renewal, session queries and revocation with the official admin client.

In **Realm settings → Sessions**, set the offline idle timeout and optionally enable an absolute maximum. The default idle timeout is 30 days. When enabled, the default maximum is 60 days from the first grant. The client settings `client.offline.session.idle.timeout` and `client.offline.session.max.lifespan` use seconds and apply within the realm limits. An explicit positive client maximum also works when the realm-wide offline maximum is off.

Browser sign-out leaves offline access available. Users can open **Applications → Remove access** to withdraw permission. Administrators can end one offline session with `admin.realms.deleteSession({ realm, session, isOffline: true })` or sign the user out of all sessions with `admin.users.logout({ id })`.

On upgrade, existing clients keep their assigned scopes. Add `offline_access` as an optional client scope to each existing application that needs it.

## Encrypt ID tokens and UserInfo

Give the server a JSON Web Key Set (JWKS) with the client’s public encryption key. Keep its matching private key in the application. The example uses the official admin client and a public RSA JWK named `recipient`. Give each key a distinct `kid` so the application can select the matching private key during rotation.

```js
await admin.clients.update({ id }, {
  attributes: {
    'use.jwks.string': 'true',
    'jwks.string': JSON.stringify({
      keys: [{ ...recipient, kid: 'documents-1', use: 'enc', alg: 'RSA-OAEP-256' }],
    }),
    'id.token.encrypted.response.alg': 'RSA-OAEP-256',
    'id.token.encrypted.response.enc': 'A256GCM',
    'user.info.response.signature.alg': 'ES256',
    'user.info.encrypted.response.alg': 'RSA-OAEP-256',
    'user.info.encrypted.response.enc': 'A256GCM',
  },
});
```

Request the `openid` scope. Decrypt the ID token with the application’s private key, then verify the inner signature with the realm JWKS. Check the issuer, audience, expiration and the nonce from the sign-in request. The [client encryption workflow](test/encryption-contract.mjs) shows login, refresh and UserInfo verification. With the settings above, UserInfo returns a signed, encrypted JWT with content type `application/jwt`.

Client updates preserve omitted attributes. Set the relevant algorithm and encryption method to empty strings to clear them together. For remote key rotation, set `use.jwks.url` to `true`, set `jwks.url` to the client’s JWKS endpoint and add its HTTPS origin to `KC_CLIENT_JWKS_ORIGINS` or the library’s `clientJwksOrigins` array. Use comma-separated origins in the environment variable. The server reads the endpoint directly for each encrypted response. It accepts loopback HTTP origins for local testing.

To import a signing certificate, choose **Clients → your client → Keys → Import** in the admin console. Select **Certificate PEM** and upload the public certificate. For a JWKS upload, include a signing key alongside any encryption keys. PKCS12 downloads use AES and SHA-256. Install OpenSSL 3 with the legacy provider to import older PKCS12 certificate bags from Java Keycloak.

## Manage client certificates with Java keystores

Open **Clients → your client → Keys** and choose **Generate RSA keys**. Set a key alias, key size, validity and two passwords. Keep the downloaded archive in your application’s secret store. It contains the private key and certificate. Keycloak stores the public certificate and returns public entries on later downloads.

| Format | Runtime |
| --- | --- |
| PKCS12 | Node.js with the bundled PKIjs dependency |
| JKS | JDK `keytool` on `PATH` or an absolute `KC_KEYTOOL_PATH` |
| BCFKS | The same JDK tool and `KC_BCPROV_JAR` pointing to a trusted Bouncy Castle `bcprov` JAR |

The server checks paths at startup. For an embedded deployment, set `javaKeyStores.keytool` and `javaKeyStores.bouncyCastleProvider` to absolute paths. Use long, distinct passwords. The JDK tool requires at least six characters for each password when creating an archive.

With the admin client, create the application and download its signing key in one of the supported formats. Supply `keyPassword` and `storePassword` from your secret manager.

```ts
const { id } = await admin.clients.create({
  clientId: 'reports',
  clientAuthenticatorType: 'client-jwt',
  serviceAccountsEnabled: true,
});
const ref = { id, attr: 'jwt.credential' };
const archive = await admin.clients.generateAndDownloadKey(ref, {
  format: 'JKS',
  keyAlias: 'reports',
  keyPassword,
  storePassword,
  keySize: 3072,
  validity: 2,
  realmCertificate: true,
  realmAlias: 'issuer',
});
```

Use `reports` to sign a client assertion. The separate `issuer` entry contains the realm’s public signing certificate. For a public certificate import, choose **Import** and supply the archive, alias and store password. The [keystore checks](docs/compatibility.md#client-certificates-and-encryption) exercise both directions with Java.

## Rotate client secrets with a grace period

A client profile defines what the server enforces. A policy selects which clients receive that profile. The example below uses the official admin client in a new application realm. The write operations replace their respective lists. For an existing realm, read both lists first and preserve the other entries when saving.

```js
const rotation = {
  name: 'Service rotation',
  executors: [{
    executor: 'secret-rotation',
    configuration: {
      'expiration-period': 2592000,
      'rotated-expiration-period': 86400,
      'remaining-rotation-period': 604800,
    },
  }],
};
await admin.clientPolicies.createProfiles({ profiles: [rotation] });
await admin.clientPolicies.updatePolicy({
  policies: [{
    name: 'Service credentials',
    enabled: true,
    conditions: [
      { condition: 'client-type', configuration: { protocol: 'openid-connect' } },
      { condition: 'client-access-type', configuration: { type: ['confidential'] } },
    ],
    profiles: [rotation.name],
  }],
});
```

The three periods use seconds. Here each new secret lasts 30 days. An update through dynamic registration in the last seven days generates a replacement. An administrator can also call `admin.clients.generateNewClientSecret({ id })` to rotate immediately. Move the returned value into the service's secret manager. The immediately preceding secret continues to work for one day, so deployments can roll over gradually. Call `admin.clients.invalidateSecret({ id })` after all instances have switched.

See the [client policy checks](test/client-policy-contract.mjs) for the full lifecycle and the [compatibility notes](docs/compatibility.md#client-policies-and-secret-rotation) for supported policy settings.

## Limit client redirects and require sign-in parameters

This profile accepts callback and logout URLs under `https://portal.example.org/`. Attach it to the realm's OpenID Connect clients. The example keeps the existing profiles and policies.

```js
const portal = {
  name: 'Portal sign-in',
  executors: [
    {
      executor: 'secure-client-uris-pattern',
      configuration: {
        'client-uri-fields': ['redirectUris', 'postLogoutRedirectUris'],
        'allowed-patterns': ['https://portal[.]example[.]org/.*'],
      },
    },
    { executor: 'secure-session', configuration: {} },
  ],
};
const { profiles } = await admin.clientPolicies.listProfiles();
await admin.clientPolicies.createProfiles({ profiles: [...profiles, portal] });
const { policies } = await admin.clientPolicies.listPolicies();
await admin.clientPolicies.updatePolicy({
  policies: [...policies, {
    name: 'Portal clients',
    enabled: true,
    conditions: [{ condition: 'client-type', configuration: { protocol: 'openid-connect' } }],
    profiles: [portal.name],
  }],
});
```

Each submitted URI must match a complete pattern. On a partial edit, the check covers the fields in that edit. To review existing clients, submit their current callback and logout URLs. Use RE2 syntax and include a separate pattern for any relative path or special value you accept.

With `secure-session`, send a fresh `nonce` on authorization requests that include the `openid` scope. Send `state` on other OAuth authorization requests. Applications can send both and verify them on return.

See [URI and session policy behavior](docs/compatibility.md#uri-and-session-policies) for the full field list and refresh response settings.

## Verify an intent before sign-in

An application can ask the server to confirm that an intent belongs to the client starting sign-in. Approve the verifier's origin with `KC_INTENT_BINDING_ORIGINS=https://payments.example.org` or pass `intentBindingOrigins: ['https://payments.example.org']` to the embedded server. The CLI accepts a comma-separated list. Use HTTPS in deployments and loopback HTTP for local testing.

Add this executor to an OpenID Connect client profile and select the profile with a [client policy](#limit-client-redirects-and-require-sign-in-parameters).

```js
const verifyTransfer = {
  executor: 'intent-client-bind-checker',
  configuration: {
    'intent-name': 'transfer',
    'intent-client-bind-check-endpoint': 'https://payments.example.org/check',
  },
};
```

Send the following JSON as the authorization request's `claims` parameter.

```json
{ "id_token": { "transfer": { "essential": true, "value": "payment-42" } } }
```

For a client called `checkout`, the server posts `{"client_id":"checkout","intent_id":"payment-42"}` to the verifier. Return a successful HTTP response containing `{"is_bound":true}` to continue or `{"is_bound":false}` to decline. The check runs when the browser enters authorization, including when it presents a pushed request URI.

Run `npm run test:intent-binding` for a local end-to-end example. See [intent binding](docs/compatibility.md#intent-binding) for verification limits and policy changes during sign-in.

## Apply a client policy by role or group

Use `client-roles` to match a role defined by an application. To select the person making the change, use `client-updater-source-roles` for effective roles or `client-updater-source-groups` for direct group membership.

For example, add this policy to the realm’s policy list after creating a profile named `Partner review`. It applies when a member of `/Partners/Editors` with the `reviewer` realm role edits a client. The role may come from a composite role or a parent group.

```js
const partnerReview = {
  name: 'Partner editors',
  enabled: true,
  mode: 'STRICT',
  conditions: [
    { condition: 'client-updater-source-groups', configuration: { groups: ['/Partners/Editors'] } },
    { condition: 'client-updater-source-roles', configuration: { roles: ['reviewer'] } },
  ],
  profiles: ['Partner review'],
};
const { policies } = await admin.clientPolicies.listPolicies();
await admin.clientPolicies.updatePolicy({ policies: [...policies, partnerReview] });
```

`STRICT` requires every condition to match. The default mode, `DEFAULT`, considers the conditions that apply at the current stage. It requires at least one match and every applicable condition must match. For example, a grant-type condition applies during the token request and abstains during client creation.

## Notify application nodes

For a Keycloak adapter that receives administration callbacks, configure the client’s `adminUrl`. Set `KC_CLIENT_ADMIN_ORIGINS` to the comma-separated HTTPS origins of the receiver nodes, or pass them in `clientAdminOrigins` when starting the server. For local tests, use a loopback HTTP origin.

```ts
const [reports] = await admin.clients.find({ clientId: 'reports' });
const id = reports.id!;
await admin.clients.addClusterNode({ id, node: 'east.example.org' });
const availability = await admin.clients.testNodesAvailable({ id });
console.log(availability.successRequests, availability.failedRequests);
```

Set a client’s `notBefore` to a Unix timestamp in seconds to reject older access and refresh tokens. Then call `admin.clients.pushRevocation({ id })` to send the cutoff to its adapters. For a realm-wide cutoff, update the realm’s `notBefore` and call `admin.realms.pushRevocation({ realm })`. See the [cluster workflow](test/cluster-contract.mjs) for registration, renewal, removal and permissions.

### Register an application instance

A confidential OpenID Connect client can register each instance when it starts. The example uses a client configured for `client_secret_post`. Set `issuer` to the realm issuer and load `clientSecret` from the application’s secret manager.

```js
async function updateNode(action, host) {
  const response = await fetch(issuer + '/clients-managements/' + action, {
    method: 'POST',
    body: new URLSearchParams({
      client_id: 'reports',
      client_secret: clientSecret,
      client_cluster_host: host,
    }),
  });
  if (response.status !== 204) throw new Error('Node update failed with HTTP ' + response.status);
}

await updateNode('register-node', 'east.example.org');
```

Repeat the registration to renew the timestamp before `nodeReRegistrationTimeout` expires. During shutdown, call `await updateNode('unregister-node', 'east.example.org')`. Repeated removal succeeds. Each node uses a bare DNS name or IP address. The client’s administration URL supplies the port and path.

To limit registrations to the east and west instances, add this executor to a client profile and select it with a client policy.

```js
const nodePolicy = {
  executor: 'secure-client-node-hostname',
  configuration: {
    'hostname-allowed-patterns': ['(east|west)[.]example[.]org'],
  },
};
```

The server compares each lowercased hostname against the full pattern. See the [node management workflow](test/node-management-contract.mjs) for profile setup, IPv6 registration, batch submissions and audit events.

## Rotate a realm signing key

Open **Realm settings → Keys → Providers**. Add an `rsa-generated` provider, set its priority above the current RS256 provider and turn **Active** off. Save it. The realm now publishes the new public key alongside the old one. The current signer keeps issuing tokens while applications refresh their key caches.

The same operation works through the official admin client. In this example, the client is authenticated and configured for the target realm.

```js
const realm = admin.realmName;
const { id: parentId } = await admin.realms.findOne({ realm });
const keys = await admin.realms.getKeys({ realm });
const current = keys.keys.find((key) => key.kid === keys.active.RS256);
const next = await admin.components.create({
  parentId,
  providerType: 'org.keycloak.keys.KeyProvider',
  providerId: 'rsa-generated',
  name: 'next-signing-key',
  config: {
    algorithm: ['RS256'],
    keySize: ['2048'],
    priority: [String(current.providerPriority + 10)],
    active: ['false'],
  },
});
```

Once applications have refreshed their JWKS and SAML metadata, activate the new provider. Confirm its key ID in **Keys list**. Set the previous provider to passive by turning **Active** off and leaving **Enabled** on. After its tokens expire and relying parties have refreshed their caches, disable or delete it. The [rotation workflow](test/key-contract.mjs) exercises each step and checks the resulting signatures.

Refresh tokens use a separate HS512 provider. Keep the previous HMAC provider enabled while sessions still need it. Store database backups with the same protection as the signing keys.

## Give a reviewer access to one user

Fine-grained admin permissions V2 are available by default. Turn them on for a development realm and use the realm's `admin-permissions` client to create a policy. In this example, `reviewerId` identifies the person who can read the account, and `subjectId` identifies the account they can read. Both users belong to the current realm.

```js
await admin.realms.update({ realm }, { adminPermissionsEnabled: true });
const { adminPermissionsClient } = await admin.realms.findOne({ realm });
const { id } = adminPermissionsClient;
const reviewer = await admin.clients.createPolicy(
  { id, type: 'user' },
  { name: 'Account reviewer', type: 'user', users: [reviewerId] },
);
const permission = await admin.clients.createPermission(
  { id, type: 'scope' },
  {
    name: 'Read one account',
    type: 'scope',
    resourceType: 'Users',
    resources: [subjectId],
    scopes: ['view'],
    policies: [reviewer.id],
  },
);
```

The reviewer can now read that user by ID. Add the `realm-management` client's `query-users` role to let the reviewer search the directory. The server filters results and counts to the accounts they can view. An empty `resources` list applies a permission to **every resource of the selected type**.

To pause delegated access, update the realm with `{ adminPermissionsEnabled: false }`. The realm keeps its policies for reuse. The [V2 guide](docs/compatibility.md#fine-grained-admin-permissions-v2) covers delegation scopes, transfer and verification.

## Delegate administration of one client

For compatibility with Keycloak’s legacy management permissions, set `KC_FEATURES=admin-fine-grained-authz:v1` or pass `features: ['admin-fine-grained-authz:v1']` to the embedded server. Use a realm administrator to create the following example in a development realm. The `viewerId` identifies an existing user in the same realm.

```js
const reports = await admin.clients.create({ clientId: 'reports' });
const ref = await admin.clients.updateFineGrainPermission(reports, { enabled: true });
const [management] = await admin.clients.find({ clientId: 'realm-management' });
const reader = await admin.clients.createPolicy(
  { id: management.id, type: 'user' },
  { name: 'Report reviewer', users: [viewerId] },
);
const query = { id: management.id, type: 'scope', permissionId: ref.scopePermissions.view };
const view = await admin.clients.findOnePermission(query);
await admin.clients.updatePermission(query, { ...view, policies: [reader.id] });
```

The user can now view the reports client by ID. The policy list in this example replaces the policies on the new view permission. For an existing client, review its associated policies first. See [management permissions](docs/compatibility.md#management-permissions) for scope checks, transfer and cleanup.

## Protect application resources

Enable Authorization Services and service accounts on a confidential OpenID Connect client. New resource servers start in enforcing mode. Define the protected resource, a scope, an identity policy and a permission connecting them. For example, the following admin client calls let members of the `billing` realm role read invoices.

```js
const { id } = await admin.clients.create({
  clientId: 'invoice-api',
  serviceAccountsEnabled: true,
  authorizationServicesEnabled: true,
});
const view = await admin.clients.createAuthorizationScope({ id }, { name: 'view' });
const invoice = await admin.clients.createResource(
  { id },
  { name: 'Invoice', type: 'urn:billing:invoice', uris: ['/invoices/*'], scopes: [view] },
);
const billing = await admin.roles.findOneByName({ name: 'billing' });
const readers = await admin.clients.createPolicy(
  { id, type: 'role' },
  { type: 'role', name: 'Readers', roles: [{ id: billing.id, required: true }] },
);
await admin.clients.createPermission(
  { id, type: 'scope' },
  {
    name: 'Read invoices',
    type: 'scope',
    resources: [invoice._id],
    scopes: [view.id],
    policies: [readers.id],
  },
);
```

Use a signed-in user's access token to request permission from the realm's token endpoint. This example checks a single operation. The application enforces the result before returning the invoice.

```js
const response = await fetch(issuer + '/protocol/openid-connect/token', {
  method: 'POST',
  headers: { authorization: 'Bearer ' + accessToken },
  body: new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:uma-ticket',
    audience: 'invoice-api',
    permission: 'Invoice#view',
    response_mode: 'decision',
  }),
});
const canView = response.ok && (await response.json()).result === true;
```

Use `response_mode=permissions` to inspect individual grants. Omit `response_mode` to receive a signed requesting party token. The API should verify the signature, issuer, audience and expiry, then check the exact resource ID and scope in `authorization.permissions`. A successful request for multiple scopes can grant a subset.

The [authorization workflow](test/authorization-contract.mjs) also demonstrates metadata discovery, permission tickets, token introspection, refresh and settings transfer. The [policy workflow](test/policy-contract.mjs) combines client, group, client scope, time and email conditions.

### Request access by type or URI

The server-owned `Invoice` above defines scopes and permissions for user-owned invoices of the same type. Create an instance for an existing user with ID `ownerId`.

```js
const personal = await admin.clients.createResource(
  { id },
  {
    name: 'Invoice 42',
    type: 'urn:billing:invoice',
    owner: { id: ownerId },
    uris: ['/invoices/42'],
  },
);
```

To check one invoice, use `permission: personal._id + '#view'`. To list the signed-in user's own invoices that they may read, use `permission: 'resource-type-owner:urn:billing:invoice#view'` and `response_mode: 'permissions'`. The role policy still applies. Check the returned resource IDs before displaying any invoice.

For a URI lookup, set `permission_resource_format: 'uri'`, `permission_resource_matching_uri: 'true'` and `permission: '/invoices/42#view'`. An exact URI takes precedence over the server's `/invoices/*` fallback. See [resource selection](docs/compatibility.md#resource-selection) for the other selectors and ticket behavior.

### Limit a permission request

Use repeated `permission` fields to request resources in priority order. This example evaluates the personal invoice first. If it uses the single available place, the second selector is skipped even if the policy denies the first.

```js
const fields = new URLSearchParams({
  grant_type: 'urn:ietf:params:oauth:grant-type:uma-ticket',
  audience: 'invoice-api',
  response_mode: 'permissions',
  response_permissions_limit: '1',
  response_include_resource_name: 'false',
});
fields.append('permission', personal._id + '#view');
fields.append('permission', invoice._id + '#view');
```

A type selector can return its full group. Check the exact IDs and scopes on the resulting grant. The `upgraded` flag can remain true when the previous and current grants share only one scope. See [permission limits and metadata](docs/compatibility.md#permission-limits-and-metadata) for examples.

### Send context with a permission ticket

An invoice API can send its review decision when it creates a ticket. This example uses a protection access token from the API’s service account. The API looks up the current review state for the invoice and supplies a value on every request.

```js
const response = await fetch(issuer + '/authz/protection/permission', {
  method: 'POST',
  headers: { authorization: 'Bearer ' + protectionToken, 'content-type': 'application/json' },
  body: JSON.stringify([{
    resource_id: invoiceResourceId,
    resource_scopes: ['publish'],
    claims: { review: [approved ? 'approved' : 'pending'] },
  }]),
});
if (!response.ok) throw new Error('Ticket creation failed');
const { ticket } = await response.json();
```

Use a regex policy with `targetContextAttributes: true`, `targetClaim: 'review'` and `pattern: 'approved'`. Require the publisher’s verified role as well. A caller can supply context attributes of its own. Ticket values take precedence for matching keys. Keep sensitive information out of context because the application can read it in the resulting permission token.

See [UMA claims and signed subjects](docs/compatibility.md#uma-claims-and-signed-subjects) for the claim formats, identity checks and renewal behavior.

### Keep an API in the audience after renewal

**Upgrade change.** The initial UMA access token uses the resource server's protocol mappers. A renewed access token uses the application's mappers. If your application renews permission tokens for `invoice-api`, include that API in its audience. This example assumes the application is registered as `portal`.

```js
const [portal] = await admin.clients.find({ clientId: 'portal' });
await admin.clients.addProtocolMapper(
  { id: portal.id },
  {
    name: 'Invoice API audience',
    protocol: 'openid-connect',
    protocolMapper: 'oidc-audience-mapper',
    config: {
      'included.client.audience': 'invoice-api',
      'access.token.claim': 'true',
    },
  },
);
```

The mapper adds an audience to the application's access tokens. The API still checks the requested resource and scope. For introspection with `token_type_hint=requesting_party_token`, check both `active` and the matching entry in `permissions`. An active access token can have an empty permissions list.

The [JavaScript adapter example](scripts/uma-adapter.mjs) uses `keycloak-js` to sign in, request a permission by resource ID, and add a second permission with a ticket. Run `npm run test:uma-adapter` to exercise it in Chrome.

### Let people share resources

Enable `userManagedAccessAllowed` on the realm to show **Resources** in the account console. Create a resource with `owner: { id: userId }`, `ownerManagedAccess: true` and the scopes the owner can share.

When a requester redeems a UMA permission ticket, the server returns the approved scopes and records outstanding scopes for the owner to review. If all requested scopes need approval, the response is HTTP 403 with `access_denied` and `request_submitted`. Use `submit_request=false` to check access without creating a request.

The owner can approve or revoke access in **Resources** or send a JSON array to `PUT /realms/{realm}/account/resources/{resourceId}/permissions` with their account token.

```json
[{ "username": "bob", "scopes": ["view"] }]
```

Each entry replaces that person's permissions for this resource. Use `"scopes": []` to revoke all their access through sharing. The requester can redeem a fresh ticket after approval. Existing signed tokens retain their claims until expiry. New grants and token renewal use the latest permissions.

Run `npm run consoles` to install the console assets, then `npm run test:sharing` to check approval and receipt in two Chrome sessions. The [sharing workflow](test/sharing-contract.mjs) covers both the account and protection APIs.

### Let a resource owner set a policy

An owner can grant access to a group, a user, a role or an application through the UMA protection API. The owner signs in to the client that manages the resource. Use that user's access token as `ownerToken`. Enable remote resource management on the client and `ownerManagedAccess` on the resource. Assign the `view` scope directly to the resource.

This example lets Bob read the resource through the `portal` client. The default `UNANIMOUS` strategy requires both conditions.

```js
const discovery = await fetch(issuer + '/.well-known/uma2-configuration');
if (!discovery.ok) throw new Error('UMA discovery failed');
const { policy_endpoint } = await discovery.json();
const created = await fetch(policy_endpoint + '/' + encodeURIComponent(resourceId), {
  method: 'POST',
  headers: { authorization: 'Bearer ' + ownerToken, 'content-type': 'application/json' },
  body: JSON.stringify({
    name: 'Bob can read through the portal',
    users: ['bob'],
    clients: ['portal'],
    scopes: ['view'],
  }),
});
if (!created.ok) throw new Error('Policy creation failed with HTTP ' + created.status);
const policy = await created.json();
```

Bob can request `permission: resourceId + '#view'` or redeem a ticket for that resource. To change or revoke this rule, send `PUT` or `DELETE` to `policy_endpoint + '/' + policy.id`. Other policies and direct shares continue to apply. See [owner-managed resources](docs/compatibility.md#owner-managed-resources) for scope defaults, listing and renewal.

## Connect a Docker registry

Enable the optional protocol with `KC_FEATURES=docker` or pass `features: ['docker']` to `createKeycloakServer`. Use an HTTPS issuer reachable by the Docker client. The registry’s token service name must match its Keycloak client ID.

This example creates a registry for an isolated development realm. **Allow All grants every requested action to every authenticated user**, including push, pull and catalog access. A client starts with an empty access list. Add this mapper only when all users should have that access.

```ts
await admin.clients.create({
  clientId: 'localhost:5000',
  protocol: 'docker-v2',
  protocolMappers: [
    {
      name: 'Allow All',
      protocol: 'docker-v2',
      protocolMapper: 'docker-v2-allow-all-mapper',
      config: {},
    },
  ],
});
```

In **Clients**, open the registry and choose **Action → Download adapter config**. The two text formats give you the issuer, service and token endpoint for an existing registry. Choose **Docker Compose YAML** for a local registry with a new localhost TLS key and certificate and the realm’s public signing certificate.

Extract the ZIP into a private directory. Trust `certs/localhost.crt` in your development Docker installation, then run these commands from the extracted directory.

```sh
docker compose -f compose.yaml up -d
docker login localhost:5000
```

Sign in with your realm username and password. The registry requests signed grants from `/realms/{realm}/protocol/docker-v2/auth`. Complete any pending account actions in the browser first. After a realm signing-key rotation, refresh `certs/localhost_trust_chain.pem` from a new download and restart the registry.

For Java’s automatic Allow All mapper on new registry clients, set `KC_DOCKER_DEFAULT_ALLOW_ALL=true` or `dockerDefaultAllowAll: true`. An explicit `protocolMappers` list takes precedence. See [registry compatibility and verification](docs/compatibility.md#docker-registry-v2) for the test commands.

## Connect a SAML application

Use the realm as a SAML 2.0 identity provider. Import `/realms/{realm}/protocol/saml/descriptor` into the service provider. The descriptor publishes the realm entity ID, signing certificate and endpoints for login and logout.

Create a client with the application's entity ID, exact assertion consumer URL and public signing certificate. This example uses the Keycloak admin client and a PEM certificate supplied by the service provider.

```js
import { X509Certificate } from 'node:crypto';

const acs = 'https://portal.example.org/saml/acs';
const provider = await admin.clients.create({
  protocol: 'saml',
  clientId: 'https://portal.example.org/saml',
  redirectUris: [acs],
  attributes: {
    'saml.signing.certificate': new X509Certificate(serviceProviderPem).raw.toString('base64'),
    'saml.assertion.signature': 'true',
    saml_assertion_consumer_url_post: acs,
    saml_single_logout_service_url_post: 'https://portal.example.org/saml/logout',
    saml_name_id_format: 'email',
  },
});
```

Configure the application to sign requests with RSA-SHA256 and accept HTTP POST responses. The realm signs the response by default. The example also signs the assertion. Use `saml_force_name_id_format: 'true'` to apply the client setting to every login. Set `saml_idp_initiated_sso_url_name` to a unique alias to enable sign-in at `/realms/{realm}/protocol/saml/clients/{alias}`.

### Sign the realm metadata

Set the signature algorithm and cache lifetime on the realm. Keep the other realm attributes when updating this map.

```ts
const current = await admin.realms.findOne({ realm });
await admin.realms.update({ realm }, {
  attributes: {
    ...current.attributes,
    'saml.signature.algorithm': 'RSA_SHA256',
    'saml.descriptor.cache.seconds': '3600',
  },
});
```

Fetch `/realms/{realm}/protocol/saml/descriptor` and verify the signature against a realm signing certificate obtained through a trusted channel. The active RS256 key signs the whole document. Publish a new certificate as passive first so applications can refresh their trust settings before rotation. See [signed SAML metadata](docs/compatibility.md#signed-saml-metadata) for the broker settings and test commands.

### Choose the SAML response binding

New clients use POST responses by default. To let an application ask for HTTP Redirect, register the exact Redirect endpoints and set `saml.force.post.binding` to `'false'`. Keep the POST endpoints for applications that use both bindings.

```js
const redirectAcs = 'https://portal.example.org/saml/redirect';
await admin.clients.update(provider, {
  redirectUris: [acs, redirectAcs],
  attributes: {
    'saml.force.post.binding': 'false',
    saml_assertion_consumer_url_redirect: redirectAcs,
    saml_single_logout_service_url_redirect: 'https://portal.example.org/saml/logout-redirect',
  },
});
```

With this setting, the application’s `ProtocolBinding` selects the response binding. A request that omits it receives a response on the same binding it used to sign in. POST works well for large assertions and keeps the SAML message out of browser history. For Redirect, verify the signature over the original encoded query fields. See [binding and signature settings](docs/compatibility.md#response-bindings-and-signatures).

### Resolve SAML assertions over SOAP

Use HTTP-Artifact to send the browser a short-lived reference. The application exchanges that reference for the SAML response over a direct SOAP connection. Register the application’s artifact consumer and enable artifact delivery for this client.

```js
const artifactAcs = 'https://portal.example.org/saml/artifact';
await admin.clients.update(provider, {
  redirectUris: [acs, artifactAcs],
  attributes: {
    'saml.artifact.binding': 'true',
    saml_artifact_binding_url: artifactAcs,
    saml_single_logout_service_url_artifact: 'https://portal.example.org/saml/logout-artifact',
  },
});
```

Read `SAMLart` and optional `RelayState` from the browser POST. Send a signed `ArtifactResolve` in a SOAP 1.1 envelope to the `ArtifactResolutionService` in the realm descriptor. Verify the signed `ArtifactResponse` with the realm certificate and match its `InResponseTo` to the resolution request. Then validate the enclosed SAML response against the original login request. Each reference works once and expires after the realm’s access code lifespan.

Applications can also request HTTP-Artifact per login using `ProtocolBinding`. See [SAML artifact binding](docs/compatibility.md#saml-artifact-binding) for Redirect delivery, logout and signature settings.

### Send a SAML request by artifact

Set the client attribute `saml_artifact_resolution_service_url` to the application’s SOAP endpoint and add its HTTPS origin to `KC_CLIENT_REQUEST_ORIGINS` or `clientRequestOrigins`. The application can then send `SAMLart` and an optional `RelayState` to the realm’s `/protocol/saml` endpoint. The realm selects the application by the artifact’s source ID and sends a signed `ArtifactResolve` to its registered endpoint.

For compatibility with Java Keycloak 26.8.4, use browser POST when sending a signed request. Verify the SOAP request with the realm certificate, then return a signed `ArtifactResponse` containing the signed `AuthnRequest` or `LogoutRequest`. Run `npm run test:saml-incoming` for an executable [service provider example](test/saml-incoming-contract.mjs).

### Sign out across SAML applications in the browser

Enable front-channel logout when the application needs its browser cookies to close a session. Configure its SingleLogoutService URLs before sign-in. The following example registers POST and Redirect and lets the application choose its sign-in binding.

```js
await admin.clients.update(provider, {
  frontchannelLogout: true,
  attributes: {
    'saml.force.post.binding': 'false',
    saml_single_logout_service_url_post: 'https://portal.example.org/saml/logout',
    saml_single_logout_service_url_redirect: 'https://portal.example.org/saml/logout-redirect',
  },
});
```

When another application starts logout, verify the realm’s `LogoutRequest` and close the session identified by its NameID and SessionIndex. Send a signed `LogoutResponse` to `/realms/{realm}/protocol/saml` in the same browser. Set `Destination` to the full realm endpoint URL, `InResponseTo` to the request ID and the issuer to your application’s entity ID.

The browser visits the remaining applications and returns to the initiator with its original state. Run `npm run test:saml-frontchannel` for a four-application Chrome example covering POST, Redirect and HTTP-Artifact. See [SAML browser logout](docs/compatibility.md#saml-browser-logout) for binding selection, failure handling and mixed OpenID Connect sessions.

### Notify SAML applications when a session ends

Register the application’s SOAP SingleLogoutService endpoint and add its HTTPS origin to `KC_CLIENT_ADMIN_ORIGINS`. For an embedded server, set `clientAdminOrigins: ['https://portal.example.org']`. The application uses its signing certificate from the sign-in configuration above.

```js
await admin.clients.update(provider, {
  frontchannelLogout: false,
  attributes: {
    saml_single_logout_service_url_soap: 'https://portal.example.org/saml/soap',
    'saml.server.signature': 'true',
    'saml.client.signature': 'true',
  },
});
```

When the shared session ends, verify the realm’s signed `LogoutRequest`, close the session identified by the original NameID and SessionIndex and return a signed `LogoutResponse` in the same SOAP exchange. Set the response issuer to the application’s entity ID and `InResponseTo` to the request ID.

For applications using Keycloak’s legacy form POST, leave the SOAP endpoint empty and configure `saml_single_logout_service_url_post`. Run `npm run test:saml-backchannel` to exercise both paths and sign-out from a linked OpenID Connect application. See [SAML back-channel logout](docs/compatibility.md#saml-back-channel-logout) for delivery and upgrade details.

### Encrypt SAML assertions

Ask the application for its RSA encryption certificate. Keep the private key at the application. Add these attributes to the client above to use the Keycloak 26.8.4 defaults of AES-256-GCM and RSA-OAEP with SHA-256.

```js
await admin.clients.update(provider, {
  attributes: {
    'saml.encrypt': 'true',
    'saml.encryption.certificate': new X509Certificate(encryptionPem).raw.toString('base64'),
  },
});
```

The realm signs the assertion when requested, encrypts it, then signs the response when enabled. Importing service provider metadata with a `KeyDescriptor` marked `use="encryption"` configures encryption automatically. The admin example response stays readable so you can review the mapped fields. See [encryption settings](docs/compatibility.md#assertion-encryption) for other supported profiles.

### Choose a SAML subject and group attributes

For a service provider that identifies staff by a separate email address, store a unique, administrator-managed value in `staffId`. This mapper uses that value for the email NameID format. The user's contact email remains available through a separate property mapper.

```js
await admin.clients.addProtocolMapper(provider, {
  name: 'Staff identifier',
  protocol: 'saml',
  protocolMapper: 'saml-user-attribute-nameid-mapper',
  config: {
    'mapper.nameid.format': 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    'user.attribute': 'staffId',
  },
});

await admin.clients.addProtocolMapper(provider, {
  name: 'Team paths',
  protocol: 'saml',
  protocolMapper: 'saml-group-membership-mapper',
  config: {
    'attribute.name': 'teams',
    'attribute.nameformat': 'Basic',
    'full.path': 'true',
    single: 'true',
  },
});
```

The `teams` attribute contains one value per direct membership, such as `/Sales/Europe`. Set `single` to `false` for a separate attribute per group. Use the client scope evaluator to check the subject, group names, roles and audiences for a particular user before enabling the integration.

Run `npm run test:saml` for the [Chrome example](scripts/saml.mjs). It checks the signed response, mapped subject, attributes and logout with a local service provider. The [SAML compatibility notes](docs/compatibility.md#saml-service-providers) cover scope upgrades and authentication context requirements.

## Connect a read-only LDAP directory

Approve each directory endpoint on the server before starting it. For a private CA, add its PEM file to `KC_TRUSTSTORE_PATHS`. Embedded deployments can set `ldapOrigins` and `ldapTlsCa`.

```sh
export KC_LDAP_ORIGINS=ldaps://directory.example.org:636
npm start
```

Use an authenticated Keycloak admin client and an existing realm. Give the directory reader access to the selected users, their mapped fields, stable identifiers and timestamps. Keep its password in the application’s secret store. The database holds the reader credential, so protect database access and backups.

```js
const { id: parentId } = await admin.realms.findOne({ realm });
admin.setConfig({ realmName: realm });
const ref = await admin.components.create({
  name: 'Directory',
  providerType: 'org.keycloak.storage.UserStorageProvider',
  providerId: 'ldap',
  parentId,
  config: {
    enabled: ['true'],
    editMode: ['READ_ONLY'],
    importEnabled: ['true'],
    removeInvalidUsersEnabled: ['true'],
    connectionUrl: ['ldaps://directory.example.org:636'],
    usersDn: ['ou=people,dc=example,dc=org'],
    bindDn: ['cn=reader,dc=example,dc=org'],
    bindCredential: [process.env.DIRECTORY_BIND_PASSWORD],
    authType: ['simple'],
    usernameLDAPAttribute: ['uid'],
    uuidLDAPAttribute: ['entryUUID'],
    rdnLDAPAttribute: ['uid'],
    userObjectClasses: ['inetOrgPerson'],
    searchScope: ['2'],
    pagination: ['true'],
    batchSizeForSync: ['500'],
    fullSyncPeriod: ['86400'],
    changedSyncPeriod: ['300'],
  },
});
const result = await admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
console.log(result.added, result.updated, result.failed);
```

This example imports users daily and checks for changes every five minutes. Set a period to `-1` for manual operation. Use `triggerChangedUsersSync` for an immediate incremental import. With `uid` as the relative distinguished name (RDN), the default text mappers read the first name from `cn`, last name from `sn` and email from `mail`. Edit the first name mapper to use `givenName` if your directory stores it separately.

**Each full or incremental sync refreshes LDAP groups and roles first.** This applies to manual and scheduled runs, including runs that find zero changed users. The result counts users only. Use a separate mapper sync for group or role counts. Review [group cleanup settings](#map-ldap-groups-and-inherited-roles) before enabling scheduled imports.

Mapper edits and changes to the schedule preserve the last successful import time. Run a full sync to apply new mappings to existing profiles or to repopulate accounts after `removeImportedUsers`. Switching to a new directory source starts a fresh import.

Users can also sign in before their first sync. The server checks each password directly with LDAP and retains only a reference to the directory credential. Manage passwords and mapped fields in the directory. Full sync adds and updates accounts. For a departed user, disable the local account and end its sessions as part of offboarding.

Deleting the provider removes its linked local accounts. To keep them, call `await admin.userStorageProvider.unlinkUsers(ref)` first and arrange a local sign-in method. Use `removeImportedUsers(ref)` to clear all imports while keeping the provider. See [directory behavior and checks](docs/compatibility.md#ldap-user-federation) for supported modes and test setup.

### Keep LDAP changes local with UNSYNCED

To let users edit their imported profiles and set local passwords, use these settings in the provider configuration above. The directory reader needs the same read access as in `READ_ONLY` mode.

```js
const localProfileSettings = {
  editMode: ['UNSYNCED'],
  importEnabled: ['true'],
  syncRegistrations: ['false'],
};
```

New providers in this mode use stored values for all default text mappers. Changing an existing provider’s mode preserves its mapper settings. Set `always.read.value.from.ldap` to `false` for fields that should display local edits. Give users edit permission for custom fields in the realm’s user profile. When an admin update includes `attributes`, send the complete set of optional fields you want to retain.

**Synchronization can replace local edits.** Full and changed-user sync refresh mapped fields for each entry they receive. Signing in with the original directory email after a local email change can also import the mapped values again. The stable directory ID keeps the same account, local-only fields and local password.

The first password comes from LDAP. An admin password reset or the browser’s `UPDATE_PASSWORD` action sets a local password that takes precedence. Each linked account still needs a live directory identity check at sign-in and refresh. Switching to `READ_ONLY` preserves an existing local password and blocks further resets. Removing the local password while linked restores directory authentication. Unlinking preserves the local password for independent sign-in.

### Find directory users before synchronization

An administrator can find users before their first sign-in or scheduled import. The server reads matching local accounts first, then visits enabled LDAP providers in priority order until it fills the requested page. **Listing users can create local accounts.** With an offset, the server also imports directory matches it passes over to reach the page. Existing accounts keep their local IDs and ownership. Use synchronization to update the stored names and fields used for local searches.

```js
const [river] = await admin.users.find({ username: 'river', exact: true });
const team = await admin.users.find({ search: 'ri ex', first: 0, max: 10 });
const localCount = await admin.users.count({ lastName: 'Example' });
```

Each word in `search` matches a prefix in the username, email, first name or last name. For example, `ri ex` matches River Example. Use `*ive*` for a substring and `"river"` for a complete value. Separate field filters combine with AND and accept substrings by default. Set `exact: true` for complete values. Use `q: 'department:Research'` for an exact match on a mapped text attribute.

Ordinary counts cover local records, including previous imports. Direct lookups with `search: 'username:river'` or `search: 'email:river@example.org'` can import a match even during a count. Use `search: 'id:' + river.id` for a local ID lookup.

### Choose which LDAP attributes to read live

In `READ_ONLY` mode, the default individual mappers read first name, last name, creation time and modification time from LDAP on each validated read. Username and email use the last imported values. The server tracks moves by stable directory ID and saves the current distinguished name in `LDAP_ENTRY_DN`.

For example, to use the latest directory email in profiles and new tokens, update the email mapper on the provider created above.

```js
const mappers = await admin.components.find({
  parent: ref.id,
  type: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
});
const emailMapper = mappers.find((m) => m.config['user.model.attribute']?.[0] === 'email');
await admin.components.update(
  { id: emailMapper.id },
  { ...emailMapper, config: { ...emailMapper.config, 'always.read.value.from.ldap': ['true'] } },
);
```

A changed live email inherits verification only when the provider has `trustEmail` enabled. Enable this setting for directories that verify the addresses they publish. Keep the regular sync schedule for username and email lookups.

A returning sign-in or a local profile edit preserves the last import. Set the flag to `false` to serve the stored value again. Run a full sync to refresh the stored values. Live text attributes can have multiple values. Removing an attribute in LDAP clears it from the next live profile and UserInfo response. Already issued tokens retain the claims they carried at issuance.

### Map binary LDAP attributes and directory GUIDs

Choose the vendor when creating the provider. For Active Directory, use `vendor: ['ad']` and `uuidLDAPAttribute: ['objectGUID']`. For eDirectory, use `vendor: ['edirectory']` and `uuidLDAPAttribute: ['guid']`. These are the default identifier attributes for those vendors. Set the username attribute, RDN, object classes and search base to match your directory.

Both formats appear in `LDAP_ID` as a dashed GUID. The server converts the GUID back to the directory’s byte order for sign-in, validation and group or role lookups. The local user ID stays the same when a directory entry moves.

To expose the Active Directory identifier as a named profile field, add a live mapper to the provider.

```js
await admin.components.create({
  name: 'Directory identifier',
  parentId: ref.id,
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'user-attribute-ldap-mapper',
  config: {
    'user.model.attribute': ['directoryId'],
    'ldap.attribute': ['objectGUID'],
    'read.only': ['true'],
    'always.read.value.from.ldap': ['true'],
    'is.binary.attribute': ['true'],
    'binary.attribute.decoder': ['auto'],
  },
});
```

| Decoder | Result |
| --- | --- |
| `auto` (default) | Uses the directory’s GUID format for the configured identifier and Base64 for other fields. |
| `base64` | Returns the original bytes as Base64, including for `objectGUID`. |
| `uuid` | Uses the provider’s GUID format for any 16-byte value. Other sizes and providers with text identifiers use Base64. |

Binary mappers read each value directly from LDAP. The local profile stores the stable identifier and leaves fields such as `jpegPhoto` in the directory. Set profile permissions for the field and use an OpenID Connect user attribute mapper to include it in selected tokens. Keep large images out of tokens to limit HTTP header size.

New Active Directory providers use `whenCreated` and `whenChanged` for incremental sync. Their **MSAD account controls** mapper reads the disabled bit in `userAccountControl`. With `READ_ONLY`, account status follows live directory changes. With `UNSYNCED`, the default mapper updates status at import and sync. Set `always.read.enabled.value.from.ldap` on that mapper to choose live status checks explicitly.

### Import a full name from one LDAP field

When `rdnLDAPAttribute` is `cn` and the username comes from a different field, new read-only providers use the full name mapper for `cn` and a separate surname mapper for `sn`. When both the RDN and username use `cn`, the first name comes from `givenName`.

To use one field for both names, select the full name mapper and remove the separate first and last name mappers in the provider settings. A dedicated name mapper takes precedence for its own field. For example, a directory with `displayName` can use this configuration when adding the full name mapper.

```js
await admin.components.create({
  parentId: ref.id,
  name: 'Full name',
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'full-name-ldap-mapper',
  config: {
    'ldap.full.name.attribute': ['displayName'],
    'read.only': ['true'],
    'write.only': ['false'],
  },
});
await admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
```

The mapper splits at the final space during import. `River Middle Hill` becomes `River Middle` and `Hill`. A one-word name sets the surname and preserves any existing first name. A blank or missing full name preserves both fields. For directory discovery, use `admin.users.find({ firstName: 'River Middle', lastName: 'Hill', exact: true })`. The full name mapper joins the supplied fields for an exact lookup.

### Assign a fixed value to directory users

Use a hardcoded attribute mapper for a value common to every account from this provider. The following example supplies a department to user attribute protocol mappers.

```js
await admin.components.create({
  parentId: ref.id,
  name: 'Department',
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'hardcoded-attribute-mapper',
  config: {
    'user.model.attribute': ['department'],
    'attribute.value': ['Operations'],
  },
});
```

After a mapper update, new tokens and UserInfo use the current fixed value. The admin profile and local attribute searches use the value saved by the last import. Run a full sync to bring them up to date.

**A fixed `enabled` or `emailVerified` value overrides the individual account flag for every validated user of that provider.** In particular, `enabled=true` can activate a locally disabled account. Choose individual account flags when administrators manage access per user. A disabled provider or missing directory identity still blocks sign-in. Sync saves the configured flags, and removing a mapper exposes the stored values.

### Choose how to handle missing directory users

**The default setting removes a local import when the directory confirms its stable ID is outside the configured search.** This includes entries excluded by a new filter, search scope or change in reader visibility. Review those settings before rollout. Full and changed sync add and update accounts. Validation runs on demand during admin user reads, sign-in and token use.

To preserve local IDs and assignments during a directory migration, set `removeInvalidUsersEnabled` to `false` before changing the search scope.

```js
const directory = await admin.components.findOne(ref);
await admin.components.update(ref, {
  ...directory,
  config: { ...directory.config, removeInvalidUsersEnabled: ['false'] },
});
```

A retained account stays disabled until its directory entry returns. Once the same directory ID returns, the server uses the saved local enabled state. With removal enabled, cleanup ends sessions and removes the local account. A subsequent import gets a new local ID. A failed bind, unavailable directory or disabled provider preserves the local account and temporarily blocks authentication.

### Map LDAP groups and inherited roles

Choose `READ_ONLY` to combine current directory memberships with local group grants. For example, a role on `/Directory/research` also applies to members of `/Directory/research/analysis`. The next sign-in or token refresh reflects changes to directory membership. An issued access token keeps its claims until it expires.

Use the LDAP provider reference from the previous example. Create the destination group once, or select an existing group path. Run the mapper sync to create groups and update their mapped attributes.

```js
await admin.groups.create({ name: 'Directory' });
const mapper = await admin.components.create({
  name: 'Teams',
  parentId: ref.id,
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'group-ldap-mapper',
  config: {
    mode: ['READ_ONLY'],
    'groups.dn': ['ou=teams,dc=example,dc=org'],
    'groups.path': ['/Directory'],
    'group.name.ldap.attribute': ['cn'],
    'group.object.classes': ['groupOfNames'],
    'membership.ldap.attribute': ['member'],
    'membership.attribute.type': ['DN'],
    'preserve.group.inheritance': ['true'],
    'mapped.group.attributes': ['description'],
    'drop.non.existing.groups.during.sync': ['false'],
  },
});
const groups = await admin.userStorageProvider.mappersSync({
  parentId: ref.id,
  id: mapper.id,
  direction: 'fedToKeycloak',
});
console.log(groups.status);
```

Choose `IMPORT` before the first user import to copy memberships once and manage them locally afterward. With either mode, both mapper syncs and user syncs update the group structure and mapped group attributes.

**Cleanup is optional and applies to scheduled user syncs too.** Keep `drop.non.existing.groups.during.sync` at `false` for a shared group path. Setting it to `true` removes every group under the selected path that falls outside the mapper’s results, including local groups and groups excluded by a filter. Use a dedicated group path when enabling cleanup. At `/`, cleanup covers every realm group.

### Map LDAP entries to realm and client roles

Use a role mapper when the directory stores a role as an entry with a list of members. This example grants the `publish` role on an existing client named `notebook`. Use the LDAP provider reference from [directory setup](#connect-a-read-only-ldap-directory).

```js
const roles = await admin.components.create({
  parentId: ref.id,
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'role-ldap-mapper',
  name: 'Notebook publishing',
  config: {
    mode: ['READ_ONLY'],
    'roles.dn': ['ou=grants,dc=example,dc=org'],
    'role.object.classes': ['groupOfNames'],
    'role.name.ldap.attribute': ['cn'],
    'roles.ldap.filter': ['(cn=publish)'],
    'membership.ldap.attribute': ['member'],
    'membership.attribute.type': ['DN'],
    'use.realm.roles.mapping': ['false'],
    'client.id': ['notebook'],
  },
});
const roleSync = await admin.userStorageProvider.mappersSync({
  parentId: ref.id,
  id: roles.id,
  direction: 'fedToKeycloak',
});
console.log(roleSync.status);
```

Set `use.realm.roles.mapping` to `['true']` and omit `client.id` for realm roles. For client roles, use the application's public client ID. Choose a narrow directory base and filter. A matching name grants the existing role, including any composite roles it contains. Sync creates missing roles and preserves the descriptions, IDs and composites of existing roles.

Choose `READ_ONLY` for live membership. Sign-in and refresh resolve current grants and apply the requesting client’s scope. Choose `IMPORT` before creating users to copy role grants once and manage them locally afterward. Mapper syncs and user syncs update role definitions. The first user import assigns the one-time grants.

To give every user of this provider the same existing role, select `hardcoded-ldap-role-mapper` and set `config` to `{ role: ['staff'] }` for a realm role or `{ role: ['notebook.publish'] }` for a client role. For a fixed group assignment, use `hardcoded-ldap-group-mapper` with `{ group: ['/Employees/Office'] }`. Removing a fixed mapper ends the assignment it provided.

### Resolve nested Active Directory memberships

For an Active Directory provider (`vendor: ['ad']`), select the recursive retrieval strategy when you want the directory to follow nested group links. For example, if River belongs to Analysis and Analysis belongs to Research, the recursive strategy returns both groups. Listing Research members also finds River.

Use the following settings in an LDAP group mapper. The provider defaults to the `group` object class for Active Directory. Set the search base and filter to the entries you want to grant.

```js
const nested = await admin.components.create({
  parentId: ref.id,
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'group-ldap-mapper',
  name: 'Nested teams',
  config: {
    mode: ['READ_ONLY'],
    'groups.dn': ['ou=teams,dc=example,dc=org'],
    'groups.path': ['/Directory'],
    'membership.attribute.type': ['DN'],
    'membership.ldap.attribute': ['member'],
    'memberof.ldap.attribute': ['memberOf'],
    'user.roles.retrieve.strategy': ['LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY'],
    'preserve.group.inheritance': ['false'],
  },
});
```

Create the `/Directory` group first. With these settings, Analysis and Research appear side by side. Set `preserve.group.inheritance` to `true` for a directory tree with one parent per group. This setting controls the group paths independently of how the directory resolves membership.

For a [realm or client role mapper](#map-ldap-entries-to-realm-and-client-roles), set `user.roles.retrieve.strategy` to `['LOAD_ROLES_BY_MEMBER_ATTRIBUTE_RECURSIVELY']`. The directory evaluates the matching rule `1.2.840.113556.1.4.1941` on `member` for a user’s grants and on `memberOf` for a group or role’s members. Keep direct membership as the default for directories that support only direct links.

**Listing members can import users.** In `READ_ONLY` mode, the admin API returns local grants first and can import matching LDAP accounts as it fills the requested page. The offset can cause earlier directory matches to be imported too. A zero page size imports nobody. With `IMPORT`, membership is copied at first user import and member lists use local assignments.

## Configure a user profile

Use the official admin client with the target realm selected. This example adds a required region to registration, browser sign-in and the account console. An administrator can create an account before the user chooses a region.

```js
const profile = await admin.users.getProfile()
const editors = ['admin', 'user']
const region = {
  name: 'region',
  displayName: 'Region',
  permissions: { view: editors, edit: editors },
  required: { roles: ['user'] },
  annotations: { inputType: 'select' },
  validations: { options: { options: ['east', 'west'] } },
}
await admin.users.updateProfile({
  ...profile,
  attributes: [...profile.attributes.filter(field => field.name !== region.name), region],
})
```

With **Verify Profile** enabled, users fill in missing required fields at the next interactive sign-in. Complete the profile before requesting a password grant. Use `admin.users.findOne({ id, userProfileMetadata: true })` to inspect the fields and permissions for an existing account.

New realms store declared attributes by default. Upgraded realms keep existing custom attributes under `ADMIN_EDIT`, which gives administrators access. Declare a field with user view permission to show it in the account console. See the [profile workflow](test/profile-contract.mjs) for examples of editing and validating values.

## Registration and sign-in

Enable `registrationAllowed` in your application realm to show **Register** on the sign-in page. Applications can also call `keycloak.register()`. Set `registrationEmailAsUsername` to use the email address as the username. With `verifyEmail` enabled, new users follow an email link before choosing a password. New accounts inherit the realm's default groups, roles and required actions.

The same password rules apply to new credentials, administrator resets and browser password changes. For example, this realm update sets a minimum length and checks the username and email address.

```json
{
  "registrationAllowed": true,
  "passwordPolicy": "length(15) and notContainsUsername and notEmail"
}
```

New passwords use Argon2id by default. Set `hashAlgorithm` and `hashIterations` to select a realm policy. Existing users keep their passwords. After successful verification the server updates the stored hash while preserving the credential's ID, label and original creation date.

```json
{
  "passwordPolicy": "length(15) and hashAlgorithm(argon2) and hashIterations(-1)"
}
```

Use `regexPattern(...)` to match the entire password with an RE2-compatible expression. To exclude listed values, put a UTF-8 file with one entry per line in `data/password-blacklists` and add `passwordBlacklist(team.txt)` to the policy. The server also reads Keycloak-generated `.bloom` files. Place the same files on every server and migration host before applying the policy. See [provider defaults, migration and list settings](docs/compatibility.md#password-hashing-and-denylists).

Password history and expiration are opt-in realm settings. The following policy prevents reuse of the current password and the last two passwords. It also protects every password created within the past 30 days and requires a change after 90 days.

```json
{
  "passwordPolicy": "length(15) and passwordHistory(3) and passwordAge(30) and forceExpiredPasswordChange(90)"
}
```

History starts with the first replacement after you enable a reuse rule. Removing both reuse rules clears each user's stored history on their next password change. Administrators can see the dates and algorithm settings of historical credentials. The server keeps their hashes private.

Users with an expired password complete **Update Password** during browser sign-in. Direct grants return `invalid_grant` until the user changes the password. Use `admin.users.resetPassword` with `temporary: true` to require a change on the next sign-in.

For passkeys, choose a stable HTTPS origin or use `KC_HOSTNAME=http://localhost:8080 npm start` locally. Open the consoles and configure your client using that same hostname. Use a browser with WebAuthn JSON support.

1. Set `webAuthnPolicyPasswordlessPasskeysEnabled` to `true` in the realm.
2. Assign the user the required action `webauthn-register-passwordless`. On the next interactive login, the browser asks the user to create and name a passkey.
3. Sign out and choose **Sign in with a passkey**. Registered credentials appear under **Signing in** in the account console.

For a security key as a second factor, copy the `browser` flow, set the `webauthn-authenticator` execution to `ALTERNATIVE` and bind the copy as the realm's `browserFlow`. Assign `webauthn-register` to enroll the key. The [browser test](scripts/passkeys.mjs) demonstrates both paths, including credential removal. The [authentication workflow](test/flow-contract.mjs) shows how to manage flow copies, execution priorities and required actions through the admin client.

### Choose when a sign-in flow asks for a passkey

Use **WebAuthn Passwordless Authenticator** (`webauthn-authenticator-passwordless`) for a dedicated WebAuthn screen. This execution works independently of the passkey buttons on ordinary sign-in pages. Enroll users with **Webauthn Register Passwordless** before assigning a flow that requires a passkey.

In **Authentication → Flows**, create a basic browser flow and choose the steps for your application.

| Sign-in experience | Steps in order |
| --- | --- |
| Discoverable passkey | Set **WebAuthn Passwordless Authenticator** to **Required**. The browser selects the account. |
| Username, then passkey | Set **Username Form** and **WebAuthn Passwordless Authenticator** to **Required**. This also supports non-discoverable credentials. |
| Choice of password or passkey | Add a required **Username Form** and a required basic subflow. Inside the subflow, set **Password Form** and **WebAuthn Passwordless Authenticator** to **Alternative**. |
| Password and passkey | Set **Username Password Form** and **WebAuthn Passwordless Authenticator** to **Required**. |
| Passkey and one-time code | Set **WebAuthn Passwordless Authenticator** and **OTP Form** to **Required**. |

[Assign the flow to a test application](#choose-a-sign-in-flow-for-one-application) and sign in with an enrolled account. When both alternatives are available, the account’s saved credential order determines which one appears first. **Try another way** opens the method list. The [two-page sign-in guide](#ask-for-the-username-before-the-password) explains the privacy tradeoff of identifying the account first.

### Let users delete their own accounts

Self-service deletion starts disabled. To offer it to selected users, enable **Delete Account** under **Authentication → Required actions**. Leave **Default action** off. Assign the **delete-account** client role from **account** to the users or groups who can delete their accounts.

Users can open **Personal info** in the account console. Applications can request the same flow by adding `kc_action=delete_account` to an OpenID Connect authorization request. The user signs in again, reviews the account name and chooses whether to confirm. Cancellation returns the user to the application with `kc_action_status=cancelled`.

Confirmation permanently removes the local account and ends its online and offline sessions. For an imported LDAP account, the directory entry remains available for a future import. The [compatibility guide](docs/compatibility.md#self-service-account-deletion) covers assigned actions, event history and verification.

### Ask users to accept terms

In **Authentication → Required actions**, enable **Terms and Conditions**. Select **Default action** to include new accounts. For existing accounts, assign `TERMS_AND_CONDITIONS` to the users who need to review the agreement. You can also send the action in an [account setup email](#send-account-setup-steps-in-one-email).

To collect acceptance during sign-up, copy the **Registration** flow, set **Terms and conditions** to **Required** inside the registration form, and bind the copy as the realm’s registration flow. With both settings enabled, one checkbox satisfies the required action and records the time of acceptance.

Set `termsTitle` and `termsText` for each language in the realm’s localization settings. The [terms guide](docs/compatibility.md#terms-and-conditions) covers timestamps, renewals and how to test the flow.

### Ask for the username before the password

The built-in **Browser** flow asks for both fields on one page. To use separate pages, open **Authentication → Flows** and copy **Browser**.

1. In the copy’s forms subflow, remove **Username Password Form**.
2. Add **Username Form** and **Password Form** in that order. Set both to **Required** and move them above **Conditional 2FA**.
3. Bind the copy as the realm’s browser flow or [assign it to one application](#choose-a-sign-in-flow-for-one-application).

The first page accepts usernames and, when enabled, email addresses. It offers **Remember me** and configured identity providers. People can choose **Restart login** on the password page to select another account. With passkeys enabled, either page can accept a passkey.

**Account privacy.** Choose the built-in combined form to keep account registration private at the username step. In the separate-page flow, recognized accounts advance to the password page and other entries stay on the first page. Visitors can use this difference to infer whether a username is registered.

The [compatibility guide](docs/compatibility.md#separate-username-and-password-forms) describes session handling, directory users and the browser checks.

### Choose a sign-in flow for one application

A client can use a different browser flow, direct grant flow or both. In **Authentication → Flows**, copy the realm flow and configure the steps for that application. For example, give an employee portal its own **Identity Provider Redirector** and keep the realm’s usual sign-in page for other clients.

In **Clients → your client → Advanced → Authentication flow overrides**, choose the copied flow. The Admin REST API uses the flow’s ID. With the admin client configured for the destination realm, this example assigns a browser flow to `portal`.

```ts
const [portal] = await admin.clients.find({ clientId: 'portal' });
const flows = await admin.authenticationManagement.getFlows();
const browser = flows.find((flow) => flow.alias === 'Employee sign-in' && flow.topLevel);
if (!portal?.id || !browser?.id) throw new Error('Check the client and flow names');

await admin.clients.update(
  { id: portal.id },
  { authenticationFlowBindingOverrides: { browser: browser.id } },
);
```

Use `direct_grant` for a direct grant flow. Each update changes only the supplied entries. Send `{ authenticationFlowBindingOverrides: { browser: '' } }` to return the browser setting to the realm default. Renaming a flow preserves the assignment.

Run `npm run test:broker-review -- --client-flow` to see two clients in the same realm follow different sign-in routes. The [compatibility guide](docs/compatibility.md#client-authentication-flow-overrides) covers validation, existing sign-ins and realm transfers.

### Require an authenticator for a sensitive scope

Suppose a portal requests `openid` for everyday use and `openid review` to review a payment. Assign `review` as an optional client scope. Copy the browser flow and open its **Conditional 2FA** subflow under **Forms**.

1. Keep **Condition - user configured** to challenge people who have already enrolled.
2. Add **Condition - client scope**, set **Client scope name** to `review` and mark the condition **Required**.
3. Keep **OTP Form** enabled and assign the copied flow to the portal.

An enrolled user now sees the OTP form when signing in with a password for `openid review`. To enroll people on their first qualifying sign-in, disable **Condition - user configured** and make **OTP Form** required. To apply the check to password grants, add the same scope condition to a copy of **Direct Grant - Conditional OTP** and assign the direct grant override.

Every enabled condition in the subflow must match. Add **Condition - user role** to select a team or **Condition - user attribute** to match a profile value. **Include group attributes** also examines parent groups. A default client scope matches automatically. See the [conditional sign-in checks](docs/compatibility.md#conditional-sign-in-rules) for the distinction between password forms and existing browser sessions.

Use **Condition - sub-flow executed** in a later conditional subflow to act on the result of an earlier one. Set **Flow name** to the earlier subflow’s alias. Choose `executed` for a successful result or `not-executed` for a fallback. A pending verification counts as successful only after the user completes it.

### Ask for a stronger sign-in

A portal can ask for a password during everyday use and request a one-time code before a payment. With a current password verification, the user goes straight to the authenticator prompt.

1. Create a browser flow with **Cookie** and a **Forms** subflow, both set to **Alternative**.
2. Inside **Forms**, add two **Conditional** subflows in order. Start each with a required **Condition - Level of Authentication**.
3. Set the first condition to level `1` for `3600` seconds and add a required **Username Password Form**. Set the second to level `2` for `300` seconds and add a required **OTP Form**. The condition settings are `loa-condition-level` and `loa-max-age`.
4. Bind the flow to the realm, assign the `acr` client scope to the portal and set the realm attribute `acr.loa.map` to `{"password":1,"mfa":2}`.

Use `acr_values=mfa` to express a preference. For a payment that requires the stronger level, set an essential claim in the authorization request.

```ts
authorizationUrl.searchParams.set(
  'claims',
  JSON.stringify({ id_token: { acr: { essential: true, values: ['mfa'] } } }),
);
```

Check the verified token’s `acr` claim before approving the payment. Set the second level’s maximum age to `0` to ask for a new code on every request for that level. Use `prompt=login` for fresh verification of both levels.

See the [flow setup](test/assurance-contract.mjs) and [compatibility notes](docs/compatibility.md#authentication-assurance-and-step-up). Run `npm run test:assurance` to exercise enrollment, step-up and credential changes in Chrome.

### Select a sign-in flow by authentication context

A client policy can route requests for `mfa` to a dedicated browser flow while everyday requests keep the application's normal sign-in. First create the [two-level flow](#ask-for-a-stronger-sign-in) with alias `Step up` and map `mfa` to level `2`. The following example adds a profile and policy to the current realm. The admin endpoints replace their respective lists, so the example retains existing entries.

```ts
const { profiles = [] } = await admin.clientPolicies.listProfiles();
const { policies = [] } = await admin.clientPolicies.listPolicies();
await admin.clientPolicies.createProfiles({
  profiles: [
    ...profiles,
    {
      name: 'Payment approval',
      executors: [{
        executor: 'auth-flow-enforcer',
        configuration: { 'auth-flow-alias': 'Step up', 'auth-flow-loa': 2 },
      }],
    },
  ],
});
await admin.clientPolicies.updatePolicy({
  policies: [
    ...policies,
    {
      name: 'Requests for MFA',
      enabled: true,
      conditions: [{ condition: 'acr-condition', configuration: { 'acr-property': 'mfa' } }],
      profiles: ['Payment approval'],
    },
  ],
});
```

This policy applies to all matching applications in the realm. Add a client condition to limit it to selected applications. The last matching flow selector takes precedence over the application's browser override. Keep the alias in the profile synchronized with any flow rename.

**Choose the level to match the flow.** The server credits `auth-flow-loa` when the selected flow completes. Configure the OTP execution in the flow itself. To let only the flow's own authentication steps determine the level, omit `auth-flow-loa`. The [compatibility guide](docs/compatibility.md#policy-selected-browser-flows) describes how request matching, grant lifetime and changes during sign-in work.

### Set the sign-in age for account changes

An OpenID Connect application can request a specific form by adding `kc_action` to the authorization URL. Use `UPDATE_PASSWORD` for password changes, `UPDATE_PROFILE` for profile edits or `CONFIGURE_TOTP` to register an authenticator. After the redirect, check `kc_action_status` for `success` or `cancelled`. A user can cancel an optional action. Required steps stay mandatory.

By default, a sign-in from the last five minutes opens the requested form directly. Set **Maximum Age of Authentication** in the required action configuration to choose a different window in seconds. This example asks for a fresh sign-in each time an application requests password changes.

```ts
await admin.authenticationManagement.updateRequiredActionConfig(
  { alias: 'UPDATE_PASSWORD' },
  { config: { max_auth_age: '0' } },
);
```

For password changes, a realm password policy such as `length(15) and maxAuthAge(120)` takes precedence over this action setting. A client can always request fresh authentication with `prompt=login` or `max_age=0`. A positive `max_age` caps the permitted age for that request. Reusing SSO or refreshing a token preserves the original `auth_time`.

The password change form keeps current sessions by default. Select **Sign out of other sessions** to end sessions outside the current browser sign-in. See [upgrade behavior and verification](docs/compatibility.md#recent-authentication).

### Configure authenticator apps

Assign the **Configure OTP** required action (`CONFIGURE_TOTP`) to enroll an authenticator at the next interactive sign-in. Applications can also send `kc_action=CONFIGURE_TOTP` in an authorization request. Users can scan the QR code or enter the setup key and settings manually. Give each additional device a distinct name. Select **Sign out of other sessions** during setup to end earlier sessions.

Time-based codes (TOTP) use six digits and a 30-second period by default. Each code works once per device, including the code used for enrollment. Wait for the next code before signing in again. Set `otpPolicyCodeReusable` to `true` to allow repeated use during the validity window.

For a counter-based app (HOTP), choose the starting counter and how many skipped codes the server accepts. This example starts at zero and accepts the current counter or either of the next two.

```ts
await admin.realms.update(
  { realm },
  {
    otpPolicyType: 'hotp',
    otpPolicyInitialCounter: 0,
    otpPolicyLookAheadWindow: 2,
    otpPolicyDigits: 6,
    otpPolicyAlgorithm: 'HmacSHA1',
  },
);
await admin.users.update({ id: userId }, { requiredActions: ['CONFIGURE_TOTP'] });
```

After a successful HOTP check, the next counter is one past the accepted value. Switching the realm policy to `totp` or `hotp` sets the method for new devices. Existing devices keep their original method, algorithm, digits and period. The current realm window applies to both methods.

### Choose when users need an authenticator code

To make the decision after password sign-in, copy the **Browser** flow in **Authentication → Flows**. In the copy’s forms subflow, replace **Conditional 2FA** with a **Conditional OTP Form** set to **Required**. Bind the copy to your application or realm.

For example, set **Force OTP for Role** to `portal.staff` and **Fallback OTP handling** to `skip`. Members of the `staff` role on the `portal` client enroll an authenticator on their first sign-in and supply a code on return visits. Use `force` for the fallback to require OTP by default.

Keep the OTP control attribute writable only by administrators. For header-based exemptions, configure a trusted proxy to replace the selected header on every request. Set `KC_PROXY_HEADERS` and `KC_PROXY_TRUSTED_ADDRESSES` on the server. The [conditional OTP guide](docs/compatibility.md#conditional-otp-form) explains how to combine rules and how first-time enrollment works across flows.

### Let users choose a verification method

Set **OTP Form** and **WebAuthn Authenticator** to `ALTERNATIVE` in the same second-factor subflow. Users who have enrolled both methods see their first stored credential type by default. **Try another way** opens a list of available methods. Users can switch to a security key when their phone is elsewhere, or select an authenticator app when they want to enter a code.

For users with several authenticator apps, the code form lists devices in credential order. Select the device that generated the code. The server checks that specific device and remembers the selection when the user retries. To change which credential comes first, move it to the top in the admin console or through the admin client.

```ts
await admin.users.moveCredentialPositionUp({ id: userId, credentialId });
```

The same method picker works in [external sign-in flows](#require-a-second-factor-after-external-sign-in). Set each method to `REQUIRED` when users must complete both steps.

### Give users a backup sign-in method

Recovery codes let a user sign in when their phone or security key is unavailable. Each set contains 12 numbered codes. During setup, save the list in a private place using **Print**, **Download** or **Copy**, then confirm that you saved it. At sign-in, choose **Try another way** and enter the requested code. The server accepts each code once, in list order.

Like Java Keycloak, a new realm offers **Recovery Authentication Codes** as a required action. To accept codes at sign-in, enable **Recovery Authentication Code Form** as an alternative in a copy of the browser flow. This example uses the official admin client with the destination realm selected.

```ts
const api = admin.authenticationManagement;
const flow = 'Browser with recovery codes';
await api.copyFlow({ flow: 'browser', newName: flow });
const step = (await api.getExecutions({ flow })).find(
  (entry) => entry.providerId === 'auth-recovery-authn-code-form',
);
if (!step) throw new Error('Select the Recovery Authentication Code Form execution');
await api.updateExecution({ flow }, { ...step, requirement: 'ALTERNATIVE' });
await admin.realms.update({ realm }, { browserFlow: flow });
```

Assign `CONFIGURE_RECOVERY_AUTHN_CODES` to a user for enrollment on their next sign-in. An application can request setup or replacement with `kc_action=CONFIGURE_RECOVERY_AUTHN_CODES` on its OpenID Connect authorization request. Confirming a replacement retires the previous list. Canceling an optional replacement preserves its remaining codes. After the final code, the user saves a fresh set before continuing to the application.

To offer recovery codes immediately after authenticator setup, enable **Add Recovery Codes** in the **Configure OTP** required action. With the recovery action and flow step enabled, users who need their first set continue directly to the recovery code page. Users who already have codes keep their current set.

```ts
await admin.authenticationManagement.updateRequiredActionConfig(
  { alias: 'CONFIGURE_TOTP' },
  { config: { 'add-recovery-codes': 'true' } },
);
```

The account console warns users when fewer than four codes remain. To change this threshold, set `warning_threshold` in the required action configuration. The realm password policy `recoveryCodesWarningThreshold(4)` supplies the fallback. Use the same recovery execution in an identity provider’s [post-login flow](#require-a-second-factor-after-external-sign-in) to offer backup codes after external sign-in.

## Email verification and password recovery

Choose a stable issuer origin before sending email. In **Realm settings → Email**, set the SMTP host, port and sender address. Select STARTTLS or implicit TLS to match your mail provider. For basic authentication, supply the SMTP username and password. For OAuth 2.0, use a provider that accepts the client credentials grant and a relay that supports XOAUTH2.

1. Approve the token endpoint’s origin at startup. For example, set `KC_SMTP_TOKEN_ORIGINS=https://login.example.org` or pass `smtpTokenOrigins: ['https://login.example.org']` to `createKeycloakServer`.
2. In the realm’s `smtpServer` settings, set `auth` to `'true'`, `authType` to `'token'` and `user` to the SMTP mailbox identity. Provide the full `authTokenUrl`, `authTokenClientId`, `authTokenClientSecret` and the provider’s `authTokenScope`. Use `starttls: 'true'` or `ssl: 'true'` for the relay.
3. Use **Test connection** with an administrator who has an email address. The realm API masks both the password and OAuth client secret. Supply a fresh credential when changing the connection, sender or token settings.

For an SMTP relay with a private CA, add its PEM certificate to `KC_TRUSTSTORE_PATHS`. Embedded deployments can supply the relay’s trusted CA certificates in `smtpTlsCa`. The OAuth endpoint uses Node’s HTTPS trust settings. Set `envelopeFrom` to `<>` for a null reverse path, which suppresses bounce messages.

| Realm setting | Effect |
| --- | --- |
| `verifyEmail` | New users confirm their email during registration. Existing users with unverified addresses receive a link during sign-in. |
| `resetPasswordAllowed` | Shows **Forgot password?**. A successful password change closes existing sessions. |
| `resetCredentialsFlow` | Selects the recovery flow. New realms use `reset credentials`. |
| `actionTokenGeneratedByUserLifespan` | Sets the lifetime of browser-requested links in seconds. The default is 300. |
| `actionTokenGeneratedByAdminLifespan` | Sets the lifetime of administrator-issued links in seconds. The default is 43,200. |

Enable the `UPDATE_EMAIL` required action to offer **Update email** in the account console. With verification enabled, the old address remains active until the user confirms the new one. Administrators can also send verification and password setup links through the [email API workflow](test/email-contract.mjs).

Embedded deployments can pass a `sendEmail` callback to `createKeycloakServer`. It receives `realm`, `to`, `subject`, `text` and `html`. Resolve after accepting the message and throw on delivery failure. The callback handles account messages across realms. The SMTP connection test always uses the supplied SMTP settings.

Treat email links as temporary credentials. Keep message bodies and URL query strings out of logs. The [browser workflow](scripts/email.mjs) uses an isolated SMTP inbox on loopback.

### Choose how users recover their authenticators

The built-in **reset credentials** flow emails a link and asks the user to set a new password. People with a one-time password (OTP) device also enroll a new authenticator. The default keeps their existing devices. Anyone with access to the mailbox can complete those steps, so choose the recovery policy that fits your mailbox security.

To keep the existing OTP challenge after a password change, duplicate **reset credentials** under **Authentication → Flows**. Disable **Reset - Conditional OTP** on the copy and bind it as the realm’s **Reset credentials flow**. Realms upgraded from the earlier TypeScript server already use **Previous password recovery**, which keeps this behavior and the 60-second email cooldown.

For a different policy, edit the copy before binding it.

| Step | Choices |
| --- | --- |
| Send Reset Email | `emailResendCooldownSeconds` defaults to 30. Set it to 0 for immediate resends. `force-login` accepts `true`, `false` and `only-federated` (default). |
| Reset - Conditional OTP | **Conditional** prompts existing OTP users. **Required** includes first-time users. **Disabled** leaves the sign-in flow in charge of the next challenge. |
| Reset OTP | `action_on_otp_reset_flag` accepts `Remove none`, `Remove one` and `Remove all`. **Remove one** lets the user select a device by name. |

Selected devices stay active until the new authenticator supplies a valid code. The realm’s required action priorities control whether enrollment or password entry comes first. With **Force login** enabled, the user signs in again after recovery. Otherwise, the original browser can resume the application sign-in. A different browser shows a completion message.

Run `npm run test:reset-credentials` for the [browser workflow](scripts/reset-credentials.mjs).

### Send account setup steps in one email

Use `executeActionsEmail` to invite someone to complete several account updates. For example, an administrator can ask a new user to confirm their address, update their profile, create a password and register an authenticator. The user can start with an email address and an enabled account.

```js
await admin.users.executeActionsEmail({
  id: userId,
  clientId: 'portal',
  redirectUri: 'https://portal.example.org/ready',
  lifespan: 1800,
  actions: ['VERIFY_EMAIL', 'UPDATE_PROFILE', 'UPDATE_PASSWORD', 'CONFIGURE_TOTP'],
});
```

Register the return URL on the client first. The recipient sees the requested actions before confirming. Include `VERIFY_EMAIL` to verify the recipient’s address on confirmation. A password-only request preserves the existing verification status. The realm’s required action priorities determine the order of the forms. After the last step, the recipient can follow the return link and sign in to the application.

The [complete list of email actions](docs/compatibility.md#administrator-requested-account-updates) includes passkeys, security keys, recovery codes and changes to the account email address.

## Lifecycle workflows

In the admin console, open **Workflows** to add a YAML definition. The official admin client also accepts JSON. This example asks new users to update their password and schedules an email reminder for 30 days later. Configure the realm’s SMTP settings before enabling email steps.

```ts
await admin.workflows.create({
  name: 'Review membership',
  enabled: true,
  on: 'user-created',
  steps: [
    { uses: 'add-required-action', with: { action: 'UPDATE_PASSWORD' } },
    {
      uses: 'notify-user',
      after: '30d',
      with: { subject: 'Membership review', message: 'Please review your account details.' },
    },
  ],
});

const { id: userId } = await admin.users.create({ username: 'mira', email: 'mira@example.org', enabled: true });
const scheduled = await admin.workflows.scheduled({ userId });
```

The server checks for due steps every 500 ms after it starts listening. Set `workflowIntervalMs` or `KC_WORKFLOW_INTERVAL_MS` to change the interval. Set it to `0` to control execution yourself and call `await server.runWorkflows()` on the embedded server. Each call returns the number of steps completed. The database keeps pending steps across restarts.

See [workflow compatibility](docs/compatibility.md#lifecycle-workflows) for triggers, retries and delivery guarantees.

## Search and move realm groups

Use the official admin client to search across the realm. A search for `Platform` under `/Engineering` returns `Engineering` with a matching child in `subGroups`. Set `populateHierarchy: false` to get a flat list. Pagination selects the matches before the server adds their ancestors.

```js
const matches = await admin.groups.find({
  search: 'Platform',
  exact: true,
  populateHierarchy: false,
  briefRepresentation: false,
})
const team = matches.find(group => group.path === '/Engineering/Platform')
const [destination] = await admin.groups.find({ search: 'Operations', exact: true, populateHierarchy: false })
if (team && destination) {
  await admin.groups.updateChildGroup({ id: destination.id }, { id: team.id, name: team.name })
}
```

The team keeps its ID, direct members, attributes and role mappings. Its children move with it. The new parent determines inherited roles and attributes. Call `admin.groups.updateRoot({ id: team.id, name: team.name })` to make it a top-level group.

**Membership details.** Group lists and user memberships now default to brief records. To read attributes and direct role mappings, use `admin.users.listGroups({ id: userId, briefRepresentation: false })`. Administrators see the roles they can view or map.

Signed-in users with the account role `view-groups` or `manage-account` can request their own memberships at `GET /realms/{realm}/account/groups`. Add `?briefRepresentation=false` for full details. Choose group attributes suitable for members to read. Organization memberships use the [organizations](#organizations) endpoint.

See [group compatibility checks](docs/compatibility.md#realm-groups) for search options, delegated access and examples of running the shared checks.

## Organizations

Enable organizations in Realm settings. Create an organization with a stable alias such as `west`, add a domain, and assign users and groups. The account console lists each signed-in user's memberships.

| Requested scope | Organization data in the token |
| --- | --- |
| `openid organization` | One membership. Browser sign-in offers a choice for users with several memberships. |
| `openid organization:west` | The active membership with alias `west` |
| `openid organization:*` | All active memberships |

The default mapper adds aliases to the access and ID tokens. The [organization workflow](test/organization-contract.mjs) also shows how to include IDs, attributes, matching email domains, group paths and roles. Roles assigned through an organization group stay inside that organization's claim.

### Invite members

Configure email delivery, then open **Organizations → your organization → Members → Invitations**. Choose **Invite new user** or **Invite realm user**. The same screen shows pending and expired invitations and supports resend and cancellation. Resending replaces the previous link. Invitations use the realm's administrator action token lifespan.

**Review membership ownership before removing a member.** A person who creates an account through an invitation becomes a managed member. Removing that membership or deleting the organization deletes the managed account. Existing users who accept an invitation and users added through the membership API start as unmanaged members. Their accounts survive membership removal.

The official admin client accepts a form. In this example, `orgId` identifies the organization and `portal` is an OpenID Connect client with a registered home URL.

```ts
const invite = new FormData();
invite.set('email', 'morgan@example.org');
invite.set('firstName', 'Morgan');
invite.set('lastName', 'Parker');
await admin.organizations.invite({ orgId, clientId: 'portal' }, invite);
const pending = await admin.organizations.listInvitations({ orgId, status: 'PENDING' });
```

An invitation opens registration for its recipient even when general self-registration is off. With `verifyEmail` enabled, new members verify their address before setting a password. Existing users confirm their membership and keep their current credentials. The [browser workflow](scripts/invitations.mjs) covers both paths.

## Sign in through a SAML identity provider

Set `KC_IDENTITY_PROVIDER_ORIGINS` to the upstream HTTPS origin for a separate server. Register the destination realm as a SAML service provider at the upstream server. Use the destination realm issuer as its entity ID and append `/broker/school/endpoint` to that issuer for the assertion consumer URL. Choose a stable NameID and configure the upstream server to sign assertions with RSA-SHA256.

Import and review the metadata with the admin client in the destination realm. Confirm the upstream entity ID, sign-in URL and signing certificate with the provider before creating the connection.

```ts
const settings = await admin.identityProviders.importFromUrl({
  providerId: 'saml',
  fromUrl: 'https://login.example.org/realms/school/protocol/saml/descriptor',
});
await admin.identityProviders.create({
  alias: 'school',
  providerId: 'saml',
  displayName: 'School sign-in',
  enabled: true,
  trustEmail: false,
  config: {
    ...settings,
    signSpMetadata: 'true',
    descriptorCacheSeconds: '3600',
    wantAuthnRequestsSigned: 'true',
    wantAssertionsSigned: 'true',
    postBindingAuthnRequest: 'true',
    postBindingResponse: 'true',
  },
});
```

Share `/realms/{realm}/broker/school/endpoint/descriptor` with the upstream provider. The public endpoint serves the enabled connection’s service provider metadata. Administrators can also use `/admin/realms/{realm}/identity-provider/instances/school/export`. Register the signing certificate at the upstream provider. Map the provider’s attributes to `email`, `firstName` and `lastName` using the SAML Attribute Importer. Users can choose **School sign-in** or start directly with `kc_idp_hint=school`.

To receive an artifact, add `artifactBindingResponse: 'true'` to the provider configuration. Confirm that the imported `artifactResolutionServiceUrl` points to the upstream SOAP endpoint and include its origin in `KC_IDENTITY_PROVIDER_ORIGINS` for a remote server. Keep `wantAuthnRequestsSigned: 'true'` to sign each resolution request. Run `npm run test:saml-broker -- --artifact --encrypted --signatures` to exercise the exchange in Chrome.

To require encrypted assertions, add `wantAssertionsEncrypted: 'true'` to the provider configuration. Export the descriptor again and register its encryption certificate with the upstream provider. Use POST responses when you require a signature inside each encrypted assertion from Java Keycloak. Run `npm run test:saml-broker -- --encrypted` for an end-to-end example.

If the upstream TypeScript server posts to a broker that redirects directly to a different application origin, add that exact origin to the SAML client’s `webOrigins`. The form posts to the registered assertion consumer and the browser can follow the broker’s redirect to the application.

The [browser example](scripts/saml-broker.mjs) and [realm setup](test/saml-broker-contract.mjs) cover metadata import, attribute mappers, signed messages and the application’s authorization code exchange.

### Follow certificate rotation through SAML metadata

Use this option when the operator of the metadata URL is trusted to choose the certificates. The server authenticates remote metadata through HTTPS and checks the entity ID and SAML role. It treats the descriptor’s XML signature as informational. Use a manually configured certificate when you want to approve every change yourself.

| Connection | Settings | Approved remote origin |
| --- | --- | --- |
| Upstream identity provider | Add `useMetadataDescriptorUrl: 'true'` to the provider configuration above. URL import supplies `metadataDescriptorUrl`. Confirm `idpEntityId` matches the descriptor. | `KC_IDENTITY_PROVIDER_ORIGINS` or `identityProviderOrigins` |
| SAML application | Set the client attributes `saml.useMetadataDescriptorUrl` to `'true'` and `saml.metadataDescriptorUrl` to the application's service provider descriptor URL. Use its entity ID as the client ID. | `KC_CLIENT_JWKS_ORIGINS` or `clientJwksOrigins` |

Register the exact HTTPS origin of each trusted metadata service. Loopback HTTP works for local testing. Keep endpoint URLs and signature requirements configured on the connection. The server reads only certificates from the selected descriptor. For Java Keycloak 26.8.4, give each requested attribute an explicit `Name` alongside any `FriendlyName`.

Publish the new signing certificate alongside the old one before switching keys. To refresh the upstream provider immediately, call `await admin.identityProviders.reloadKeys({ alias: 'school' })` and check for `true`. To refresh an application’s encryption certificate before the next sign-in, run `await admin.cache.clearKeysCache()` for the issuing realm on each server. Keep the old private key available for responses already in transit.

Run `npm run test:saml-broker -- --metadata-keys --encrypted --signatures --artifact` for a browser example. See [key selection and cache behavior](docs/compatibility.md#saml-certificate-rotation) for the refresh limits.

## Sign in through another OpenID Connect provider

Register a client at the upstream provider. Set its callback to the local realm issuer followed by `/broker/{alias}/endpoint`. For example, the `corporate` provider in the `teams` realm at `https://accounts.example.org` uses `https://accounts.example.org/realms/teams/broker/corporate/endpoint`.

The server accepts other realms on its own origin. For a separate issuer, set `KC_IDENTITY_PROVIDER_ORIGINS` to a comma-separated list of approved HTTPS origins, or pass `identityProviderOrigins` to `createKeycloakServer`. The issuer and its authorization, token, public key and optional user information endpoints share an origin. Loopback HTTP is available for local development.

With the official admin client pointed at the destination realm, configure the upstream client. This example uses another Keycloak realm.

```ts
const issuer = 'https://login.example.org/realms/employees';
const discovered = await admin.identityProviders.importFromUrl({
  providerId: 'oidc',
  fromUrl: issuer + '/.well-known/openid-configuration',
});
const clientSecret = process.env.UPSTREAM_CLIENT_SECRET;
if (!clientSecret) throw new Error('Supply the upstream client secret');
await admin.identityProviders.create({
  alias: 'corporate',
  providerId: 'oidc',
  displayName: 'Employee sign-in',
  enabled: true,
  trustEmail: false,
  config: {
    ...discovered,
    clientId: 'employee-portal',
    clientSecret,
    defaultScope: 'openid email profile',
    syncMode: 'IMPORT',
  },
});
```

Discovery returns the provider settings for review before creation. After an upstream key rotation, call `await admin.identityProviders.reloadKeys({ alias: 'corporate' })` to refresh the signing keys. A successful refresh returns `true`. The [provider workflow](test/provider-metadata-contract.mjs) also demonstrates file imports, mapper discovery, certificate uploads and SAML metadata export.

Users can select **Employee sign-in** on the login page. An application can select it directly with `kc_idp_hint=corporate`. The first successful login creates a local profile. An email match with an existing account requires local sign-in before linking. Subsequent sign-ins use the provider and the upstream subject identifier.

Users can review and change their links under **Account security → Linked accounts**. An application can request linking with `kc_action=idp_link:corporate`. The user authenticates locally, confirms the provider and signs in there. The account console preserves a sign-in method when removing links.

### Choose a default sign-in provider

In **Authentication → Flows**, duplicate the **browser** flow. Open the settings for **Identity Provider Redirector**, set **Default Identity Provider** to `corporate` and bind the copy as the realm’s browser flow. An existing eligible local session still provides single sign-on. For a fresh sign-in, applications can choose a provider with `kc_idp_hint` or send an empty `kc_idp_hint=` to open the local form.

For OpenID Connect, add the following fields to the provider’s `config` to forward the suggested username, selected language, authentication age and two application parameters.

```ts
const forwardedParameters = {
  loginHint: 'true',
  uiLocales: 'true',
  passMaxAge: 'true',
  forwardParameters: 'acr_values, campus',
  acceptsPromptNoneForwardFromClient: 'true',
};
```

Choose parameters that the upstream provider is allowed to see. A missing or empty `forwardParameters` selects `acr_values`. A nonempty list replaces that default. The provider’s `prompt` setting takes precedence over the application’s interactive prompt.

With `passMaxAge` enabled, a request for `max_age=300` requires a signed ID token showing authentication within the past five minutes. The broker retains the upstream authentication time across local single sign-on. Local session lifetime starts when the destination realm admits the session.

For silent sign-in, send `prompt=none` and select a provider that accepts silent requests. Leave its `prompt` setting empty or set it to `none`. When the application receives `login_required` or `interaction_required`, it can start an interactive sign-in.

Run `npm run test:broker-review -- --parameters --redirector` for the [browser comparison and upgrade notes](docs/compatibility.md#provider-selection-and-silent-sign-in).

### Authenticate the broker with a signed JWT

For `private_key_jwt`, register the destination realm’s public signing keys with the upstream client. For the example above, use `https://accounts.example.org/realms/teams/protocol/openid-connect/certs` as that client’s JWKS URL and choose **Signed JWT**. If the upstream server runs TypeScript, add `https://accounts.example.org` to its `KC_CLIENT_JWKS_ORIGINS`. Use this provider configuration in the destination realm.

```ts
const config = {
  ...discovered,
  clientId: 'employee-portal',
  clientAuthMethod: 'private_key_jwt',
  clientAssertionSigningAlg: 'RS256',
  jwtX509HeadersEnabled: 'true',
  defaultScope: 'openid email profile',
};
```

The broker signs a fresh assertion with its active realm key when exchanging the authorization code. The assertion identifies the upstream client, targets the token endpoint and lasts for the destination realm’s access code lifetime. Set `clientAssertionAudience` if the upstream server expects a different audience, such as its issuer. For RSA keys with a certificate, `jwtX509HeadersEnabled` adds the `x5t` thumbprint.

For a shared secret, choose **Signed JWT with Client Secret** on the upstream client. Set `clientAuthMethod` to `'client_secret_jwt'`, supply `clientSecret` and select `HS256`, `HS384` or `HS512` with `clientAssertionSigningAlg`. Use a random secret at least as long as the hash output. Supply the secret again when changing the signing algorithm or assertion audience in the Admin API.

### Verify the upstream provider with a fixed key

The provider signs the ID token. The broker checks that signature before requesting UserInfo. Discovery normally sets `useJwksUrl` to `'true'` and supplies `jwksUrl` for automatic key selection. For manual rotation, choose one of these configurations.

| Provider setting | Value |
| --- | --- |
| One public key | Set `useJwksUrl` to `'false'` and `publicKeySignatureVerifier` to the public key in PEM or base64 SPKI format. Set `publicKeySignatureVerifierKeyId` to require a particular key ID. |
| Several public keys | Set `useJwksUrl` to `'false'` and `publicKeySignatureVerifier` to `JSON.stringify({ keys })` with the trusted public JWKs. Publish both keys during rotation. |

Keep `validateSignature: 'true'` and select the provider’s ID token algorithm with `idTokenSignatureAlgorithm` (default `RS256`). Keep private keys with their owner. The same public key source verifies signed UserInfo, JWT access tokens and inbound logout notifications. With fixed keys, update the provider configuration to rotate them. A configured public key takes precedence when the URL switch is omitted.

Run `npm run test:broker -- --external --private-key-jwt --fixed-key --signed-userinfo --access` for a browser example with separate servers. See the [compatibility guide](docs/compatibility.md#upstream-client-authentication-and-verification) for the Java comparison.

### Require an ID token claim at sign-in

Add these settings to the OpenID Connect provider’s `config` to admit users in engineering or research.

```ts
const departmentFilter = {
  filteredByClaim: 'true',
  claimFilterName: 'department',
  claimFilterValue: 'engineering|research',
};
```

The broker looks up the exact top-level key in the signed ID token. The RE2 expression matches a complete value or a complete array member. Here, `["sales", "research"]` qualifies because one member equals `"research"`. The value `"research-assistant"` represents a different department. Sign-in proceeds to UserInfo and account linking only when the claim is present and matches.

Use `isAccessTokenJWT: 'true'` for a generic `oidc` provider that issues signed JWT access tokens. A `keycloak-oidc` provider always checks the access token, including when it has zero role mappers. See the [token requirements](docs/compatibility.md#upstream-claim-and-profile-checks).

Set `trustEmail` on the provider itself. With trust enabled, an explicit `email_verified: false` still requires local verification for enrollment in an organization with a matching domain. In `FORCE` mode the broker also applies an explicit verification result to the same address on returning sign-ins. A new address entered during profile review or supplied by an email mapper needs its own verification.

Run `npm run test:broker-review -- --claims` to exercise the filter and email sync. Run `npm run test:broker -- --external --unverified-email --signed-userinfo --access` to follow a new member through email verification and enrollment.

### Sign out at the upstream provider

When a user signs out of the destination realm in the same browser, the realm can also end the session at the OpenID Connect provider. Discovery fills in `logoutUrl` from `end_session_endpoint`. Register the following **Valid post logout redirect URI** on the upstream client for the example above.

```text
https://accounts.example.org/realms/teams/broker/corporate/endpoint/logout_response
```

Use the provider’s issuer origin for the logout endpoint. Keep the query string out of application and proxy logs because the URL can include an ID token. The server checks the provider again before forwarding the browser and checks the application’s return URL again when the browser comes back.

| Provider setting | Default | Effect |
| --- | --- | --- |
| `sendIdTokenOnLogout` | `'true'` | Retain the verified ID token encrypted with the realm AES key and send it as `id_token_hint`. |
| `sendClientIdOnLogout` | `'false'` | Set to `'true'` to include the upstream client ID. For a confirmation prompt at the upstream Keycloak realm, enable this and set `sendIdTokenOnLogout` to `'false'`. |
| `backchannelSupported` | `'false'` | Set to `'true'` for providers that accept a server-side GET with an ID token hint. The browser completes sign-out locally. |

**Upgrade behavior.** Migration `046-upstream-logout` enables this flow for new sign-ins with a configured logout endpoint and an active realm AES key. Existing sessions continue to sign out locally. To keep sign-out local for new sign-ins, clear `logoutUrl` on the provider. See [browser logout verification](docs/compatibility.md#upstream-openid-connect-browser-logout).

### Forward server-side logout to a provider

Set `backchannelSupported` and `sendIdTokenOnLogout` to `'true'` on the OpenID Connect provider. When an administrator ends a session or signs out a user, the server sends the provider a GET with the verified ID token hint and the local session ID as `state`. The same settings apply to account session removal and explicit refresh-token logout. Set `sendClientIdOnLogout` to `'true'` when the provider expects the upstream client ID.

The server uses the approved identity provider origins for this request. Each sign-in produces at most one provider request per logout operation, even when several applications share it. Local logout commits first. The server reports delivery errors through `onError` and keeps the logout response successful.

**Upgrade behavior.** New offline grants retain an encrypted hint when these provider settings enable server-side logout. The hint follows the offline session lifetime. Existing offline grants keep their original bindings. See [server-side logout verification](docs/compatibility.md#server-initiated-provider-logout).

### Receive logout from an upstream provider

On the upstream server, open the client used by the destination realm. Set **Backchannel logout URL** to the destination realm’s endpoint. For a realm named `teams`, use the following URL with your own host.

```text
https://login.example.org/realms/teams/protocol/openid-connect/logout/backchannel-logout
```

Enable **Backchannel logout session required** to close just the matching sign-in. A notification with only a subject closes that person’s sign-ins through the same provider and client. Local password sessions stay active. Enable **Backchannel logout revoke offline sessions** on the upstream client to include matching offline grants.

The destination verifies the signed `logout_token` using the provider’s public keys and sends [back-channel notifications](#notify-applications-when-a-user-signs-out) to connected applications. For an upstream TypeScript server, include the destination origin in its `KC_CLIENT_ADMIN_ORIGINS`. On the destination, allow the separate upstream origin through `KC_IDENTITY_PROVIDER_ORIGINS` for discovery and key retrieval.

**Upgrade behavior.** Provider sign-ins established after migration `045-broker-logout` carry the upstream session binding. Existing sign-ins keep their current lifetime. See [broker logout verification](docs/compatibility.md#inbound-openid-connect-broker-logout) for delivery results and restart behavior.

### Review a profile on first sign-in

The built-in `first broker login` flow checks the profile from an OpenID Connect or SAML provider against the destination realm’s profile rules. When a required field needs a value or a correction, the user can update the profile before the server creates the local account. A trusted email retains its verification status when the address stays the same. An edited address starts unverified. A match with an existing account requires local sign-in to confirm the link.

To always show the review page, copy the built-in flow, update its **Review Profile** execution and select the copy on the identity provider. This example uses the official admin client with the destination realm selected.

```ts
const flows = admin.authenticationManagement;
const name = 'Employee onboarding';
await flows.copyFlow({ flow: 'first broker login', newName: name });
const review = (await flows.getExecutions({ flow: name })).find(
  (step) => step.providerId === 'idp-review-profile',
);
if (!review?.authenticationConfig) throw new Error('Select the Review Profile execution');
const config = await flows.getConfig({ id: review.authenticationConfig });
await flows.updateConfig({
  ...config,
  config: { ...config.config, 'update.profile.on.first.login': 'on' },
});
const alias = 'corporate';
const provider = await admin.identityProviders.findOne({ alias });
if (provider) {
  await admin.identityProviders.update({ alias }, { ...provider, firstBrokerLoginFlowAlias: name });
}
```

To use the copy as the realm default, call `admin.realms.update({ realm }, { firstBrokerLoginFlow: name })`. Providers with their own **First login flow** keep that selection.

Choose `missing` for the default validation check, `on` to review every new profile or `off` to skip this step. Existing linked accounts continue through normal sign-in. Realm required actions apply separately.

### Require a second factor after external sign-in

Set **Post login flow** on each OpenID Connect or SAML identity provider that requires local verification. This setting covers both new and returning users. The realm browser flow continues to govern local sign-in. When upgrading, bind the provider flow before enabling external sign-in if your policy requires a local second factor.

This example requires a time-based one-time password for the `corporate` provider. Keep the **Configure OTP** required action enabled so users can register an authenticator on their first visit.

```ts
const api = admin.authenticationManagement;
const flow = 'Corporate OTP';
await api.createFlow({ alias: flow, providerId: 'basic-flow', topLevel: true, builtIn: false });
const { id } = await api.addExecutionToFlow({ flow, provider: 'auth-otp-form' });
const otp = (await api.getExecutions({ flow })).find((step) => step.id === id);
if (!otp) throw new Error('Select the OTP execution');
await api.updateExecution({ flow }, { ...otp, requirement: 'REQUIRED' });

const alias = 'corporate';
const provider = await admin.identityProviders.findOne({ alias });
if (provider) {
  await admin.identityProviders.update({ alias }, { ...provider, postBrokerLoginFlowAlias: flow });
}
```

Use `webauthn-authenticator` with **WebAuthn Register** for security keys. The verified provider link lets users enroll either factor with an external account alone. Realm required actions still apply.

To request a passkey after external sign-in, enroll the linked account with `webauthn-register-passwordless` and then assign **WebAuthn Passwordless Authenticator** to the provider’s post-login flow. Set the step to **Required** for passkey verification or offer it alongside an alternative **OTP Form**.

For a policy that challenges only users with an enrolled authenticator, place **Condition - user configured** and **OTP Form** in a conditional subflow. Add a required **Allow access** step at the parent level so users who skip the subflow can continue. A successful flow needs at least one completed execution.

### Choose usernames for linked accounts

The Username Template Importer can set three values independently. Use `LOCAL` for the local username, `BROKER_USERNAME` for the name shown with the link, and `BROKER_ID` for the identifier used to find the linked account.

This example creates a local username such as `corporate.morgan` from a provider alias and the local part of an email address. The provider’s original subject stays the account identifier.

```ts
await admin.identityProviders.createMapper({
  alias: 'corporate',
  identityProviderMapper: {
    name: 'Employee username',
    identityProviderAlias: 'corporate',
    identityProviderMapper: 'oidc-username-idp-mapper',
    config: {
      target: 'LOCAL',
      template: '${ALIAS}.${CLAIM.email | localpart}',
      syncMode: 'IMPORT',
    },
  },
});
```

For SAML, choose `saml-username-idp-mapper` and use `${NAMEID}` or `${ATTRIBUTE.uid}`. Attribute lookup accepts the name or friendly name. Both protocols support `${ALIAS}`, `${UUID}`, `lowercase`, `uppercase` and `localpart`. Use stable, unique input such as `${CLAIM.sub}` or a persistent NameID for `BROKER_ID`. Set the ID template before linking users.

Choose `IMPORT` for a local username assigned once or `FORCE` to refresh it on sign-in and linking. Realms using email as the username keep that rule. The provider’s own `syncMode` controls updates to existing linked usernames. Set `caseSensitiveOriginalUsername` to `'true'` in provider configuration to preserve their capitalization.

### Assign roles and groups at sign-in

Create the destination role or group first. This example adds an employee to the existing `/Staff/West` group when the provider reports an active employee in the west region.

```ts
await admin.identityProviders.createMapper({
  alias: 'corporate',
  identityProviderMapper: {
    name: 'West office staff',
    identityProviderAlias: 'corporate',
    identityProviderMapper: 'oidc-advanced-group-idp-mapper',
    config: {
      claims: JSON.stringify([
        { key: 'employment.active', value: 'true' },
        { key: 'office.region', value: 'west' },
      ]),
      syncMode: 'FORCE',
    },
  },
});
```

Use `IMPORT` for initial assignments and `FORCE` to refresh direct assignments at each sign-in. A failed condition under `FORCE` removes the direct assignment, including one added manually. Use a dedicated group when local administrators also grant access independently. Membership inherited through other groups and roles stays intact.

Use `oidc-advanced-role-idp-mapper` with `role` set to a realm role such as `employee` or a client role such as `portal.reader`. For SAML, use `saml-advanced-group-idp-mapper` or `saml-advanced-role-idp-mapper` with `attributes` in place of `claims`. The [working examples](test/broker-access-contract.mjs) also show fixed assignments, individual conditions and Keycloak external roles.

### Share a sign-in value with an application

A user session note belongs to a single login. A second application in the same single sign-on session can read a note through its own protocol mapper. Use a session note for values that should be refreshed on each login, such as the office handling the current visit.

This example copies the string `west` or `east` from the upstream `office` claim and publishes it in the application's ID token as `visit.office`. Use the internal client ID for `id`.

```ts
await admin.identityProviders.createMapper({
  alias: 'corporate',
  identityProviderMapper: {
    name: 'Current office',
    identityProviderAlias: 'corporate',
    identityProviderMapper: 'oidc-user-session-note-idp-mapper',
    config: {
      syncMode: 'FORCE',
      claims: JSON.stringify([
        { key: 'office', value: 'west' },
        { key: 'office', value: 'east' },
      ]),
    },
  },
});
await admin.clients.addProtocolMapper(
  { id },
  {
    name: 'Visit office',
    protocol: 'openid-connect',
    protocolMapper: 'oidc-usersessionmodel-note-mapper',
    config: {
      'user.session.note': 'office',
      'claim.name': 'visit.office',
      'jsonType.label': 'String',
      'id.token.claim': 'true',
      'access.token.claim': 'false',
      'userinfo.token.claim': 'false',
      'introspection.token.claim': 'false',
    },
  },
);
```

Each configured pair is evaluated independently. Set `are.claim.values.regex` to `'true'` for full-string regular expression matching. For a fixed note on either an OpenID Connect or SAML provider, use `hardcoded-user-session-attribute-idp-mapper` with `attribute` and `attribute.value`. Broker logins also supply `identity_provider` and `identity_provider_identity` for the provider alias and linked username.

For SAML applications, choose **User Session Note** and set `note` to `office` and `attribute.name` to the desired assertion attribute. The [browser example](test/broker-notes-contract.mjs) verifies a signed assertion and compares the values sent to two OpenID Connect clients.

### Enroll organization members

In **Organizations → your organization → Identity providers**, choose **Link identity provider**. A new link defaults to automatic membership and `UNMANAGED` ownership. Each provider can designate one organization for `MANAGED` ownership, with automatic membership enabled. Each organization can set its policy independently. For organizations with configured domains, automatic enrollment requires a matching verified email address. Configure email delivery so that users can verify their address locally. Enable `trustEmail` only for providers that verify the claimed address. See [email verification and claim filtering](#require-an-id-token-claim-at-sign-in).

```ts
const link = { orgId, alias: 'corporate' };
await admin.organizations.linkIdp(link);
await admin.organizations.updateIdentityProviderLink(link, {
  autoMembership: true,
  membershipType: 'UNMANAGED',
});
```

Give administrators both `manage-organizations` and `manage-identity-providers` to edit links. Provider reads mask the client secret. Supply a fresh secret when changing the client ID, authentication method or destination settings.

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

With the [consoles installed](#start-locally), sign-in forms can use the bundled Keycloak messages. The localization API provides [realm-specific overrides](test/localization.mjs). For example, with the configuration above, Austrian German inherits the German sign-in label. See [language selection and fallback](docs/compatibility.md#language-selection-and-fallback) for the full order and test commands.

### Event history

Enable user and administrative event history independently through `events/config`. Set `eventsExpiration` in seconds and select the event types to keep. Administrative details are opt-in and can include personal data. The [event workflow](test/event-contract.mjs) demonstrates filtering and clearing each history.

## Embed the server

The library imports use the package name `keycloak-protocol`. After `npm run build`,
save this example as `discovery.mjs` in the repository root. Set
`KC_BOOTSTRAP_ADMIN_PASSWORD` in your shell and run `node discovery.mjs`.
The script prints the master realm's OpenID Connect discovery document and
closes the server. Port `0` lets the operating system choose an available port.

The library uses a fresh in-memory SQLite database by default. Pass a file path to persist realms, users, keys and sessions.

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
