# OpenID Connect clients, claims and consent

[Project overview](README.md) · [Quick start](README.md#quick-start) · [CLI](README.md#command-line) · [Features](FEATURES.md) · [Guide](GUIDE.md)

- [Connect an application](#connect-an-application)
- [Apply client types](#apply-client-types)
- [Register an application dynamically](#register-an-application-dynamically)
- [Preview claims for a user](#preview-claims-for-a-user)
- [Ask users to approve application access](#ask-users-to-approve-application-access)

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

For shared secrets, use `clientAuthenticatorType: 'client-secret-jwt'`, pin `HS256`, and pass `oidc.ClientSecretJwt(secret)` with `token_endpoint_auth_method: 'client_secret_jwt'`. The [rotation policy](SESSIONS.md#rotate-client-secrets-with-a-grace-period) allows a rolling deployment to use both secrets during the grace period.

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

**Continue** signs in as the account shown next to the certificate subject. **Ignore** opens the password form. **Try another way** lists both methods. When certificate matching fails, the browser opens the password form directly. Set `x509-cert-auth.confirmation-page-disallowed` to `'true'` in the execution config to sign in automatically when the certificate matches.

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

**Upgrade change.** The iframe checks the client and origin once, then reads the browser’s session cookie locally. Browser logout updates other tabs on their next check. An administrator can end a session while the browser still holds its cookie. Token refresh and introspection check server-side state. Use [back-channel logout](SESSIONS.md#notify-applications-when-a-user-signs-out) for server notifications.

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
