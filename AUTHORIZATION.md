# Delegated administration, authorization and SAML clients

[Project overview](README.md) · [Quick start](README.md#quick-start) · [CLI](README.md#command-line) · [Features](FEATURES.md) · [Guide](GUIDE.md)

- [Give a reviewer access to one user](#give-a-reviewer-access-to-one-user)
- [Delegate administration of one client](#delegate-administration-of-one-client)
- [Protect application resources](#protect-application-resources)
- [Connect a Docker registry](#connect-a-docker-registry)
- [Connect a SAML application](#connect-a-saml-application)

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

When a requester redeems a UMA permission ticket, the server returns the approved scopes and records outstanding scopes for the owner to review. If all requested scopes need approval, the response is HTTP 403 with `access_denied` and `request_submitted`. Use `submit_request=false` for a read-only access check.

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
