# Sessions, tokens and client policies

[Project overview](README.md) · [Quick start](README.md#quick-start) · [CLI](README.md#command-line) · [Features](FEATURES.md) · [Guide](GUIDE.md)

- [Remember a browser sign-in](#remember-a-browser-sign-in)
- [Set application session timeouts](#set-application-session-timeouts)
- [Limit concurrent sign-ins](#limit-concurrent-sign-ins)
- [Suspend an account or end its sessions](#suspend-an-account-or-end-its-sessions)
- [Suspend an application or a realm](#suspend-an-application-or-a-realm)
- [Notify applications when a user signs out](#notify-applications-when-a-user-signs-out)
- [Limit scopes during token exchange](#limit-scopes-during-token-exchange)
- [Rotate refresh tokens](#rotate-refresh-tokens)
- [Keep an application connected after sign-out](#keep-an-application-connected-after-sign-out)
- [Encrypt ID tokens and UserInfo](#encrypt-id-tokens-and-userinfo)
- [Manage client certificates with Java keystores](#manage-client-certificates-with-java-keystores)
- [Rotate client secrets with a grace period](#rotate-client-secrets-with-a-grace-period)
- [Limit client redirects and require sign-in parameters](#limit-client-redirects-and-require-sign-in-parameters)
- [Verify an intent before sign-in](#verify-an-intent-before-sign-in)
- [Apply a client policy by role or group](#apply-a-client-policy-by-role-or-group)
- [Notify application nodes](#notify-application-nodes)
- [Rotate a realm signing key](#rotate-a-realm-signing-key)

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
