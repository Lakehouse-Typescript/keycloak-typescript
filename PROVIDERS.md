# SAML and OpenID Connect identity providers

[Project overview](README.md) · [Quick start](README.md#quick-start) · [CLI](README.md#command-line) · [Features](FEATURES.md) · [Guide](GUIDE.md)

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

The destination verifies the signed `logout_token` using the provider’s public keys and sends [back-channel notifications](SESSIONS.md#notify-applications-when-a-user-signs-out) to connected applications. For an upstream TypeScript server, include the destination origin in its `KC_CLIENT_ADMIN_ORIGINS`. On the destination, allow the separate upstream origin through `KC_IDENTITY_PROVIDER_ORIGINS` for discovery and key retrieval.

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
