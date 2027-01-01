# Compatibility and verification

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](../GUIDE.md)

[Verified workflows](#verified-workflows) · [Local checks](#local-checks) · [Compare with Java](#compare-with-java) · [SQL checks](#sql-checks) · [Behavior and limits](#behavior-and-limits) · [Further work](#further-work)

The baseline is [Keycloak 26.8.4](https://github.com/keycloak/keycloak/releases/tag/26.8.4). The behavioral references are the [Admin REST API](https://www.keycloak.org/docs-api/26.8.4/rest-api/index.html), the [OpenID Connect endpoints](https://www.keycloak.org/securing-apps/oidc-layers) and [standard token exchange](https://www.keycloak.org/securing-apps/token-exchange). The TypeScript server owns the HTTP handlers, authorization decisions, persistence and signing lifecycle. It uses JOSE for signed tokens, Argon2id for passwords and SimpleWebAuthn for WebAuthn ceremonies.

## Verified workflows

| Area | Evidence |
| --- | --- |
| Management interface | A shared Java and TypeScript test checks probes, event and password counters, HTTP durations, pool gauges and OpenMetrics and Prometheus text responses. |
| Offline migration | [Realm files](#offline-realm-files) move between Java and TypeScript. The tests exercise startup import, directory layouts, sign-in, role and group mappings, organizations and rollback. |
| Administration | The official admin client creates realms, users, service accounts, clients and groups. Shared API tests exercise role inheritance, scope mappings, mapper updates, group membership and deletion. |
| OpenID Connect | The OpenID client checks discovery, PKCE, authorization code redemption, refresh, userinfo and logout. JWT verification uses the public realm keys. |
| OpenID Connect mappers | The [catalog comparison](../test/mapper-catalog-contract.mjs) checks all 25 built-in provider IDs, names, priorities, field names, types, defaults and options against Java 26.8.4. Shared tests cover requested claims, role transformations, group attributes, session state, authentication references and token response fields. |
| Pairwise subjects | Java and TypeScript verify distinct application identities, sector document registration, token previews, refresh and signed logout across a shared sign-in. |
| Lightweight access tokens | Java and TypeScript compare mapper selection, audience checks, service accounts, offline access, policy changes and signed introspection. Chrome exercises a public client with PKCE, PAR and DPoP. |
| Mutual TLS | Java and TypeScript exercise X.509 authentication, pushed sign-in, bound tokens, exchange, refresh and registration over HTTPS. |
| DPoP token binding | Java and TypeScript compare key-bound grants, refresh, revocation and UserInfo. Chrome checks the code binding with direct and pushed authorization. |
| JWT authorization grants | Java and TypeScript verify linked subjects, audience rules, identity provider policies, transient tokens and DPoP. |
| Backchannel authentication | Java and TypeScript exercise poll and ping delivery, the global CIBA profile, consent and refresh. Two replicas compete to redeem a single approval on each supported database. |
| Federated client authentication | The [workload checks](#federated-client-authentication) compare external OIDC issuers and Kubernetes service accounts. Chrome updates a subject mapping and verifies the change at the token endpoint. |
| JWT client authentication | The shared API workflow checks private-key and shared-secret assertions. Chrome completes sign-in, code exchange, refresh and logout with both methods. |
| Implicit and hybrid flows | The shared comparison exercises all six token-returning combinations. Chrome runs the official Keycloak JavaScript adapter on a separate application origin, checks fragment cleanup and UserInfo, and refreshes a hybrid grant. |
| JWT-secured authorization responses | Java and TypeScript sign and encrypt successful and error callbacks. Chrome completes all four modes with a public client, signed pushed requests and PKCE. |
| JWT-secured authorization requests | Java and TypeScript accept signed and encrypted requests by value, registered URL and PAR. Chrome checks ES256, PKCE, state, nonce, code redemption and UserInfo for each delivery method. |
| Pushed authorization requests | The shared workflow checks discovery, client authentication, policy enforcement and code redemption. Chrome verifies a public client with S256, a form POST callback and silent sign-in. |
| Dynamic client registration | The shared workflow exercises discovery, initial access, OpenID Connect, Keycloak JSON, SAML metadata, policy changes, client credentials, management token replacement and deletion. SQLite, PostgreSQL and MySQL checks exercise competing registrations and updates. Chrome opens the policy picker and issues an initial access token in the official admin console. |
| Client scope evaluation | Shared checks compare mapper ownership, available scope summaries, granted and excluded roles, audience filtering, and generated access, ID and UserInfo payloads. Chrome renders the three previews in the admin console. |
| Client and realm disablement | The shared workflow checks suspended clients, lifecycle workflows, session counts, token endpoints, discovery and event history. Chrome checks two applications sharing a sign-in and explicit logout during suspension. |
| Account disablement | The shared workflow checks online and offline access, explicit logout, re-enablement, audit history and workflow suspension. Chrome checks pending authorization codes, silent sign-in and logout during suspension. |
| Browser logout | Chrome checks separate sign-ins, shared clients, form POST, locale changes and expired ID tokens. Shared API checks cover redirect settings, state, error pages and event history. |
| Front-channel logout | Shared checks cover discovery, registration, policy changes, delayed iframe responses and mixed browser and server delivery in a single sign-in. |
| Back-channel logout | The shared browser workflow verifies discovery, dynamic registration, signed callbacks, optional session IDs, offline session deletion and one notification per application for a shared sign-in. |
| Concurrent sign-ins | The shared workflow checks realm and client limits, forced reauthentication, session counts, denial messages, logout events and eviction across multiple applications. Local database checks exercise simultaneous sign-ins. |
| Browser session status | The official JavaScript adapter signs in silently and detects logout in another tab. Chrome checks origin approval, local polling and blocked storage. |
| Remember Me | Chrome verifies cookie lifetimes, restoration in a fresh browser context, account hints, reauthentication, logout, offline access and changes to the realm option. |
| Online client timeouts | The shared checks compare signed token lifetimes, previews and settings validation. Chrome checks idle expiry, silent sign-in and the separate lifetime of a second application. |
| Refresh rotation | Java and TypeScript compare independent login and UMA refresh families, configurable reuse, stale tokens and client session removal. Chrome checks another application on the same sign-in. Two server instances share the rotation history on SQLite, PostgreSQL and MySQL. |
| Offline access | The shared workflow checks realm and client timeouts, active and offline counts, per-user session lists, token introspection, revocation, administrator logout and service account opt-in. Chrome checks browser logout and grant removal. SQLite tests cover restart, rotation and expiration. |
| Application consent | Chrome checks initial approval, incremental scopes, forced review, silent sign-in, denial and refresh after revocation. The shared API workflow covers account grants and administrator revocation. The account console displays and removes access. Node-SAML checks role disclosure before the first signed assertion. |
| Cluster administration | Shared checks cover application and administrator registration, renewal, hostname policies and removal. They request availability and revocation reports and verify administrator roles. A local receiver verifies signed callbacks, node expiry, response handling and per-origin delivery. Local token checks cover client and realm cutoffs. |
| Client certificates and encryption | The shared workflow covers all six certificate endpoints, PKCS12, JKS, BCFKS, PEM and JWKS imports, encrypted ID tokens at login and refresh, signed UserInfo and both forms of encrypted UserInfo. Chrome imports a certificate through the admin console. |
| Fine-grained admin permissions V2 | The [shared contract](../test/admin-v2-contract.mjs) covers scoped views, filtered queries, user and client delegation, group policies, revocation and realm switches. |
| Management permissions | All 14 legacy operations run with the v1 feature enabled. The shared test checks scoped access and revocation. SQLite, PostgreSQL and MySQL checks cover concurrent changes. |
| Client types | With the experimental feature enabled, the shared workflow checks the global catalog, inheritance, client settings, permissions and a change in grant eligibility. |
| Client policies | The official admin client manages local profiles and policies. The shared workflow checks catalog discovery, validation, conditional browser settings, password and service grants, secret regeneration, overlap and early invalidation. SQL checks cover concurrent rotations. Chrome saves and reloads a custom profile next to the ten global profiles. |
| Realm keys | The shared workflow stages and activates an RSA key, checks old and new tokens, retires the old key, imports an RSA certificate and verifies separate PS384 access and ES256 ID tokens. The official console stages a passive key. |
| Authorization Services | Shared checks exercise resource server settings, resources, scopes, policy and permission management, evaluation previews and portable settings. Chrome creates a resource and assigns a scope in the official admin console. |
| User-Managed Access (UMA) | The application checks decisions, scoped grants, signed requesting party tokens, refresh, introspection and permission tickets. A service account manages a resource through the protection API. The owner approves and revokes scopes in the account API and sets rules for users, clients, groups and roles through the protection API. Chrome checks the owner and recipient views. Local tests cover single use, migration, restart, concurrent requests, ownership changes and revocation on refresh. |
| SAML 2.0 | Chrome, Node-SAML and Web Crypto check signed Redirect and POST messages, single-use HTTP-Artifact requests and responses, SOAP resolution, encrypted assertions, audience, request correlation, attributes, session reuse, forced reauthentication, identity-provider-initiated login, multi-application browser logout, signed SOAP logout, legacy back-channel POST and a passive check after logout. The admin client checks service provider metadata and an unsigned response preview. |
| Device authorization | The OpenID client starts a device request, observes pending approval and obtains tokens after Chrome approval on both servers. Local checks cover manual code entry and denial. |
| Token exchange | Tests check user, authorized party, session continuity, audience selection, multiple audiences and ID token responses for a confidential requester. |
| Persistence | A restart test checks file-backed SQLite signing keys and refresh sessions. Separate client workflows use PostgreSQL and MySQL. |
| Browser | Chrome runs the official JavaScript adapter across origins. Console tests create a user and organization, verify profile persistence and membership, and refresh bookmarked pages in both consoles. The browser keeps the page fragment in tab storage while the OAuth callback uses a temporary route identifier. |
| Authentication levels | Java and TypeScript compare discovery, mapped ACR claims, silent sign-in, token refresh and introspection. Chrome covers OTP enrollment, step-up and configuring another authenticator. |
| Conditional sign-in | Java and TypeScript compare browser and direct grant access decisions. Chrome checks an optional scope that requests a second factor. |
| Application-initiated actions | Chrome compares recent sign-in, forced reauthentication, password policy precedence, cancellation and preserved authentication times against Java 26.8.4 and TypeScript with SQLite, PostgreSQL and MySQL. |
| [Separate username and password forms](#separate-username-and-password-forms) | Chromium compares account selection, restart, remembered and session-only sign-in, password replacement, linked identity providers and passkeys with Java 26.8.4. |
| Conditional OTP | Chromium compares enrollment, role and attribute precedence, header matching and trusted proxy handling against Java 26.8.4. |
| Authentication | Chrome checks HOTP and TOTP enrollment, browser challenges, direct grants, credential metadata and follow-up recovery setup against Java 26.8.4 and TypeScript on SQLite, PostgreSQL and MySQL. |
| [Realm client authentication](#realm-client-authentication) | A shared workflow compares five credential presentations under eight configurations. Chrome edits a copy and checks the effect of binding it. |
| Flow management | The shared workflow reaches all 39 operations under `/authentication/`. It checks independent copies, realm and client bindings, nested executions, configuration, required actions, priorities and provider metadata. |
| Realm transfer | The official admin client checks all three conflict modes, the four export flag combinations, nested group lookup, role inheritance and secret masking. A separate check moves configuration between Java and TypeScript in both directions and verifies access after sign-in. |
| User profiles | The shared workflow checks configuration, metadata, validators, attribute permissions and email usernames. Chrome verifies profile completion and registration on both servers. The official account console saves and reloads a custom field on TypeScript. |
| [Account REST API](#account-rest-api) | Java 26.8.4 and TypeScript exercise the default and versioned paths, regular and lightweight user tokens, account audiences, role changes, profile updates and console availability. |
| [Verifiable credential management](#verifiable-credential-management) | Java and TypeScript compare grants, snapshot refresh, permissions, console revocation and offline transfer of issued records. |
| [Account credentials](#account-credentials) | Shared checks cover enabled methods, filtered metadata, owner labels, read-only access, OTP removal and client authentication levels. |
| Self-service account deletion | The same Chromium workflow checks permissions, cancellation, the account console, offline refresh and audit history on Java 26.8.4 and TypeScript with SQLite, PostgreSQL and MySQL. |
| Language preferences | Java and TypeScript share a Chromium workflow for locale selection, user profile metadata, ID tokens, profile events, registration, terms, silent sign-in and logout. |
| Terms and Conditions | The shared Chromium check covers registration, a localized agreement, decline, retry, silent sign-in, session reuse and acceptance by email. |
| Registration | Chrome registers through the login page and the JavaScript adapter on both servers. Both paths check the new profile, email verification state and token refresh. Local cases cover form retries, default membership, registration events and disabling registration. |
| LDAP federation | A disposable LDAP directory supplies users to both servers. The shared workflow verifies component management, connection checks, paged admin searches, on-demand imports, live text and binary attributes, Active Directory and eDirectory GUIDs, account controls, full names, fixed user attributes, missing user validation, group synchronization, recursive Active Directory memberships, direct and inherited realm and client roles, token refresh, browser and direct sign-in, read-only fields, local profile and password changes in `UNSYNCED` mode, removal, first sign-in and unlinking. |
| Account email | A loopback SMTP server receives authenticated test messages from both implementations. Shared checks cover saved settings, password and client secret masking, connection tests, basic and XOAUTH2 authentication and all three administrator email endpoints. Chrome verifies registration, existing-user verification, password recovery and changes of email address. |
| [Password and OTP recovery](#password-and-otp-recovery) | Chromium checks the built-in flow, copied execution settings, device selection, enrollment, password changes and return to the application. |
| [Password rules](#password-hashing-and-denylists) | The shared workflow covers password retention, expiration, administrator resets, browser changes and direct grants. Local tests cover registration, recovery and migration. Supported rules are `hashAlgorithm`, `hashIterations`, `regexPattern`, `passwordBlacklist`, `passwordHistory`, `passwordAge`, `forceExpiredPasswordChange`, `maxAuthAge`, `recoveryCodesWarningThreshold`, `length`, `maxLength`, `upperCase`, `lowerCase`, `digits`, `specialChars`, `notUsername`, `notContainsUsername` and `notEmail`. |
| [Dedicated WebAuthn Passwordless Authenticator](#dedicated-webauthn-passwordless-authenticator) | Java 26.8.4 and TypeScript browser checks compare discoverable and non-discoverable credentials, method order, password and OTP combinations, linked accounts and token method references. |
| WebAuthn | Chrome uses a virtual CTAP2 authenticator for enrollment, passkey-only sign-in, cancellation and confirmation of removal, and a security key as a second factor. The browser moves the passkey before and after the password and verifies that a password reset preserves the order. The TypeScript workflow restarts the server between enrollment and sign-in. |
| Lifecycle workflows | All nine workflow operations run against both servers. Chrome creates a YAML definition in the admin console. Competing workers share a database on SQLite, PostgreSQL and MySQL. |
| Organizations | The shared workflows exercise all 49 organization operations. They check domain uniqueness, memberships, nested groups, realm and client role mappings, access and ID token claims, and managed user deletion. Chrome verifies organization selection and token refresh. |
| Organization invitations | The admin client checks both invitation forms, recipient filters, paging, resend and cancellation. Chrome checks acceptance, registration with both email verification settings, code redemption, signed organization claims and account ownership on removal. The admin console sends, resends and cancels invitations. |
| Identity provider administration | Shared checks cover OIDC and SAML discovery by URL and file, certificate upload, SAML export, key refresh, realm key cache clearing, mapper catalogs, settings, masked secrets, mapper changes, organization links, membership restrictions and group lookup. The admin console links an OpenID Connect provider and opens the mapper editor. Local tests check role separation, realm import, isolation and cleanup. |
| Server-initiated provider logout | The admin client, account API and OpenID Connect endpoints close selected sessions through two realms. Tests check independent sign-ins, offline grants, event history and callback counts. |
| Upstream browser logout | Chrome verifies a complete round trip through two realms, confirmation prompts, server-side delivery and logout of both connected applications. |
| Inbound broker logout | Two realms exchange signed logout notifications. Chrome verifies application callbacks, isolation of local sessions, selective and subject-wide offline revocation, and downstream delivery errors. |
| External sign-in | Chrome signs in through a second realm and an independent Java Keycloak issuer. It checks provider selection, repeat sign-in, a matching local email, explicit link and unlink, profile mapping, domain-based enrollment and signed application claims. |
| Federated identities | The admin client lists linked and available providers, adds and removes subject links, and checks cleanup on provider deletion. The account console displays, removes and restores links. |
| Localization | The seven Admin REST operations cover listing, bulk import, default locale fallback, text updates and removal. Chrome checks an overridden sign-in label. |
| Event history | Six Admin REST operations cover event settings, history filters and clearing. The shared workflow checks login, refresh, logout, administrative writes and omission of credentials. Local checks exercise expiration and restart persistence. |
| Access control | Local tests check realm boundaries, read-only permissions, omitted client scope, secret rotation, token revocation and concurrent refresh. |

The Java comparison checks specific workflows. Each operation can have additional representations, query parameters, errors and authorization rules. Use the operation report to choose further test cases.

## Local checks

`npm test` builds the project and runs the Node.js suite. Run `npm run test:package` to pack the project, install production dependencies in a temporary folder, and verify the CLI and library. The browser checks use Chrome from `CHROME_PATH` or `/usr/bin/google-chrome`. Run `npm run consoles` once before `npm run test:consoles`.

Run `npm run test:passkeys` with a recent Chrome build for the WebAuthn workflow. Add `-- --consoles` for the account console credential list and deletion cancellation. The test uses a temporary SQLite database by default.

Run `npm run test:saml` for service provider interoperability. The test registers a temporary service provider with its own RSA certificate, reads the realm metadata and verifies the returned XML with Node-SAML. A restart test also checks the realm certificate and OpenID Connect public key.

Run `npm run test:saml-broker` for upstream identity provider interoperability. Chromium signs in through two independent servers and exchanges an OpenID Connect code at the destination. Both issuers exercise all four POST and Redirect request and response combinations. Add `-- --signatures --encrypted` to check the RSA signature profiles together with encrypted assertions. With the reference variables set, add `-- --java-broker` to run both the issuer and destination on Java and compare the same role and group assignments. Use `-- --link` or `-- --link --java-broker` to compare local account confirmation and the following broker sign-in.

Run `npm run test:saml-broker -- --metadata-keys --encrypted --signatures --artifact` to read certificates from both descriptors. The local run uses two realms on one server, including with the SQL test settings. With the reference variables set, Java issues the assertions. Add `--typescript-issuer` to use Java as the broker.

Run `npm run test:broker-post` to compare authenticator enrollment, repeat verification, flow removal, conditional OTP and role-based denial in Chromium. This workflow uses a virtual WebAuthn authenticator and waits for new one-time codes between visits. Add `-- --methods` to check credential reordering, switching in local and external sign-in and choosing a second authenticator app.

Run `npm run test:broker-review` to exercise realm profile validation, a rejected submission, edited email verification, returning sign-in and a copied first broker login flow. This Chromium workflow runs against either Java or TypeScript. The TypeScript run supports the SQL test settings. Add `-- --claims` to compare ID token filters and email verification across first sign-in, `IMPORT` and `FORCE` sync.

Run `npm run test:broker` to exercise two realms. Add `-- --templates` to verify all three username targets, case preservation, sync modes, explicit linking and local account matching. Use `-- --access` to compare direct roles and nested group membership before and after an upstream profile and role change. Use `-- --external` for separate servers or `-- --consoles` for the account console. With the Java reference variables set, the external run uses Java as the issuer and TypeScript as the destination. The automated Java check includes both arrangements.

Run `npm run test:email` for the browser and inbox checks. Use `npm run test:email -- --consoles` to start the email change in the account console. Local tests cover the embedded sender, failed delivery, one-time use, expiry, address and credential changes, resend delays and recovery with TOTP.

The console installer downloads the account UI, admin UI, theme translations and React vendor resources from Maven Central. Each archive is checked against the SHA-256 digest of its Keycloak 26.8.4 release artifact. The server reads static files directly from the archives. The runtime is Node.js.

## Compare with Java

For an automated run, set `KEYCLOAK_HOME` to a dedicated unpacked Keycloak 26.8.4 distribution on Linux with Java 21 and Chrome. Run `npm run test:java`. It starts Keycloak on loopback with an in-memory database with client types and legacy management permissions enabled, runs the API comparison, two-way realm transfer, browser, SAML, WebAuthn, email and external sign-in workflows, then stops the reference server.

For a running reference, start an isolated Keycloak 26.8.4 development server on loopback. Set `REFERENCE_URL`, `REFERENCE_USER` and `REFERENCE_PASSWORD` for its master realm administrator. Use an issuer on `localhost` for the WebAuthn check. These tests create randomly named realms and remove them in cleanup.

```sh
npm run test:reference
npm run test:parity
npm run test:transfer
npm run test:browser
npm run test:par
npm run test:jar
npm run test:jarm
npm run test:implicit
npm run test:client-jwt
npm run test:dpop
npm run test:lightweight
npm run test:pairwise
npm run test:profile
npm run test:saml
npm run test:saml-frontchannel
npm run test:saml-backchannel
npm run test:saml-incoming
npm run test:saml-broker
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
npm run test:provider-backchannel
npm run test:provider-backchannel -- --external
npm run test:upstream-logout
npm run test:upstream-logout -- --external
npm run test:broker-logout
npm run test:broker-logout -- --external
npm run test:broker-review
npm run test:broker-post
npm run test:broker-post -- --methods
npm run test:broker -- --external
npm run test:broker -- --templates
npm run test:broker -- --external --templates
npm run test:broker -- --access
npm run test:broker -- --external --access
npm run test:broker -- --notes
npm run test:broker -- --external --templates --access --notes
```

For the full comparison, enable `--features=client-types,admin-fine-grained-authz:v1` on the Java server, use a `localhost` origin and run `npm run test:parity -- --client-types --management-permissions --passkeys`. The base run executes [72 shared workflows](../test/suites.mjs). The three flags add the client types API, management permissions and the Chrome passkey workflow. The script compares successful HTTP statuses by method and path template and writes the operation inventory to `coverage/admin-operations.tsv`. The assertions in the workflows check selected bodies, claims and state changes. The baseline document contains 417 operations. The full run exercised 416 of them, including all 31 resource server operations, all 23 client template operations and all seven scope evaluation operations. All observed success status sets matched Java. User impersonation remains outside the comparison. Set `KEYCLOAK_OPENAPI` to a local copy of the versioned OpenAPI JSON for offline runs.

Clear the three reference variables to run the browser adapter against an ephemeral TypeScript server. The parity command then produces a local report.

## SQL checks

Set `TEST_DB_TYPE` to `postgres` or `mysql` and `TEST_DB_URL` to a dedicated test database URL whose database name ends with `_test`. Set `TEST_ADMIN_PASSWORD` to a stable test password for repeat runs. Run `npm run test:db`. The script initializes schema migrations and a local test administrator, runs the shared contracts, and closes the server. Run `npm run test:passkeys`, `npm run test:saml` and `npm run test:email` with the same variables to exercise credential persistence, SAML sessions and email actions on that database.

## Behavior and limits

The built-in flows cover browser, direct grant, registration and first broker login. Browser sign-in and direct grants support username and password or an X.509 certificate as the primary identity. Nested steps control cookie sign-in and additional factors. Registration bindings retain profile creation and password validation. Required action settings control availability, defaults and priority. Application-initiated credential actions can reuse a [recent sign-in](#recent-authentication) within the configured age and assurance limits.

WebAuthn testing uses Chrome and a virtual authenticator. Physical devices, platform synchronization, attestation trust policies and additional browsers need separate validation.

Email actions use single-use, server-stored tickets. Opening a link displays a form and submitting the form confirms the action. A matching browser session can resume the original sign-in. Opening the message on another device completes the account change there and requires a fresh login. Verification resends and repeat recovery requests have a 60-second cooldown. Administrator requests use the [account update flow](#administrator-requested-account-updates).

### Language selection and fallback

The [realm setup](../GUIDE.md#let-users-choose-a-language) controls the languages available for sign-in. With internationalization enabled, the server uses the first supported language from these sources, in order.

1. The explicit choice on the current form, carried by `kc_locale`.
2. The signed-in user’s `locale` attribute, once the account is known.
3. The application’s ordered `ui_locales` list.
4. The realm’s `KEYCLOAK_LOCALE` session cookie.
5. The browser’s `Accept-Language` preferences, ordered by quality.
6. The realm default, with English as the final fallback.

For a normal OpenID Connect authorization request, use `ui_locales` for the application hint. The registration endpoint also accepts a supported `kc_locale` as an explicit selection. The sign-in menu uses the current browser-bound form and issues a new form after a language change. Switching language during logout updates the browser preference and preserves the account preference.

**Update User Locale** has alias `update_user_locale`, priority 1000 and runs automatically when enabled. New and upgraded realms enable it by default. It stores explicit choices after authentication and records `UPDATE_PROFILE` with `updated_locale` and, when present, `previous_locale`. The profile scope can expose the saved value in an ID token. With internationalization enabled, account and administrator profile APIs expose `locale` as an optional single-value field. A read-only directory account can retain its language choice in the browser.

The server uses the most specific available message. For example, with `de-AT` selected and `fr` as the realm default, the lookup order is `de-AT`, `de`, `fr`, then `en`. At each level a realm override wins over a bundled label. The admin localization API exposes the requested locale, with an option to include the realm default. The login pages retain their own HTML and styles. The bundled translations cover labels wired to Keycloak message keys.

Run `npm run test:locale` for the [Chromium workflow](../scripts/locale.mjs). Set `KC_CONSOLE_DIR` to the installed console directory to exercise bundled messages too. For Java, point `KEYCLOAK_HOME` at a dedicated 26.8.4 distribution and run `npm run test:java -- --locale`. The [integration tests](../test/locale.test.mjs) cover language negotiation, realm upgrades, settings changes, profile edits, email actions and switching during two-factor authentication.

### Account REST API

The default `/realms/{realm}/account/` and versioned `/realms/{realm}/account/v1alpha1/` URLs share the same operations. Send `Accept: application/json` with the signed-in user's bearer token. The HTML console uses the default URL. To get just the user's profile values, request `GET /realms/{realm}/account/v1alpha1/?userProfileMetadata=false`. The default response also includes field permissions, validators and groups.

**Upgrade behavior.** Account REST requests require an enabled `account` client and a user token whose audience includes `account`. For tokens that omit the audience or account roles, the server applies the issuing client's introspection mappers. This supports lightweight tokens. An explicit restriction on a token exchange continues to apply. The operation also checks current role grants.

| Status | What to check |
| --- | --- |
| 401 | Use a user sign-in and check the account audience. A service account receives this status even with the `manage-account` role. |
| 403 | Check the operation's roles on the `account` client and the scopes granted to the caller. |
| 404 | Check that account management is enabled and that the requested version is `v1alpha1`. |

Run `npm run test:account-api` for the [shared workflow](../test/account-api-contract.mjs). Add `-- --console` to exercise the installed console alongside REST requests. With `KEYCLOAK_HOME` pointing to a dedicated Java 26.8.4 installation, run `npm run test:java -- --account-api --console`.

### Account credentials

Use the signed-in user's access token with `/realms/{realm}/account/credentials`. Send `Accept: application/json` and request the appropriate role on the `account` client.

| Request relative to the collection | Account role | Result |
| --- | --- | --- |
| `GET` | `view-profile` or `manage-account` | Lists enabled methods and the user's public credential metadata. |
| `GET ?type=otp&user-credentials=false` | `view-profile` or `manage-account` | Returns the OTP provider description alone. |
| `PUT /{credentialId}/label` | `manage-account` | Accepts a JSON string such as `"Office phone"` with `Content-Type: application/json`. A JSON `null` clears the label. Success returns 204. |
| `DELETE /{credentialId}` | `manage-account` | The legacy endpoint removes an eligible local credential and returns 204. |

**Upgrade behavior.** The list now follows enabled executions across all realm flows, including the state of parent executions. A fresh realm advertises password and OTP. Enabling additional methods adds them to the list. An existing credential stays visible when its setup action is disabled. For passwordless users the password entry offers `createAction` when password setup is enabled. Applications can use `user-credentials=false` to discover provider capabilities independently of enrollment.

For interactive removal, start authorization with `kc_action=delete_credential:{credentialId}` so the user can confirm. The legacy REST operation checks the access token's `acr` against the client's browser flow override or the realm browser flow. For removal, configured authentication levels also apply in disabled branches. The server preserves the account's last passwordless key when that key is the only local or directory sign-in method. A successful removal records `REMOVE_CREDENTIAL` and, for an authenticator app, `REMOVE_TOTP` when those events are enabled.

Run `npm run test:account-credentials` for the [API comparison](../test/account-credentials-contract.mjs) and `npm run test:otp` for [browser enrollment and removal](../scripts/otp.mjs). With a dedicated Java 26.8.4 distribution in `KEYCLOAK_HOME`, use `npm run test:java -- --account-credentials` and `npm run test:java -- --otp`.

### Verifiable credential management

Enable the preview with `KC_FEATURES=oid4vc-vci` or `features: ['oid4vc-vci']` and set `verifiableCredentialsEnabled: true` on the realm. Both feature settings also accept `oid4vc-vci:v1`. Enable the same feature during offline imports. New realms include the `oid4vc_natural_person_jwt` and `oid4vc_natural_person_sd` credential scopes and two account roles. Custom scopes use protocol `oid4vc`. The attribute `vc.credential_configuration_id` defaults to the scope name.

An administrator with permission to manage a user can grant a credential by posting `{"credentialScopeName":"oid4vc_natural_person_jwt"}` to `/admin/realms/{realm}/users/{userId}/vc/credentials`. A successful grant returns HTTP 200 and the record. A second grant for the same user and scope returns 409. Read access uses the user's administration view permission.

| Under `/admin/realms/{realm}/users/{userId}/vc` | Result |
| --- | --- |
| `GET /credentials` | Grants, revision IDs, timestamps and attribute snapshots |
| `PUT /credentials/{credentialScopeName}` | Refresh the snapshot and replace the revision ID |
| `DELETE /credentials/{credentialScopeName}` | Remove the grant and its issued records |
| `GET /issued-credentials` | Issued records including the wallet client ID |
| `DELETE /issued-credentials/{id}` | Remove one issued record and retain the grant |

**Data retention.** A grant stores a copy of administrator-readable profile attributes, or the explicit `userAttributes` map supplied by the administrator. Profile changes leave the snapshot intact until a refresh. Restrict administrative user access and protect offline exports as personal data. Account responses expose the grant name, configuration ID, revision and timestamps. Offline transfer preserves the original snapshots and resolves wallet client IDs in the destination realm.

The account console lets a signed-in user review and revoke grants. Under `/realms/{realm}/account/`, use `GET verifiable-credentials` or `GET issued-verifiable-credentials` and append a scope name or issued ID for `DELETE`. End each `v1alpha1/` path with the collection name, omitting the trailing slash. The `view-verifiable-credentials` role grants read access. The `manage-verifiable-credentials` and `manage-account` roles grant both read and revoke access.

This feature covers grant administration, self-service revocation and transfer of existing issuance records. Wallet issuance, offers and issuer discovery are separate compatibility work. Revocation here deletes the server record. A verifier of an already downloaded document needs its own status policy.

Run `npm run test:verifiable-credentials -- --console` for the [shared API checks](../test/verifiable-credentials-contract.mjs) and the [Chromium workflow](../scripts/verifiable-credentials.mjs). With a dedicated Java 26.8.4 installation in `KEYCLOAK_HOME`, run `npm run test:java -- --verifiable-credentials --console` and `npm run test:realm-files-java -- --verifiable-credentials` for the [realm file round trip](../test/verifiable-credentials-migration.mjs).

### Self-service account deletion

The [setup guide](../SIGN-IN.md#let-users-delete-their-own-accounts) explains how to offer deletion as a choice. New realms and upgrades register `delete_account` with priority 60. The action starts disabled and the upgrade preserves existing settings.

| How the user arrives | What happens |
| --- | --- |
| The account console opens **Personal info** | An enabled action and either the `account` client’s `manage-account` or `delete-account` role make the control visible. The server requires `delete-account` to proceed. Direct, group and composite grants count. |
| An application requests `kc_action=delete_account` | Fresh authentication opens a confirmation page. Cancel returns an authorization code and `kc_action_status=cancelled`. |
| An administrator assigns the required action to a user | Sign-in pauses for confirmation. The user can leave the page to keep the account. An administrator can clear the assignment to resume ordinary sign-in. |
| The user confirms | The server rechecks the current identity, credential, action and role. It removes the local account, ends sessions, clears browser cookies and displays a success page. The flow ends there. |

Two details are stricter on TypeScript. Java compares authentication times in whole seconds and can reuse a sign-in from the same second. TypeScript always requests fresh authentication for this action. The TypeScript form also requires an explicit `confirm=true` submission. Each form works once in the browser that opened it.

The realm’s event policy controls retention of `DELETE_ACCOUNT` events, including the user ID, client ID and username. Deletion clears account-bound authorization codes, mail links and pending sign-in forms. An external directory retains its entry. A subsequent LDAP import creates a new local account with fresh local role assignments. Use the realm message `deleteAccountDirectoryNotice` to customize that notice.

Run `npm run test:delete-account` for the [Chromium workflow](../scripts/delete-account.mjs). Set `KC_CONSOLE_DIR` to the installed console directory to include the account console. With `KEYCLOAK_HOME` pointing at a dedicated Keycloak 26.8.4 installation, run `npm run test:java -- --delete-account` for the same flow on Java. The [integration tests](../test/delete-account.test.mjs) cover upgrades, localization, stale confirmations and concurrent requests. The [LDAP check](../test/ldap-integration.mjs) verifies reimport with a disposable directory.

### Terms and Conditions

The [setup guide](../SIGN-IN.md#ask-users-to-accept-terms) describes two independent settings. New realms and upgraded built-in flows start with both disabled. Existing custom flows keep their configured steps.

| Realm configuration | Experience |
| --- | --- |
| Registration step required | The user must check the agreement before the server creates an account or sends a verification email. |
| Required action enabled and assigned | The user reviews the agreement before completing sign-in. An administrator can assign the action again after revising the terms. |
| Registration step required and action enabled | Checking the box records acceptance and completes any matching assignment at registration. |

The required action has alias `TERMS_AND_CONDITIONS` and default priority 20. Acceptance stores the current Unix time in seconds as a string in the user attribute `terms_and_conditions`. Administrators can view it through a managed profile field with administrator view permissions or the realm’s unmanaged attribute policy. Account profile updates preserve this value. Declining clears the recorded time and keeps an assigned action pending. OpenID Connect returns `access_denied` with `error_description=termsAndConditionsDeclined`. A silent request that needs a decision returns `interaction_required` for an existing session.

Realm messages control the heading (`termsTitle`), agreement (`termsText`), checkbox (`acceptTerms`), validation message (`termsAcceptanceRequired`) and buttons (`doAccept`, `doDecline`). The TypeScript server supports paragraphs, lists, emphasis, headings, code, quotations and links in the agreement. Each form is tied to the displayed language and content. When the text changes during review, the user starts again with the latest version. To request renewed acceptance from previous signers, assign the action again.

Run `npm run test:terms` for the [Chromium and SMTP workflow](../scripts/terms.mjs). With `KEYCLOAK_HOME` pointing at a dedicated Keycloak 26.8.4 installation, run `npm run test:java -- --terms` for the same workflow on Java. The [integration tests](../test/terms.test.mjs) cover upgrades, realm transfers, account edits, email verification and pending decisions.

### Administrator-requested account updates

The [setup example](../SIGN-IN.md#send-account-setup-steps-in-one-email) uses `PUT /admin/realms/{realm}/users/{user-id}/execute-actions-email`. Supply a nonempty list of enabled actions. The recipient confirms the request before the first change. The server runs each requested step once and follows the realm’s required action priorities.

| Action | Result |
| --- | --- |
| `TERMS_AND_CONDITIONS` | Shows the [realm’s agreement](#terms-and-conditions) and records acceptance. Declining ends the sequence. |
| `VERIFY_EMAIL` | Confirms the address that received the request. |
| `UPDATE_PROFILE` | Opens the realm’s profile form. The recipient address stays fixed during this step. |
| `VERIFY_PROFILE` | Opens the profile form when existing values need attention. A valid profile satisfies this step immediately. |
| `UPDATE_PASSWORD` | Applies the current password policy, clears login failures and ends existing sessions. |
| `CONFIGURE_TOTP` | Enrolls a time-based or counter-based authenticator using the current realm settings. |
| `CONFIGURE_RECOVERY_AUTHN_CODES` | Generates a replacement set of recovery codes and asks the user to confirm storage. |
| `webauthn-register` | Registers a security key. |
| `webauthn-register-passwordless` | Registers a passkey. |
| `UPDATE_EMAIL` | Uses the realm’s email change policy. With verification enabled, the new mailbox confirms the change before the remaining steps resume. Enable this action in the realm first. |

**Upgrade behavior.** Administrator password requests preserve the existing email verification status. Include `VERIFY_EMAIL` when the request should also verify the address. Completing an administrator request leaves application sign-in to the user. Credential deletion and identity provider linking use their separate interactive flows.

The TypeScript server consumes the current form and saves the next one in a single transaction. Each form is tied to the browser and the current account credentials. The sequence expires at the earlier of the original deadline and ten minutes after confirmation. A change-of-address confirmation also respects the user-generated link lifetime. Only a validated client return URL appears on completion.

Run `npm run test:execute-actions` for the [Chrome and SMTP comparison](../scripts/execute-actions.mjs). Set `KEYCLOAK_HOME` to a dedicated Java 26.8.4 distribution and run `npm run test:java -- --execute-actions` for the reference workflow. The [integration tests](../test/execute-actions.test.mjs) cover expiry, retries, policy changes and concurrent enrollment. The [two-server check](../test/execute-actions-contract.mjs) runs on SQLite and also runs with the Chrome workflow when `TEST_DB_TYPE` and `TEST_DB_URL` select a dedicated PostgreSQL or MySQL database ending in `_test`.

### SMTP authentication and transport

The server supports unauthenticated delivery, basic authentication and OAuth 2.0 with XOAUTH2. See the [mail setup guide](../SIGN-IN.md#email-verification-and-password-recovery) for realm and startup settings. Run `npm run test:smtp-oauth` locally or set the [reference variables](#compare-with-java) for a loopback Java instance. The [shared workflow](../test/smtp-oauth-contract.mjs) verifies the client credentials form, masked settings, a null reverse path, two connection tests, an account verification message and one fresh token after relay rejection. Both servers delivered four messages with two token requests and five SMTP authentication attempts.

The TypeScript server restricts token requests to approved origins, accepts a direct response up to 256 KiB within five seconds and requires TLS for remote XOAUTH2 relays. Concurrent sends with matching settings share an in-flight request. Each server keeps up to 128 realm entries in memory and reuses tokens until their declared expiry or 24 hours, whichever comes first. Token lifetime defaults to 60 seconds when the response omits `expires_in`. The server retries authentication once with a fresh token. A failure during message submission ends that delivery attempt.

The [transport tests](../test/smtp-oauth.test.mjs) use local certificates to verify implicit TLS, STARTTLS, CA trust and the CLI configuration. `connectionTimeout`, `timeout` and `writeTimeout` use milliseconds and default to 10,000. Nodemailer uses the smaller read and write timeout for socket inactivity. Production relay interoperability, localized mail themes and the full range of internationalized address handling remain separate validation areas.

### Organization selection and invitations

The browser asks users to select an organization after authenticating. Java 26.8.4 showed the selection after the email step in the shared test. Both returned the selected alias in the ID token and preserved it through refresh. Direct grants with several memberships can request a specific alias or the wildcard.

Invitations use single-use links backed by a digest in the database. Managing invitations, including listing recipients, requires `manage-organizations` or administrative access. Registration checks the recipient, client, registered return URL and organization again before creating the membership. A failed email delivery rolls back the invitation change.

An invitation for an existing user returns to the registered destination after confirmation and leaves sign-in to the application. For new registrations, the shared code redemption check uses a confidential client. For public clients and clients requiring PKCE, this implementation establishes browser SSO and returns to the registered destination. The application then starts its normal authorization request with PKCE to obtain a code. Chrome verifies this flow with a public client on SQLite, PostgreSQL and MySQL.

### Realm groups

The [shared group tests](../test/group-tree-contract.mjs) exercise realm groups through the admin client, Admin REST API and account API. A request for `/groups` starts at the realm root. Use `search` for a case-insensitive name match with optional `*` wildcards, `exact=true` for a case-sensitive name, or `q=region:Central area:"North America"` to require both attribute values. Attribute names and values are case-sensitive. Child lists use prefix matching and return ten full records by default.

Search results include the matching branches. Each `subGroupCount` counts all direct children. Use `subGroupsCount=false` to omit counts or `populateHierarchy=false` to list only the matches. The realm count includes descendants by default. Use `top=true` to count root groups. A name search counts matches across the realm.

Brief membership records include the name, ID, path, empty child list and any description or parent ID. Full records include attributes and direct role mappings. A user with `view-profile` can read their organization memberships when organizations are enabled. Reading their realm groups requires `view-groups` or `manage-account`. Organization groups have a separate namespace.

The [delegated administration tests](../test/management-contract.mjs) check group access flags and require management permission on the moved group and its destination. The TypeScript server reserves moves that would grant inherited administrative roles for realm administrators. The [storage tests](../test/group-tree.test.mjs) cover conflicting changes, SQLite restart, export and import. Concurrent opposite moves leave a single root and one child.

Run `npm run test:group-tree` for the API and delegated permission checks. Run `npm run test:group-console` with the official console assets and Chrome to search for a nested group, check its breadcrumbs and create a child. With `KEYCLOAK_HOME` set to a disposable Java 26.8.4 distribution, use `npm run test:java -- --group-tree` and `npm run test:java -- --group-tree --console` for the reference checks.

### Offline realm files

The [CLI examples](../GUIDE.md#move-realms-and-users-offline) connect directly to the database and leave the HTTP listener closed. The offline commands default to `data/export`. Startup import reads `data/import` and skips existing realms. For embedded startup pass `importRealm: { dir: 'data/import' }` to `createKeycloakServer`. You can select one file with `importRealm: { file: 'data/seed.json' }`.

A directory uses `<name>-realm.json` and optional `<name>-users-<number>.json` files. Each user file contains `realm` and `users`. The importer checks file names and realm membership, processes the master realm first and reads numbered pages in numeric order. The selected realms share one transaction. A failure on a later page restores the previous contents. The directory exporter stages output in the destination, writes files with mode `0600` on POSIX systems and retires older numbered pages when re-exporting the same realm. Keep a separate backup of each version you want to retain.

Offline files include local user IDs, direct role mappings, group paths, service accounts, provider links, ordinary client-scope approvals, organization domains, nested organization groups and memberships. Workflow configuration includes triggers, step order and delays. Workflow schedules start afresh. Realm signing keys are generated at the destination. Refresh issuer metadata and signing keys in applications, then have users sign in again. Sessions, offline grants, event history, pending workflow executions and value-specific consents stay local to the source deployment.

The credential reader supports cleartext seed passwords, Argon2id 1.3 and PBKDF2 passwords and history, HOTP, TOTP, WebAuthn and recovery codes. Offline files contain password hashes, private OTP keys and hashes of unused recovery codes. Use `--users skip` with a directory for a configuration transfer and synchronize external directory users separately. The administrative partial export below masks credentials.

WebAuthn transfers keep the original user ID, credential ID, public key, authenticator identifier, attestation format, transports and signature counter. The private key stays with the authenticator. Keep the same relying party (RP) ID across deployments. The exporter fills an empty `webAuthnPolicyRpId` or `webAuthnPolicyPasswordlessRpId` from registered keys. Each policy needs a single matching RP ID. For a Java export with an empty policy, set `KC_HOSTNAME` to the original HTTPS origin or supply the original RP ID in that policy. Embedded imports accept the origin through `hostname`. The next successful sign-in refreshes the device type and backup status.

Recovery codes retain their numbering and the count of unused codes. Users with older sets bound to a TypeScript credential ID can keep using them locally. Ask these users to [generate a replacement set](../SIGN-IN.md#give-users-a-backup-sign-in-method) before exporting users. The exporter stops before publishing files if an older set still needs replacement.

Run `npm run test:passkeys -- --migrate` with Chrome for a local sign-in after restore. With the Java distribution below, run `npm run test:realm-files-java -- --passkeys` to verify both WebAuthn methods on each server and compare counters. Use `npm run test:realm-files-java -- --recovery-codes` to verify a partially used set, rotate it in Java and use the next code in TypeScript.

Run `npm run test:realm-files` for [local checks](../test/realm-files.test.mjs). With `KEYCLOAK_HOME` pointing to a dedicated 26.8.4 distribution, run `npm run test:realm-files-java` for a [round trip through Java's offline tools](../scripts/realm-files.mjs). The [SQL check](../scripts/realm-files-sql.mjs) uses `npm run test:realm-files-sql` with a dedicated `_test` database and the test administrator settings.

### Realm transfer

The [bidirectional check](../scripts/transfer.mjs) uses two independent servers. Each source exports a realm and the other server creates it from the returned JSON. The test checks a profile field, a translation, default and nested groups, a client scope and its role mapping, a provider mapper, browser and direct grant flow assignments and inherited role claims for a newly created user. Run `npm run test:transfer` with the reference variables above. The [local tests](../test/transfer.test.mjs) cover transaction rollback, delegated access, remapping custom authentication flows and restoring Authorization Services resources.

Partial exports always include realm settings, client scopes, identity providers, authentication settings and localization texts. The `exportGroupsAndRoles` flag adds group trees, default groups and realm roles. The `exportClients` flag adds clients and their scope mappings. Select both flags for client role definitions. The server checks `manage-realm` plus group listing and client viewing permissions for the requested sections. The separate group lookup accepts an optional leading slash in the path and requires user viewing or management access.

Partial import processes clients, realm and client roles, groups with nested children, users, identity providers and their mappers. Other configuration sections belong to realm creation. The default conflict policy is `FAIL`. The result counts top-level groups. Keycloak 26.8.4 reports an overwritten role in both the added and overwritten totals, and reports the owning client ID for client roles. Invalid references or conflicting names roll back the request. TypeScript returns a client error for invalid group and composite references where Java can return a server error.

Use realm creation to restore selected configuration into a fresh destination. The implementation resolves mappings by name and group path, uses local built-in flows, restores supported custom flows by alias and generates fresh signing material. Reconfigure custom key providers, private credentials and deployment-specific endpoints on the destination. Partial exports omit users, sessions and event records. A separate database backup remains the recovery mechanism for those records. HTTP imports use the server's 1 MiB JSON request limit. Use [offline realm files](#offline-realm-files) for larger transfers. Additional component providers, external user stores and custom authenticators remain compatibility work.

### User profiles

The [shared profile workflow](../test/profile-contract.mjs) uses the official client to read and update realm configuration, inspect metadata and list unmanaged attributes. Realm administrators can change the profile. The `query-users`, `view-users`, `manage-users` and `view-realm` roles grant read access. The account API applies the user's field permissions. A selector limits a field to particular client scopes, and a required rule can depend on roles and scopes.

An administrator can patch individual properties. Sending an explicit `attributes` map replaces editable profile data, so include the current email, first name, last name and all custom values to keep. Internal fields and read-only values stay under server control. With email usernames enabled, an administrative email change also updates the username.

**Account updates.** Send a complete editable profile to `POST /realms/{realm}/account/` or `POST /realms/{realm}/account/v1alpha1/`. A successful edit returns 204. A validation error returns 400 with an `errors` array. Each entry contains a field name, a message key and the display name followed by any validator parameters. The account API serializes bounds as strings and uses JSON `null` for an open end. A single error also appears at the top level. A duplicate username or email returns 409 with the same structure.

**Email updates.** In a realm with editable email addresses, `verifyEmail` requires verification at sign-in. A direct profile edit resets `emailVerified` when the address changes. Enable the `UPDATE_EMAIL` required action to make email read-only on the profile endpoint and offer the dedicated [email update flow](../SIGN-IN.md#email-verification-and-password-recovery). Realms that use the email address as the username keep that field under server control.

**Event privacy.** Enabling storage of `UPDATE_PROFILE` events records the previous and updated values of changed account-visible fields, including names, email and custom attributes. Grant event history access to trusted administrators and choose a retention period appropriate for that data. The event uses client ID `account`, carries the user's session ID and sets `context` to `ACCOUNT`. Fields use `previous_` and `updated_` prefixes. Multiple values are joined with `::`. An unchanged submission records just the context. Reordering an existing list preserves its stored order. The edit and the event commit in one transaction.

Run `npm run test:account-api` for the [account profile workflow](../test/account-profile-contract.mjs). The [SQLite tests](../test/account-profile.test.mjs) also cover concurrent edits, event selection and rollback if event storage fails.

**Profile dates.** For calendar dates stored as `YYYY-MM-DD`, use `"validations": { "iso-date": {} }` and `"annotations": { "inputType": "html5-date" }`. The browser shows a date picker. When upgrading a TypeScript realm that used `local-date` for ISO values, switch those fields to `iso-date` to preserve the existing values. The `local-date` validator now follows the short date format for the user’s supported language or the realm default. The shared tests cover English `2/29/24` and German `29.02.2024`. Regional parsing uses the runtime’s internationalization data, Gregorian calendar days and the complete input string. Locale data, historical calendars and date parsing can vary between Java and Node.

**Empty values.** Use `not-empty` to require at least one entry in a list. A submitted list containing an empty string has one entry. Use `not-blank` to require a populated list with text in every entry.

The built-in validators also cover length, email, integer and decimal ranges, patterns, option lists, value counts, URIs and selected username and person-name rules. Patterns use RE2JS syntax. Java-specific expressions and additional validator providers remain compatibility work. Browser forms render text, number, email, date, textarea, selection and multi-value fields. The [browser check](../scripts/profile.mjs) completes an interactive login and exchanges the code before trying a password grant again.

The SQLite migration test starts with pre-profile tables, checks that administrators retain access to custom fields, and verifies realm isolation and persistence after restart. The migration selects `ADMIN_EDIT` for existing realms. New realms default to declared attributes. `ADMIN_VIEW` gives administrators read access to unmanaged values and `ENABLED` gives both administrators and users edit access.

### Dynamic client registration

The discovery document advertises `/realms/{realm}/clients-registrations/openid-connect`. Its sibling endpoints are `default` for Keycloak JSON and `saml2-entity-descriptor` for SAML metadata. The admin description converter also accepts these formats. Callback URLs use absolute HTTP or HTTPS addresses with a host and an exact path. Java accepted a relative callback during comparison. This server checks callback syntax during registration.

Registration requires an initial access token or a realm access token with client creation privileges. Management uses a per-client registration token or client management privileges. An initial access token with expiration zero remains valid until its allowance runs out or an administrator revokes it. Successful registration consumes one use. A failed request rolls back the client and the count together. The realm signs both registration token types with HS512. Server records hold their digests, and a stable issuer URL preserves the association after restart.

The components API stores registration policies under `org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy`. Authenticated policies control consent, initial enablement, full role scope, the client limit, mapper types, scopes, browser origins and trusted hosts. Set `webOrigins` on an initial access token to authorize browser origins for that token and its subsequent management tokens. The server checks the origin on the authenticated request after preflight. The realm preserves anonymous policy settings for transfer. The server requires authorization for each registration. Supported OpenID Connect authentication methods are `none`, `client_secret_basic` and `client_secret_post`. Use inline public keys for response encryption.

#### Trusted hosts

The [registration example](../CLIENTS.md#limit-registration-to-trusted-hosts) uses separate lists for deployment servers and application URLs. Each `trusted-hosts` component enables both checks by default.

| Setting | When the server checks it |
| --- | --- |
| `host-sending-registration-request-must-match` | Create, view, update and delete. The source is the direct connection peer. A reverse proxy appears as that peer. |
| `client-uris-must-match` | Create and update. Each submitted URL must match an exact host or a wildcard domain. The check uses the URL’s hostname directly, independently of DNS. |

The server accepts literal IPv4 and IPv6 addresses and uses the system resolver for configured DNS names. A wildcard such as `*.apps.example.org` covers `apps.example.org` and complete subdomains. For source matching, a reverse lookup must resolve forward to the peer address. Registration treats loopback as `localhost`. DNS results last for one request. A five-second lookup budget bounds the time a client write spends waiting for DNS. A timeout returns HTTP 503 and rolls back the write.

The [shared workflow](../test/trusted-hosts-contract.mjs) compares registration, token retention, policy changes, client edits and mapper submissions with Java Keycloak 26.8.4. [Local checks](../test/trusted-hosts.test.mjs) cover DNS confirmation, IPv6, forwarded headers, URI fields and rollback of registration counts.

### Client scope evaluation

The [shared example](../test/evaluation-contract.mjs) exercises the official admin client and the two REST paths for the same scope records, `client-scopes` and the legacy `client-templates`. Both paths share mapper IDs, assignments and scope mappings. The available-scope endpoint returns summaries across the realm, including scopes already assigned to the client.

The evaluation endpoints under `clients/{id}/evaluate-scopes` use the realm name for realm roles and a client UUID for client roles. Client-specific mappers, default scopes and requested optional scopes contribute to the mapper list. Token previews apply the user's current role memberships, including composite and group roles. Clients with restricted scope can use their own roles plus roles granted through direct and active scope mappings. A requested audience narrows the client roles in the access token.

Previews return unsigned JSON through the same claim builders used during sign-in. Session and token identifiers are unique to the preview. Sign-in performs the separate consent, session, signing and encryption steps. Client viewers can inspect mapper and role lists. User previews also require visibility of the selected user. Available-scope summaries require client management.

Fresh realms include the profile, email, basic, role, authentication context and web origin mappers. Phone and address are optional. Migration `028-scope-mappers` adds records for previously implicit claims to existing built-in scopes, preserving custom mappers by name and the original client assignments. The server resolves the user through the signed grant identifier and the active session, including for lightweight tokens that omit the subject. Further work includes custom provider extensions, configurable delegate allowlists and advanced claim transformations.

#### Parameterized client scopes

[Create an optional project scope](../CLIENTS.md#ask-for-access-to-specific-projects) with `parameterized-scopes` or `parameterized-scopes:v1` enabled. The CLI also honors `KC_FEATURES_DISABLED`. Server information lists the feature, parameter types and four mapper providers. Realm defaults and client defaults accept static scopes. A scope assigned as a default can become parameterized after its default assignments are removed.

| Parameter type | Accepted value | Default mapper output |
| --- | --- | --- |
| `string` | A nonempty value up to 255 UTF-16 code units | Array |
| `integer` | A signed decimal integer in the 64-bit range | Array |
| `boolean` | `true` or `false`, ignoring case | Scalar |
| `custom` | A complete match against the configured RE2 expression, up to 512 characters of pattern text | Array |
| `username` | Another enabled user resolved by username, or by email when email sign-in is enabled | Array |
| `user-delegation`, `client-delegation` | An enabled user or a client with a service account authorized to delegate for the signed-in user through [V2 permissions](#fine-grained-admin-permissions-v2) | Scalar |

The longest matching scope name wins. Duplicate values are counted once. Set `parameterized.scope.repeatable` to override the type's default. The mapper's JSON type controls conversion. Use `String` to preserve large integer identifiers exactly across JavaScript clients. A parameter mapper can contribute to access tokens, ID tokens and introspection. UserInfo uses its own supported mapper set. A hidden scope contributes to token issuance and stays out of the visible scope list used for introspection.

The username property mapper checks the caller's realm-management user visibility roles and V2 user permissions. Setting `parameterized.scope.allow.user.data` to `true` explicitly allows the selected property to be shared through this scope. Choose data suitable for that audience. The audience mapper uses the requested values as token recipients, so restrict values to trusted recipients through the scope configuration.

Migration `070-parameterized-scopes` records approvals by scope and value and stores scope and target user IDs with the session. Replacing a user or scope under the same name requires a fresh grant. The browser and account API display each approval separately. The ordinary account consent update endpoint handles static scope IDs. Use interactive sign-in to approve new parameter values.

Run `npm run test:parameterized-scopes` for the [shared API contract](../test/parameterized-scopes-contract.mjs) and `npm run test:parameterized-console` for the [browser workflow](../scripts/parameterized-console.mjs). With a dedicated Keycloak 26.8.4 distribution in `KEYCLOAK_HOME`, use `npm run test:java -- --parameterized-scopes` and `npm run test:java -- --parameterized-scopes --console` to compare the same workflows. The [local tests](../test/parameterized-scopes.test.mjs) cover isolated feature configuration, import, restart and identity replacement.

#### Requested claims and response fields

The [shared sign-in workflow](../test/requested-claims-contract.mjs) uses the OIDC discovery fields `claims_parameter_supported` and `claims_supported`. The [README example](../CLIENTS.md#request-individual-claims-during-sign-in) demonstrates the two independent sections, `id_token` and `userinfo`. Each mapper requires explicit configuration.

| Mapper | Behavior |
| --- | --- |
| `oidc-claims-param-token-mapper` | An entry with the boolean `essential: true` selects the current user's `name`, `given_name`, `family_name`, `preferred_username` or `email`. The server reads each property from the account. |
| `oidc-claims-param-value-idtoken-mapper` | A matching essential ID token request can supply a string for one configured custom claim. The value comes from the application. TypeScript keeps identity, authorization and protocol fields under server control and preserves values set by other mappers. |
| `oidc-hardcoded-claim-mapper` | Set `access.tokenResponse.claim` to `true` to include a typed value in the token response. Nested paths and escaped dots follow the same rules as token claims. |

The server treats malformed selections and optional entries as an empty selection for those fields. Java can return HTTP 500 for a non-string custom value. TypeScript skips that value and completes sign-in. Each grant retains only the selections allowed by its mappers at admission. Refresh and UserInfo apply the current mapper settings and profile. Migration `050-requested-claims` preserves existing grants with an empty selection.

#### Session and authentication claims

The [session mapper comparison](../test/session-mapper-contract.mjs) covers regular and lightweight tokens, UserInfo, introspection, token renewal and previews. The session state mapper exposes the sign-in identifier as `session_state` on selected destinations. The Admin API audience mapper adds the realm's Admin REST URL to selected access tokens and introspection responses. Administrative permissions still come from the caller's permissions in that realm.

The nonce compatibility mapper is opt-in. The standard authorization response binds the ID token to the sign-in nonce. With the compatibility mapper enabled, the access and refresh tokens carry that nonce too. Renewal takes it from the verified refresh token.

The [authentication method workflow](../test/role-method-contract.mjs) uses `oidc-amr-mapper`. Set `default.reference.value` on a flow execution to a label such as `pwd` and `default.reference.maxAge` to its lifetime in seconds. The server resolves labels from completed execution IDs at issuance and refresh. A maximum age of zero covers the second of completion. The [Chrome check](../scripts/otp.mjs) verifies that enrollment and a subsequent OTP challenge have distinct results.

Migration `051-completed-executions` adds nullable history to sessions and device approvals. Existing sessions begin with an empty history. The TypeScript implementation records unambiguous local password, OTP, WebAuthn, recovery code, cookie and direct grant steps. Repeated providers within one flow and additional broker-specific executions remain areas for comparison.

#### Role and group mappings

Role name mappers transform an assigned role in the current scope. Hardcoded role mappers add their configured role afterward. Audience resolution and role claims use this transformed set. For a client role, the final dot separates the client ID from the role name. For example, `another.api.reader` identifies role `reader` on client `another.api`. These changes apply to the issued claims. The user's directory assignments and offline access checks use the original roles.

A user attribute mapper reads the user's values first. For an unset attribute, it checks direct memberships and follows each parent chain to the nearest value. Set `aggregate.attrs` and `multivalued` to `true` to combine distinct values from the user, groups and ancestors. Consumers can treat the combined result as a set. Refresh and UserInfo reflect membership changes.

#### Nested claims and policy previews

The [shared workflow](../test/authorization-attributes-contract.mjs) compares the TypeScript server with Java Keycloak 26.8.4 using the same protocol mappers. The access token, ID token, UserInfo response and introspection response each use the mappers enabled for that destination. Refresh applies the current configuration. The [browser check](../scripts/uma-adapter.mjs) reads a nested field from both tokens with the official JavaScript adapter before and after refresh.

| Mapper setting | Result |
| --- | --- |
| `billing.region` and `billing.total` | The two fields share one `billing` object. |
| `billing\.region` in the console | The claim has a literal dot in its name. |
| `jsonType.label` set to `JSON` | The output contains the parsed JSON value, including objects and arrays. |
| `int`, `long` and `boolean` | The mapper converts strings to typed values. The TypeScript server preserves exact integers in JavaScript's safe range and applies the signed 32-bit range to `int`. |

Use `POST` on `clients/{id}/authz/resource-server/policy/evaluate` or `permission/evaluate` under the same resource server. Set `userId` to the user ID or username and `clientId` to the application's internal ID. The preview uses the selected client's mappers and default scopes. Its unsigned `rpt` shows the mapped identity and the requested resource server as its audience. A preview leaves sign-in sessions unchanged.

The caller needs `view-authorization` or `manage-authorization` and permission to view the selected user. Choosing a different application also requires permission to view that client. With legacy fine-grained administration enabled, the server checks current client permissions and group membership for each preview.

### Application consent

The server remembers displayed scopes by user, client and scope ID. New permissions trigger a new prompt. For clients with `consentRequired` enabled, `prompt=consent` requests a fresh decision and `prompt=none` returns `interaction_required` when a signed-in user still needs to approve permissions. Declining returns `access_denied` and preserves earlier grants. Clients that require consent use interactive sign-in or device approval for users. Service accounts use client credentials.

The account API lists applications at `/realms/{realm}/account/applications`. Use `GET` on `/{clientId}/consent` below that path to read a grant. Both `POST` and `PUT` replace the complete set of granted scopes. Pass `grantedScopes` as an array of objects with an `id` field. Encode the client ID as one URL segment. The account API uses the public client ID, while the scope IDs are internal identifiers.

Application sign-out and revocation invalidate the affected sessions on this server. Services that validate signed access tokens locally can continue to accept them until expiration. The [parameterized scope checks](#parameterized-client-scopes) cover incremental consent. Further work includes coordinated logout with remote applications.

### Management interface

The [monitoring example](../GUIDE.md#monitor-the-server) enables a separate listener. Use `KC_HTTP_MANAGEMENT_HOST` and `KC_HTTP_MANAGEMENT_PORT` to select its bind address. The defaults are the application host and port 9000. `KC_HTTP_MANAGEMENT_RELATIVE_PATH=/ops` serves `/ops/metrics` and `/ops/health`. Each listener serves the selected endpoints directly. In an embedded server select `management.health` as `'management'`, `'application'`, `'both'` or `false`. Setting `KC_HEALTH_ENABLED=false` disables probes. `KC_LEGACY_OBSERVABILITY_INTERFACE=true` places enabled monitoring endpoints on the application listener.

The management listener inherits application TLS and client certificate policy. Set `KC_HTTPS_MANAGEMENT_CERTIFICATE_FILE` and `KC_HTTPS_MANAGEMENT_CERTIFICATE_KEY_FILE` together for a separate PEM certificate and key. Encrypted keys use `KC_HTTPS_MANAGEMENT_CERTIFICATE_KEY_FILE_PASSWORD`. Use `KC_HTTPS_MANAGEMENT_CLIENT_AUTH` with the shared trust anchors to select `none`, `request` or `required`. For a trusted private HTTP listener, choose `KC_HTTP_MANAGEMENT_SCHEME=http`. The embedded API accepts `management.https` with the same options as `https`.

| Metric | What it measures |
| --- | --- |
| `http_server_requests_seconds` | HTTP counts and time sums in seconds, grouped by route template, method, status and outcome. The `_max` gauge tracks the longest request since startup. |
| `http_server_active_requests`, `http_server_active_connections` | In-flight requests and open connections per listener port. |
| `agroal_active_count`, `agroal_available_count`, `agroal_awaiting_count` | Used and free database connections and pending acquisitions in the local Knex pool. |
| `keycloak_credentials_password_hashing_validations_total` | Actual password checks by realm, result, algorithm and strength of the verified credential. |
| `keycloak_user_events_total` | [User events](https://www.keycloak.org/observability/event-metrics), counted independently of realm event storage. The `error` label is empty for successes. |
| `process_uptime_seconds`, `process_start_time_seconds`, `process_resident_memory_bytes`, `nodejs_heap_size_used_bytes` | Uptime, start time, resident memory and JavaScript heap usage in the running process. |

Enable HTTP buckets with `KC_HTTP_METRICS_HISTOGRAMS_ENABLED=true`, add positive millisecond thresholds with `KC_HTTP_METRICS_SLOS`, or combine the two. The [route list](../src/observability/metric-admin-routes.ts) comes from the pinned Admin REST specification. Refresh it with `node scripts/metric-routes.mjs` after building. Unrecognized paths share fixed labels.

Set `KC_EVENT_METRICS_USER_ENABLED=true` to count all emitted user events. Narrow the set with a comma-separated list such as `KC_EVENT_METRICS_USER_EVENTS=login,logout`. A login failure counts as a `login` with an error. The default breakdown is by realm. `KC_EVENT_METRICS_USER_TAGS=realm,clientId,idp` adds client and identity provider labels. Each server keeps its own counters until restart. Each event label accepts up to 10,000 distinct values, with a combined ceiling of 50,000 event series. Existing series continue to count at the limit.

Run `npm run test:management` locally or `npm run test:java -- --management` with the Java distribution described above. The [shared comparison](../test/observability-contract.mjs) checks response formats, successful and failed authentication, event filtering by outcome, database gauges, timing buckets and health reports. The [local tests](../test/observability.test.mjs) cover individual event filters, readiness under database failure, TLS, concurrent scrapes and startup cleanup. The Node.js server exposes its own runtime and pool measurements. Java VM, Infinispan and transaction-manager metrics remain specific to Java deployments.

### Pairwise subjects

The [mapper](../src/oidc/pairwise.ts) implements the Keycloak 26.8.4 SHA-256 pairwise subject calculation. The inputs are the sector host, the realm's user ID and the stored `pairwiseSubAlgorithmSalt`. Java formats the result as a version 3 name-based UUID. Host spelling, including case, matters. Ports and paths can vary. [Configuration examples](../CLIENTS.md#give-each-application-a-private-subject) cover direct mappers, shared scopes and dynamic registration.

Each client can have one pairwise mapper across its own settings and assigned scopes. A default scope applies on each sign-in. An optional scope applies when requested and granted. Dynamic registration preserves the mapper and salt when an update keeps `subject_type` set to `pairwise`. Selecting `public` removes the client's own mapper. Administration and realm transfers preserve the salt. Store exports securely.

The server validates a configured sector document when saving the client or mapper and when linking a scope. Approved origins are configured separately for sector documents. Use HTTPS in deployments and loopback HTTP for local tests. Fetches have a five-second deadline, a 256 KiB limit and a direct response requirement. Issuing tokens uses the stored configuration.

Migration `047-pairwise-subjects` adds a nullable subject to session and token exchange records. Existing public grants keep their user IDs. Each new grant binds the application subject to the original user record. UserInfo, introspection and logout retain the issued subject even after mapper edits. A change that would produce a different subject on refresh requires a new sign-in.

The [shared checks](../test/pairwise-contract.mjs) cover previews, normal and lightweight tokens, refresh, UserInfo, signed introspection and registration. Run `npm run test:pairwise` to compare sector documents and two applications sharing a browser sign-in. The [local cases](../test/pairwise.test.mjs) cover a Java-generated test vector, sector allowlists, realm transfer, exchange, offline renewal and database upgrades.

### MicroProfile JWT and service account scopes

Fresh realms provide the 16 client scope names from Keycloak 26.8.4. The [shared comparison](../test/microprofile-contract.mjs) also checks all 31 built-in OpenID Connect mapper templates in server information, including their configurations. The template catalog describes the available mappings. A session note mapper emits a claim when its source note is present.

The optional [MicroProfile JWT scope](../CLIENTS.md#request-microprofile-jwt-claims) maps the username to `upn` and effective realm roles to `groups`. The server omits `groups` when the effective role set is empty. The comparison checks client role filtering, inheritance through parent groups, a membership change on refresh and the three Admin Console token previews.

Enabling service accounts assigns `service_account` as a default client scope and keeps its name out of the visible token scope. Disabling service accounts removes the assignment. The following behavior applies to client credentials grants using this scope.

| Destination | Transient grant | Grant with refresh enabled |
| --- | --- | --- |
| Regular access token and requested ID token | Client ID, host and address | Client ID, host and address |
| Lightweight access token | Connection details omitted | Connection details omitted |
| UserInfo | Connection details omitted | Client ID, host and address |
| Introspection | Client ID | Client ID, host and address |
| Session information | Internal binding for validation and revocation | Session ID and an active session |

Migration `068-application-scopes` provisions missing definitions and preserves named custom scopes and existing client assignments. Add `service_account` as a default scope to opt an existing service account into the connection claims. Migration `069-transient-service-grants` distinguishes new transient grants from active sign-ins. For these grants, clients should use the token expiration time and expect `sid` and `session_state` to be absent. [Storage tests](../test/microprofile.test.mjs) cover upgrades, restart and realm transfer.

Run `npm run test:microprofile` for the API checks and `npm run test:microprofile-console` with the official consoles installed for the [mapper pages](../scripts/microprofile-console.mjs). With `KEYCLOAK_HOME` set to a dedicated 26.8.4 distribution, use `npm run test:java -- --microprofile` and `npm run test:java -- --microprofile --console` for the same checks on Java.

### Admin API tokens

The [shared Java and TypeScript checks](../test/admin-token-contract.mjs) cover password, refresh and service account grants. The [client setup guide](../CLIENTS.md#authorize-a-client-for-the-admin-rest-api) shows how to give an automation client a scoped read role.

The default `admin-cli` access token for a password grant contains `iss`, `aud`, `azp`, `iat`, `exp`, `jti`, `sid`, `typ` and `scope`. The Admin REST API checks the issuer's admin audience and the exact `kc-admin-api` scope. A master administrator uses the master audience when managing a different realm. The admin console uses PKCE S256.

The server resolves role mappings for lightweight tokens using the active client scopes and current grants. A full token retains the role claims issued at sign-in. Both paths check current role assignments on each request. Revoking a user's role therefore takes effect on the next administrative request.

Migration `067-admin-api-audience` provisions the scope and mapper, adds the assignment to built-in administration clients that need it and preserves explicit token-format settings. It keeps existing optional assignments optional. [Storage and import tests](../test/admin-token.test.mjs) cover these choices, older exports and the independent audience and scope requirements.

Run `npm run test:admin-tokens` locally. For a comparison with a disposable Keycloak 26.8.4 distribution, set `KEYCLOAK_HOME` and run `npm run test:java -- --admin-tokens`. The [browser check](../scripts/group-console.mjs) uses the official admin console to sign in and manage a nested group.

### Lightweight access tokens

The [setup example](../CLIENTS.md#keep-profile-data-out-of-access-tokens) uses `client.use.lightweight.access.token.enabled`. Set it to `"true"` on the issuing client, or select the `use-lightweight-access-token` executor in a client policy. Policies can select a grant type. Refresh evaluates the current policy for the refresh grant. Existing tokens keep their original type when client settings change.

| Destination | Mapper selection |
| --- | --- |
| Regular access token | `access.token.claim` |
| Lightweight access token | `lightweight.claim`, enabled individually |
| ID token | `id.token.claim` |
| UserInfo | `userinfo.token.claim`, with the ID token setting as the default |
| Introspection | `introspection.token.claim`, with the regular access token setting as the default |

A lightweight user token carries the signed issuer, authorized party, token type, timestamps, identifier, session ID and visible scope. Sender-constrained grants retain `cnf`. The subject, audience, roles, origins and profile claims have their own mappers. A transient service-account grant includes the subject and omits the public session ID. This implementation keeps an internal session record for validation and revocation. The subject of a refresh token follows the associated access token. A browser ID token still identifies the user.

The [introspection endpoint](https://www.keycloak.org/securing-apps/oidc-layers) checks a confidential caller against the original access token audience. If the token omits its audience, the server uses the audience reconstructed from the current mappers. Refresh introspection is restricted to the issuing client. Inactive grants return `{"active":false}`. UserInfo requires the `openid` scope and the issuer client's `allow.userinfo.with.lightweight.access.token` opt-in. The `oidc.allowUserinfoWithLightweightAccessToken` server setting also supports the Java compatibility option.

For the Keycloak 26.8.4 signed representation, set `client.introspection.response.allow.jwt.claim.enabled` on the **introspecting client** and send `Accept: application/jwt`. The response is JSON with a `jwt` field. Verify it using the issuer's keys, the recipient's configured access token algorithm and the intended audience. The representation retains the original token ID, expiration and proof binding. The response envelope adds `active`, `client_id`, `username` and `token_type`. Current Keycloak documentation marks this representation as deprecated. Use the JSON response for new integrations.

Both server-wide compatibility settings default to `false`. The CLI accepts `KC_SPI_LOGIN_PROTOCOL__OPENID_CONNECT__ALLOW_USERINFO_WITH_LIGHTWEIGHT_ACCESS_TOKEN` and `KC_SPI_LOGIN_PROTOCOL__OPENID_CONNECT__ALLOW_TOKEN_INTROSPECTION_WITHOUT_AUDIENCE_CHECK`. The latter maps to `oidc.allowTokenIntrospectionWithoutAudienceCheck` and allows every confidential client to introspect other clients' access tokens. Keep audience verification enabled and configure explicit recipient mappers for normal deployments.

**Upgrade behavior.** Treat `jti` as opaque. New access token identifiers include Keycloak's session, format and grant prefixes. The server also reads previous grant identifiers. Password and client-credentials grants now omit the browser authentication-time claim. Browser sign-ins preserve the original `auth_time` across refresh.

The [shared workflow](../test/lightweight-contract.mjs) runs with the API suites. Run `npm run test:lightweight` for the [Chrome comparison](../scripts/lightweight.mjs). [Additional tests](../test/lightweight.test.mjs) cover restart, rotation, revocation, stale profile data and independent mapper settings.

### Mutual TLS

The [service example](../CLIENTS.md#authenticate-a-service-with-mutual-tls) uses [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html). The server runs one HTTP or HTTPS listener. The HTTPS listener uses TLS 1.2 or later. Configure trusted client CA certificates for `request` or `required` mode. By default the listener uses the TLS peer certificate. [Forwarded certificate lookup](#forwarded-client-certificates) is opt-in. With client authentication enabled it disables TLS session tickets so each new connection supplies its intermediate certificates. HTTP keep-alive remains available. Discovery follows Java by advertising `tls_client_auth`, certificate binding and the endpoint aliases on the issuer origin. Use the HTTPS listener for those operations.

| Setting | Behavior |
| --- | --- |
| `client-x509` | A confidential client authenticates with its client ID and a verified certificate. The server compares the leaf subject with `x509.subjectdn` and the optional trust anchor with `x509.casubjectdn`. |
| `x509.allow.regex.pattern.comparison` | Set `false` for exact matching. The legacy default matches the whole formatted subject with an RE2-compatible expression. |
| `tls.client.certificate.bound.access.tokens` | Set `true` to bind access and refresh tokens to the leaf certificate. This also works with other client authentication methods. |
| Dynamic registration | Send `token_endpoint_auth_method: "tls_client_auth"` and `tls_client_auth_subject_dn` for exact matching. Request binding independently with `tls_client_certificate_bound_access_tokens: true`. |
| Client policies | `holder-of-key-enforcer` can enable binding automatically and check revocation. `tls-client-auth-ca-subject-dn` supplies a default trust anchor and can enforce it on updates. |

The admin API keeps a managed secret for confidential X.509 clients. Client managers can read and rotate it. Changing the authenticator preserves the secret. While X.509 is selected, the token endpoint requires a matching certificate, and the OpenID Connect registration response omits `client_secret`. For clients stored by older TypeScript releases with an empty credential, a read returns `{ "type": "secret" }`. Saving the client or rotating its secret populates the value.

After `npm run consoles`, use `npm run test:mtls-console` to [edit the subject in Chrome](../scripts/mtls-console.mjs). The check reloads the settings and verifies which certificate can authenticate. With `KEYCLOAK_HOME` set, run `npm run test:mtls-console -- --java` for the same check against Java.

The signed confirmation claim contains the base64url SHA-256 digest of the DER leaf certificate. The server checks it on protected resources, refresh, logout and exchange. Introspection reports the confirmation claim to the authenticated resource server. A browser can complete sign-in while the service presents its certificate at code redemption. Use the code flow for certificate-bound access tokens. The server rejects front-channel access token delivery for these clients.

Run `npm run test:mtls` with OpenSSL available on the command line. The [shared workflow](../test/mtls-contract.mjs) generates temporary test certificates and runs against SQLite by default. Set `TEST_DB_TYPE` and `TEST_DB_URL` to use a dedicated PostgreSQL or MySQL database ending in `_test`. For the Java comparison, set `KEYCLOAK_HOME` to a dedicated 26.8.4 distribution and run `npm run test:mtls -- --java`. The [listener checks](../test/mtls.test.mjs) also exercise required TLS, different trust roots, escaped subjects, CLI startup and combined DPoP and certificate proofs.

OAuth client authentication supports direct TLS and trusted proxies with subject DN registration. X.509 user authentication supports [certificate status checks](#certificate-status-checks). Separate OAuth client authentication targets include self-signed certificates and client revocation policies.

#### Forwarded client certificates

The [proxy configuration](../CLIENTS.md#forward-client-certificates-from-a-trusted-proxy) applies to X.509 browser and direct-grant sign-in, `client-x509` authentication, and certificate-bound tokens. Client certificates are optional for browser sign-in. The server selects the identity once per HTTP request, so a persistent gateway connection can carry requests from different clients.

| Provider | Default request format |
| --- | --- |
| `rfc9440` | One `Client-Cert` byte sequence and optional ordered `Client-Cert-Chain` list fields. Each item is Base64 DER wrapped in colons. |
| `nginx` | URL-encoded PEM in `SSL-Client-Cert`. Use `intermediates` to complete the chain when the proxy sends the leaf alone. |
| `apache` | Base64 DER or flattened PEM in `SSL_CLIENT_CERT` and indexed `SSL_CLIENT_CERT_CHAIN_0`, `_1` and subsequent headers. |
| `haproxy` | Base64 DER in `Client-Cert` and a single Base64 encoding of concatenated issuer DER certificates in `Client-Cert-Chain`. |
| `envoy` | One `X-Forwarded-Client-Cert` entry with URL-encoded PEM in `Cert` or `Chain`. The chain begins with the leaf. Configure the gateway to replace the incoming entry. |
| `traefik` | A comma-separated list of Base64 DER certificates in `X-Forwarded-Tls-Client-Cert`, starting with the leaf. |

Set provider options as `KC_SPI_X509CERT_LOOKUP__<PROVIDER>__<OPTION>` with an uppercase provider name. Options include `SSL_CLIENT_CERT` for the leaf header, `SSL_CERT_CHAIN` for the RFC 9440 or HAProxy chain, and `SSL_CERT_CHAIN_PREFIX` for indexed Apache or NGINX issuer headers. The corresponding embedded names are `sslClientCert`, `sslCertChain` and `sslCertChainPrefix`. `CERTIFICATE_CHAIN_LENGTH` (`certificateChainLength`) defaults to one additional certificate and accepts zero through 31. For NGINX, `CERT_IS_URL_ENCODED` defaults to true. Enabling `TRUST_PROXY_VERIFICATION` additionally requires `SSL-Client-Verify: SUCCESS`. The server always validates the forwarded chain.

The server bases trust exclusively on the socket address or authenticated proxy certificate. Treat forwarded IP headers as untrusted for this decision. Configure the proxy to strip client-supplied certificate fields and overwrite them from the verified TLS connection, as specified by [RFC 9440](https://www.rfc-editor.org/rfc/rfc9440.html). Address-only deployments require a tightly isolated network. Proxy pins require HTTPS client authentication. The TypeScript server rejects malformed or overlong chains, verifies certificate purpose and validity, and checks the path to a configured trust anchor. The proxy still authenticates possession of the client’s private key.

Run `npm run test:x509-proxy` or append `-- rfc9440` to select a format. With a dedicated Java distribution, use `npm run test:x509-proxy -- --java`. The [shared workflow](../test/x509-proxy-contract.mjs) terminates real mutual TLS in a local Node proxy and emits each provider’s wire format. Both Java 26.8.4 and TypeScript exercise direct and intermediate CAs, client credentials, browser sign-in, direct grants, UserInfo and refresh. [Local checks](../test/x509-proxy.test.mjs) exercise proxy pinning, rotation, header validation, CRL checks, the CLI and connection reuse. Check the configuration of each deployed gateway separately.

Run `npm run test:x509-proxy -- --gateways` from the source checkout for a live comparison. Append provider names to select a subset, for example `npm run test:x509-proxy -- --gateways nginx envoy`. The [gateway fixtures](../scripts/x509-gateways.mjs) launch local binaries on ephemeral loopback ports and verify both TLS connections. These configurations use temporary keys and the test chain depths. HAProxy emits one intermediate for the RFC 9440 check.

| Provider | Binary on `PATH` | Verified version |
| --- | --- | --- |
| `rfc9440`, `haproxy` | `haproxy` | 3.2.25 |
| `nginx` | `nginx` | 1.28.3 |
| `apache` | `apache2` | 2.4.66 |
| `envoy` | `envoy` | 1.40.2 |
| `traefik` | `traefik` | 3.8.3 |

The Linux fixtures use OpenSSL and the binaries for the selected providers. Set `TEST_APACHE_MODULES` to the Apache module directory when it differs from `/usr/lib/apache2/modules`. The default test command uses the Node proxy and OpenSSL alone.

### X.509 user authentication

The [direct grant example](../CLIENTS.md#sign-in-a-user-with-an-x509-certificate) uses `direct-grant-auth-x509-username` as the first required execution in a top-level flow. Bind it through the client’s `direct_grant` override or the realm’s `directGrantFlow`. A required password step checks the account selected by the certificate. The flow also applies OTP, access conditions, session limits, account status and required actions. The authentication method mapper can include a configured reference for each completed step.

The [browser example](../CLIENTS.md#offer-certificate-sign-in-in-the-browser) binds a copied flow through the client’s `browser` override. Set `browserFlow` to the flow alias for a realm-wide default. Place one active `auth-x509-client-username-form` execution at the top level. Both browser and direct grant executions use the identity sources and certificate checks below.

| Browser execution | Behavior |
| --- | --- |
| Alternative before the forms branch | The matched user can confirm the certificate or continue to password sign-in. A successful certificate replaces that branch, including factors nested inside it. |
| Alternative after the forms branch | The password form appears first. A matching certificate enables **Try another way**. |
| Required | The browser must present a valid, mapped certificate. A missing certificate or **Ignore** ends this sign-in with HTTP 400. Put a required password or OTP step after the certificate at the top level to require both factors. |
| Automatic confirmation | Set `x509-cert-auth.confirmation-page-disallowed` to `true`. With `prompt=none`, a confirmation page yields `login_required` and pending consent or OTP yields `interaction_required`. |

The TypeScript server checks the TLS leaf fingerprint, user mapping and flow settings again on each certificate form submission. A new certificate, even one with the same subject, requires a fresh sign-in. This proof lasts for the browser interaction. The application authenticates separately when it exchanges the code. A higher-priority cookie execution can reuse an existing session when the certificate execution is alternative.

The [shared browser workflow](../test/x509-browser-contract.mjs) checks method selection, confirmation, fallback, silent requests, SSO priority, disabled users and authentication method references on both servers. Set `TEST_X509_BROWSER=1` when running the mutual TLS suite for a Chrome pass with a client certificate. Set `CHROME_PATH` to override `/usr/bin/google-chrome`. The [TypeScript checks](../test/x509-checks.mjs) also exercise consent, device approval, OTP enrollment, password changes and certificate replacement during sign-in.

| Identity source | Value used to find the account |
| --- | --- |
| Subject common name or email | The corresponding attribute in the subject DN |
| Alternative email or UPN | An RFC 822 address or Microsoft UPN from the subject alternative name extension |
| Subject or issuer DN expression | The single capture in a case-insensitive RE2 expression. Enable canonical DN for normalized names. |
| Certificate serial number | Decimal by default, or lowercase hexadecimal with `serialnumber-hex-enabled` |
| Serial number and issuer DN | Two attributes in that order, such as `certSerial##certIssuer` |
| SHA-256 thumbprint | Lowercase hexadecimal digest of the DER certificate |
| Full certificate in PEM format | Base64 certificate body |

Set `x509-cert-auth.mapper-selection` to `Username or Email` or `Custom Attribute Mapper`. The custom mapper reads `x509-cert-auth.mapper-selection.user-attribute-name` and defaults to `usercertificate`. Use unique, administrator-managed attributes. TypeScript requires an unambiguous identity and account match and rejects user-editable custom mapping fields. Configure the CA to issue a unique value per person. An issuer DN alone usually identifies many people.

Set `x509-cert-auth.casubjectdn` to the permitted root DN or join several with `##`. Configure `keyusage` with names such as `digitalSignature`, `extendedkeyusage` with OIDs, and `certificate-policy` with policy OIDs. These three settings use the `x509-cert-auth.` prefix and comma-separated values. Policy mode defaults to `All` and also accepts `Any`. The TLS listener verifies the chain at connection time. Timestamp validation checks the leaf again at request time by default.

The [shared Java and TypeScript workflow](../test/x509-contract.mjs) checks all ten sources, canonical and quoted names, nested CA chains, explicit trust anchors, usage and policy extensions, disabled accounts, password checks and method references. [Additional checks](../test/x509-checks.mjs) cover ambiguous identities, copied flows, realm bindings, HOTP enrollment and replay, certificate-bound refresh and changes to certificate status between requests. In a standard direct grant, a missing username now returns HTTP 401 with `invalid_request`, matching Java 26.8.4.

#### Certificate status checks

Apply the [listener and execution settings](../CLIENTS.md#check-whether-a-user-certificate-has-been-revoked) to browser and direct-grant user authentication. The server verifies the TLS chain before checking the leaf certificate against the selected sources. When both CRL and OCSP checks are enabled, it evaluates the CRL first. Each browser confirmation and subsequent form submission checks the certificate again. Existing sessions and issued tokens follow their own lifetimes and revocation policies.

| Setting | Behavior |
| --- | --- |
| `x509-cert-auth.crl-checking-enabled` | Enables full, direct CRLs signed by the leaf issuer. The server checks the issuer name, signing permission, signature, update times and leaf serial number. |
| `x509-cert-auth.crl-relative-path` | Use a listener file name or approved URL. Join multiple values with `##`. The default name is `crl.pem`. The server reads PEM lists and DER files. |
| `x509-cert-auth.crldp-checking-enabled` | With CRL checking enabled, use full HTTP(S) or LDAP(S) distribution points from the certificate in place of the configured paths. |
| `x509-cert-auth-crl-abort-if-non-updated` | The spelling follows Keycloak. Set `true` to require a future `nextUpdate`. TypeScript applies this admin default even when an API client omits the field. Java 26.8.4 accepted an expired list with the field omitted. Set the value explicitly for consistent behavior. |
| `x509-cert-auth.ocsp-checking-enabled` | Request a signed status for the certificate and its issuer. Verify the signer, certificate ID, response times and returned nonce when present. |
| `x509-cert-auth.ocsp-responder-uri` | Overrides the OCSP address in the certificate’s Authority Information Access extension. |
| `x509-cert-auth.ocsp-responder-certificate` | Optional trusted signing certificate as Base64 DER or PEM. Issuer signatures and authorized delegated signers are also supported. |
| `x509-cert-auth.ocsp-fail-open` | Defaults to `false`. Enabling it permits sign-in when the status check fails or returns an inconclusive result. A verified revoked status always stops certificate sign-in. The listener still enforces approved origins. |

The listener accepts exact HTTPS origins and loopback HTTP origins. Directory CRL reads use separately approved LDAP or LDAPS origins in the same revocation setting. The lookup reads only `certificateRevocationList;binary` at the specified DN with anonymous access, base scope and a single entry. User federation credentials stay separate. Requests use a shared five-second network deadline and reject redirects. The size limits are 8 MiB per CRL and 256 KiB per OCSP response. The TypeScript server requires a list for the leaf issuer, supports up to 16 sources and treats a missing OCSP `nextUpdate` as a 15-minute validity window. Indirect CRLs, partitioned lists and delta CRLs remain separate targets.

The [shared status workflow](../test/x509-revocation.mjs) uses OpenSSL to issue temporary certificates, generate signed lists and answer OCSP requests. Java and TypeScript cover both user flows, issuer and delegated responders, missing and unknown status, stale lists, explicit revocation and combined checks. [Local tests](../test/x509-checks.mjs) verify file replacement across replicas, response matching, signature checks, approved origins and redirect handling. Set `LDAP_TEST_JAR` to the UnboundID LDAP SDK jar with the mutual TLS suite to exercise LDAP lists and distribution points against both servers, plus LDAPS on TypeScript.

### DPoP token binding

The [application example](../CLIENTS.md#bind-tokens-to-a-client-key-with-dpop) uses [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html). Discovery lists the supported asymmetric algorithms in `dpop_signing_alg_values_supported`. A valid proof at the token endpoint selects DPoP for that grant. To require one, set `dpop.bound.access.tokens` to `"true"` or register with `dpop_bound_access_tokens: true`. Use authorization code flow for browser clients that require DPoP. Implicit and hybrid flows return `unauthorized_client` for those clients.

| Operation | Proof handling |
| --- | --- |
| Authorization | `dpop_jkt` binds a code to the SHA-256 JWK thumbprint. A proof sent with PAR also binds the code. When both are present they must agree. |
| Access token | The response uses `token_type: "DPoP"`. The signed access token and introspection response carry `typ: "DPoP"` and `cnf.jkt`. |
| Public client refresh | A bound refresh token requires a fresh proof with the same key. The server checks the binding before rotating the grant. |
| Confidential client refresh | Client authentication protects the refresh token. A new proof can select a new access token key. |
| Resource access | Send `Authorization: DPoP <access token>` and a `DPoP` proof with the token hash in `ath`. UserInfo, account, administrative and authorization service endpoints verify the scheme and key. |
| Token exchange | A DPoP subject token requires a matching key at the token endpoint. The new access token retains that binding. |

A proof uses a public JWK and type `dpop+jwt`. The server verifies the signature, method, URL, issue time and proof identifier. The URL check uses the configured external origin and request path, excluding the query and fragment. Java Keycloak 26.8.4 uses a ten-second lifetime and fifteen seconds of clock tolerance. TypeScript retains a digest of the target and proof ID through the entire acceptance window, including tolerance. Two instances sharing a database can accept a proof once between them.

The `dpop-bind-enforcer` policy supports `auto-configure`, `enforce-authorization-code-binding-to-dpop` and `allow-only-refresh-token-binding`. Refresh-only binding for a public client with the access-token switch off produces a Bearer access token and a key-bound refresh token during code exchange and refresh. UserInfo under this policy expects the Bearer scheme plus a fresh proof containing `ath`. When the proof is missing, TypeScript returns HTTP 401. Java 26.8.4 returned HTTP 500 in the same comparison. The policy also enforces a matching proof for revocation.

Run `npm run test:dpop` for [direct and pushed browser flows](../scripts/dpop.mjs). The [shared API workflow](../test/dpop-contract.mjs) compares Java and TypeScript handling of public and confidential grants, proof reuse, UserInfo, registration, revocation and refresh-only policy. [Local tests](../test/dpop.test.mjs) cover the advertised algorithms, restart, administrative access, token exchange, signed requests and concurrent use.

#### DPoP nonce challenges

The [optional nonce setting](../CLIENTS.md#require-a-server-nonce-in-dpop-proofs) adds the challenge exchange in [RFC 9449 sections 8 and 9](https://www.rfc-editor.org/rfc/rfc9449.html#section-8). The Java 26.8.4 comparison runs with the default time and single-use checks.

| Request | Challenge when a valid proof needs a nonce |
| --- | --- |
| Token, pushed authorization or policy-enforced revocation | HTTP 400 with OAuth error `use_dpop_nonce` |
| UserInfo, account, administration or another protected resource | HTTP 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"` |

Both responses carry `DPoP-Nonce` and `Cache-Control: no-store`. Approved browser origins can read the challenge headers. The server checks the nonce before redeeming a code, rotating a refresh token or revoking a session. A proof retry uses a new proof ID. The same nonce remains valid for concurrent requests with distinct proofs for 60 seconds from issuance.

Each nonce is signed with the issuer’s HS512 key and scoped to the realm, issuer, proof key and server role. Instances sharing realm keys and the public issuer can process each other’s challenges. Passive keys verify existing nonces until expiry. Disabling a key prompts the client to obtain a new nonce. The shared database continues to enforce single use of each proof.

Run `npm run test:dpop -- --nonce` locally for direct and pushed browser sign-in. The [nonce tests](../test/dpop-nonce.test.mjs) cover the CLI and realm settings, expiry, key rotation, CORS, administrative access, revocation, grant retries and `openid-client` interoperability. The [two-instance test](../test/dpop-contract.mjs) checks nonce sharing and single-use proof handling across SQLite, PostgreSQL and MySQL.

### Docker Registry v2

The [shared protocol check](../test/docker-contract.mjs) runs against Java 26.8.4 and TypeScript. It checks the realm’s `docker auth` binding, client metadata, mapper changes, HTTP Basic authentication by username, repeated and space-separated scopes, error responses, RS256 signatures, registry key identifiers, token lifetime and all three installation formats. The grant uses the realm’s access token lifetime and leaves the persistent session count unchanged.

Both servers enable the protocol explicitly. TypeScript starts with an empty access list and accepts the Allow All mapper on the client or an assigned default client scope. The comparison turns on `dockerDefaultAllowAll` to reproduce Java’s default mapper selection. For accounts with required actions, TypeScript returns HTTP 401 and Java redirects to interactive sign-in. Missing Basic credentials return HTTP 400 with JSON in TypeScript and HTML in Java. The TypeScript configuration snippets use the canonical issuer URL. The archive includes a modern `compose.yaml` alongside Java’s original file layout.

Run `npm run test:docker` locally or `node scripts/java.mjs --docker` with `KEYCLOAK_HOME` pointing to a disposable Java distribution. Set `TEST_REGISTRY_BINARY` to an absolute path to Distribution’s registry executable to exercise a loopback registry. The [registry check](../test/docker-registry.mjs) reads the catalog, confirms that pull permission limits uploads and starts an upload with push permission. It uses the generated TLS files for TypeScript. Set `TEST_COMPOSE_BINARY` to the Compose executable to validate the modern manifest. Run `npm run test:docker-console` with the official consoles installed to preview the text formats and download the ZIP in Chrome.

### Realm client authentication

The [realm binding](../CLIENTS.md#choose-a-realms-client-authentication-methods) uses `clientAuthenticationFlow` and a top-level `client-flow`. The [shared check](../test/client-auth-flow-contract.mjs) passed on Java Keycloak 26.8.4 and TypeScript with SQLite, PostgreSQL and MySQL. It covers the built-in execution order, copying, creation, renaming a bound flow, binding changes and restoration. It submits HTTP Basic, form secrets, public client IDs, private key JWTs and shared secret JWTs. The [mutual TLS](../test/mtls-contract.mjs) and [federated issuer](../test/federated-client-contract.mjs) workflows change the binding around a registered service and verify access with its credentials.

A disabled client method returns HTTP 401 with `invalid_client` for token requests, introspection, revocation and device authorization. Pushed authorization returns HTTP 401 with `invalid_request`. OpenID Connect discovery advertises the installed protocol methods across binding changes. The default list matches Java and omits `none`. Public clients continue to identify themselves by client ID through the `client-secret` execution.

The [admin console](../scripts/client-auth-console.mjs) lists flow usage, saves a changed method, binds the flow and reloads it. Usage summaries show up to nine client or provider references. The details API supports search and pagination. [Local checks](../test/client-auth-flow.test.mjs) cover permissions, updates across two servers, restart persistence, import, the federation switch and migration of a realm with a pre-existing flow named `clients`.

Run `npm run test:client-auth-flow` locally. With `KEYCLOAK_HOME` set to a dedicated Java 26.8.4 distribution, run `node scripts/java.mjs --client-auth-flow`.

### JWT client authentication

The [service example](../CLIENTS.md#authenticate-a-service-with-a-signed-jwt) uses a private key. Each confidential client selects one authenticator. For existing clients, the default is `client-secret`.

| Admin provider | OpenID Connect method | Verification material |
| --- | --- | --- |
| `client-jwt` | `private_key_jwt` | Registered signing certificate, public key, inline JWKS or administrator-configured JWKS URL on an allowed origin |
| `client-secret-jwt` | `client_secret_jwt` | Active client secret and any previous secret within its rotation window |
| `client-secret` | `client_secret_basic` or `client_secret_post` | Basic credentials or a form secret, subject to the client's allowed method |

Send `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and a signed `client_assertion`. Use the client ID for both `iss` and `sub`, the realm issuer for `aud`, and fresh `jti`, `iat` and `exp` claims. A supplied `client_id` must match the subject. Choose one authentication method per request, including at the pushed authorization endpoint.

The default age limit is 60 seconds. Set `token.endpoint.auth.signing.max.exp` in seconds to change it and `token.endpoint.auth.signing.alg` to pin the algorithm. With `iat`, the server checks age and expiration independently and allows a clock up to 15 seconds ahead. With only `exp`, the remaining lifetime must fit the age limit. A database uniqueness constraint admits one use of each assertion ID per realm and client across endpoints and server processes. The stored record contains a digest, expiration and realm reference. With two server instances sharing SQLite, PostgreSQL or MySQL, one of eight simultaneous submissions succeeded and seven returned a reuse error.

The `secure-client-authenticator` policy selects allowed providers and a creation default. The `secure-signature-algorithm` policy applies PS or ES defaults to client signature settings. The `secure-signature-algorithm-signed-jwt` executor checks the verified algorithm and supports `require-client-assertion`. The `secure-client-authentication-assertion` executor restricts the audience to the issuer for pushed requests, user token requests, refresh, introspection and revocation.

The [shared workflow](../test/client-assertion-contract.mjs) compares provider discovery, registration, service accounts, device authorization, introspection, revocation, simultaneous requests and policies against Java Keycloak 26.8.4. Run `npm run test:client-jwt` for [Chrome sign-in and logout](../scripts/client-assertion.mjs). [Local checks](../test/client-assertion.test.mjs) cover every advertised algorithm, restart, key rotation, redaction and secret expiry. Dynamic registration takes inline public keys. Administrators can also configure a JWKS URL through `KC_CLIENT_JWKS_ORIGINS`. The [mutual TLS workflow](#mutual-tls) covers client certificates. Externally issued workload assertions remain a separate compatibility target.

### Federated client authentication

The [workload example](../CLIENTS.md#authenticate-a-workload-with-an-external-issuer) selects **Signed JWT - Federated**. The external JWT authenticates the client. A service account grant produces a token for the local service account. A [JWT authorization grant](#jwt-authorization-grants) separately identifies a linked user.

Keycloak 26.8.4 enables `client-auth-federated` and `kubernetes-service-accounts` by default. Disable either feature with `KC_FEATURES_DISABLED` or set the corresponding embedded option `oidc.clientAuthFederated` or `oidc.kubernetesServiceAccounts` to `false`.

| Setting | Behavior |
| --- | --- |
| `jwt.credential.issuer` and `jwt.credential.sub` | Local client attributes. Enter the identity provider alias and the case-sensitive external subject. The database enforces a unique pair in each realm. |
| `issuer` | Exact JWT issuer. Each enabled assertion issuer selects one provider in the realm. |
| `supportsClientAssertions` | Set to `true` for an OIDC provider. Supply a public key with `publicKeySignatureVerifier` or set `useJwksUrl` and `jwksUrl`. Kubernetes uses discovery. |
| `allowClientIdAsAudience` | By default the only audience is the destination realm issuer. When enabled on OIDC, the upstream provider’s configured `clientId` becomes the required audience. |
| `fedClientAssertionMaxExp` | Maximum assertion age in seconds. Defaults to 300 for OIDC and 3600 for Kubernetes. With `iat`, the limit applies to age. With only `exp`, it limits remaining lifetime. |
| `allowedClockSkew` | Tolerance for future `iat` and `nbf`, in seconds. Expiration remains mandatory. |
| `supportsClientAssertionReuse` | OIDC requires a single-use `jti` by default. Explicit reuse and Kubernetes permit repeated use during the acceptance window. |
| `issuerDiscoveryUrl` | Resolve the Kubernetes issuer and key URL when saving the provider. With only `issuer`, discovery starts on first use. The default issuer is `https://kubernetes.default.svc.cluster.local`. |

For public discovery, add the HTTPS origins to the server’s identity provider allowlist and publish the signing keys on the issuer’s origin. Loopback HTTP works for local tests. For private discovery, use the [server’s cluster settings](#private-kubernetes-metadata).

Run `npm run test:federated-client` or set `KEYCLOAK_HOME` to a dedicated 26.8.4 distribution and run `npm run test:java -- --federated-client`. The [shared workflow](../test/federated-client-contract.mjs) compares admin metadata, service tokens, introspection, revocation, device requests, pushed authorization, audience and time checks, assertion reuse, and Kubernetes discovery against a local issuer. [Storage tests](../test/federated-client.test.mjs) exercise issuer isolation, client updates, restart, key rotation and transfer. Set `TEST_DB_TYPE` and `TEST_DB_URL` to a dedicated PostgreSQL or MySQL database ending in `_test` to run the two-server check there.

The admin console reads the client’s secret metadata as part of the credentials page. Federated authentication requires the external assertion even when this metadata is present. After `npm run consoles`, use `npm run test:federated-console` for the [Chrome workflow](../scripts/federated-console.mjs). It edits the subject through the official credentials page and checks authentication with both subject values.

### Private Kubernetes metadata

The TypeScript server uses [explicit cluster configuration](../CLIENTS.md#read-private-kubernetes-metadata) for mounted credentials. The Java reference can detect its in-cluster volume automatically. Each entry in `kubernetesClusters` binds an exact HTTPS `issuer` to an HTTPS `apiServer` base, which defaults to the issuer. Set `realms` to an array of allowed realm names to restrict access. Omitting it authorizes all realms. The CLI accepts a JSON array in `KC_KUBERNETES_CLUSTERS_FILE` with the same file-based settings.

- Provide absolute paths in `tokenFile` and `caFile`. The reader service account’s JWT must match the configured issuer. The server checks any expiry and start time before presenting the token to the API. Kubernetes authenticates the reader.
- An embedded server can use `tokenProvider: (signal: AbortSignal) => string | Promise<string>` in place of `tokenFile` and a PEM `ca` string or Buffer in place of `caFile`. Each metadata request has a five-second deadline. Keep credentials in the server configuration and use the issuer or discovery URL in the realm.
- By default the server reads `/openid/v1/jwks` from the configured API base. It accepts that path advertised under either the API base or the issuer. Set `jwksUrl` to pin another exact HTTPS endpoint. Requests to a separate origin always use anonymous access and can use `jwksCaFile` for that origin’s CA. The client rejects redirects.
- The server rereads the token and CA files for each network fetch and shares concurrent reads within a realm. It caches dynamically discovered key URLs and signing keys for five minutes. A new key ID triggers a key refresh. Clear the realm’s keys cache to force a fresh read.

Run `npm run test:kubernetes` for the private HTTPS fixture and rotation checks. On Linux with Bubblewrap, set `KEYCLOAK_HOME` to a dedicated 26.8.4 distribution and run `npm run test:java -- --kubernetes` for the same workflow with a temporary service account volume. Set `KUBEBUILDER_ASSETS` to the absolute directory containing [envtest](https://book.kubebuilder.io/reference/envtest) binaries (`etcd`, `kube-apiserver` and `kubectl`) and run `npm run test:kubernetes-live` with OpenSSL installed. This starts an isolated loopback API server, creates two service accounts, and uses Kubernetes-issued tokens for both roles.

### JWT authorization grants

The [linked-user example](../CLIENTS.md#authorize-a-linked-user-with-a-jwt) uses `urn:ietf:params:oauth:grant-type:jwt-bearer`. The grant is enabled by default in Keycloak 26.8.4 and this implementation. To disable issuance and remove it from discovery, set `KC_FEATURES_DISABLED=jwt-authorization-grant` or pass `oidc: { jwtAuthorizationGrant: false }`. Administrators can retain provider and client settings across this change.

Use a dedicated `jwt-authorization-grant` provider or set `jwtAuthorizationGrantEnabled` to `"true"` on an OIDC provider. Each enabled issuer has one provider per realm. Set the confidential client's `oauth2.jwt.authorization.grant.enabled` to `"true"` and list the allowed aliases in `oauth2.jwt.authorization.grant.idp`, separated by `##`. Dynamic registration supports the grant type. Administrators assign the provider list separately.

The server selects a provider by exact issuer, checks its signing algorithm and verifies the assertion using the configured public key or JWKS. For a remote JWKS, set `useJwksUrl` to `"true"`, set `jwksUrl` on the issuer's origin, and include that origin in `identityProviderOrigins`. Verification uses the existing provider key cache and refreshes it for a new key ID. The provider's external subject must match an existing case-sensitive link to an enabled local account with completed enrollment and all required consents.

| Setting | Behavior |
| --- | --- |
| `jwtAuthorizationGrantMaxAllowedAssertionExpiration` | Defaults to 300 seconds. With `iat`, this bounds the age of the assertion. With only `exp`, it bounds the remaining lifetime. |
| `jwtAuthorizationGrantAllowedClockSkew` | Allows a difference in seconds for `iat` and `nbf`. TypeScript requires an unexpired assertion. |
| `jwtAuthorizationGrantAssertionReuseAllowed` | Defaults to `"false"`. A database reservation makes a signed `jti` single-use across instances of the realm. |
| `jwtAuthorizationGrantLimitAccessTokenExp` | Set to `"true"` to cap the access token at the assertion's expiry. The ID token follows the realm and client lifetime settings. |

Supply one audience. The realm issuer and its token endpoint are the defaults. An OIDC provider with `allowClientIdAsAudience` uses its own configured client ID. A client can override either choice per alias with `oauth2.jwt.authorization.grant.audience`. The value is a JSON string containing entries such as `[{"key":"campus","value":"reports"}]`.

The `identity-provider-alias` condition takes a list in `identity_provider_aliases`. It votes on the selected provider in the grant and abstains when the context omits the provider. Use it with `jwt-claim-enforcer` or `downscope-assertion-grant-enforcer` to apply claim and scope requirements to specific issuers.

The [shared contract](../test/jwt-grant-contract.mjs) checks the dedicated and OIDC providers, discovery, registration, DPoP, claims, scope restrictions and transient token behavior against Java. The response omits the refresh token and session ID. TypeScript retains an expiring subject binding for UserInfo, introspection, pairwise subjects and revocation. The [local tests](../test/jwt-grant.test.mjs) cover key rotation, account state, consent, expiry and the feature switch. SQLite, PostgreSQL and MySQL tests redeem one assertion concurrently on two instances.

### Backchannel authentication

The [CIBA workflow](../test/ciba-contract.mjs) compares discovery, dynamic registration, approval, cancellation, denial, polling delays, ping delivery, signed authentication requests, access and ID token verification, and refresh against Keycloak 26.8.4. See [the setup example](../CLIENTS.md#approve-sign-in-on-another-device).

The built-in resolver uses `login_hint` with the username or a unique email when email login is enabled. The realm attributes `cibaExpiresIn` and `cibaInterval` default to 120 and 5 seconds. An interval of zero enables immediate polling. The response advertises the realm lifetime. A shorter `requested_expiry` shortens the approval window, and this server caps that window at the realm lifetime. Treat `auth_req_id` as an opaque value. TypeScript issues a random handle and stores its digest. Java uses an encrypted JWT.

The realm attribute `cibaBackchannelTokenDeliveryMode` defaults to `poll`. Set the client's `ciba.backchannel.token.delivery.mode` to `ping` and `ciba.backchannel.client.notification.endpoint` to the receiving URL. Approve its origin in `cibaNotificationOrigins` or the comma-separated `KC_CIBA_NOTIFICATION_ORIGINS` list. Supply a fresh `client_notification_token` with the authentication request. The receiver checks this bearer credential, matches the JSON `auth_req_id` and responds with HTTP 200 or 204. The client then uses the token endpoint. The decision persists even if notification delivery fails. Both outbound HTTP requests use a five-second timeout and require direct responses.

The three executors in the `fapi-ciba` profile set or check a PS or ES signing algorithm, require a binding message and validate a signed request. Register the client public key and set `ciba.backchannel.auth.request.signing.alg` to its algorithm. Send the JWT as `request` or register the exact `request_uri` and approve its origin in `clientRequestOrigins`. Include the client ID as issuer, the realm issuer as audience, `iat`, `nbf`, `exp`, a unique `jti` and all authentication parameters in the JWT. The default validity limit is 3600 seconds. TypeScript enforces single use of the signed identifier through expiry.

Pending approvals use the realm's AES key to protect notification credentials and policy context. All instances serving one issuer share the database and channel settings. Database tests run two simultaneous callbacks and token requests and check for one notification and one session on SQLite, PostgreSQL and MySQL.

Run `npm run test:ciba` locally. To run the same checks against Java, start the isolated reference with `--spi-ciba-auth-channel--ciba-http-auth-channel--http-authentication-channel-uri=http://127.0.0.1:19652/approve`. Set the [reference variables](#compare-with-java) and repeat the command. The test starts a loopback authenticator on port 19652. To change that port, set `CIBA_TEST_PORT` and update the Java channel URL together.

### Pushed authorization requests

The realm advertises `pushed_authorization_request_endpoint` and `require_pushed_authorization_requests: false` in OpenID Connect discovery. POST a URL-encoded form to `/realms/{realm}/protocol/openid-connect/ext/par/request`. A successful response returns HTTP 201 with `request_uri` and `expires_in` in seconds. Send `client_id` and `request_uri` to the authorization endpoint by GET or form POST.

The realm attribute `parRequestUriLifespan` defaults to `"60"` and accepts integer seconds from 1 to 31536000. New visits use the earlier of the original deadline and the deadline under the current setting. A form opened in time can finish within its login window. The server consumes the request and admits the session in one database transaction, so two open forms can complete one sign-in between them.

The client attribute `require.pushed.authorization.requests` accepts `"true"` to require this flow. Dynamic registration exposes the equivalent boolean `require_pushed_authorization_requests`. Pushed values take precedence over browser parameters. The `secure-par-content` policy requires a redirect URI at push time and invalidates the request URI if the browser adds a parameter name outside the stored request.

The [shared workflow](../test/par-contract.mjs) compares confidential client authentication, request validation, client binding, registration and policy responses with Java. Run `npm run test:par` for the [Chrome workflow](../scripts/par.mjs) covering state, nonce, UserInfo, form POST errors and silent `response_type=none`. The [storage tests](../test/par.test.mjs) exercise restart, expiry, concurrent completion and changes to client settings. TypeScript requires S256 for public clients requesting an authorization code. For matching Java behavior set the client's PKCE method to S256.

### JWT-secured authorization requests

Discovery publishes the supported request signing, key management and content encryption algorithms. The [shared comparison](../test/request-object-contract.mjs) exercises RS256 signatures, nested RSA-OAEP encryption, registration, parameter precedence, client policy responses and code redemption. Run `npm run test:jar` for the [Chrome workflow](../scripts/request-object.mjs) using an ES256 public client.

The client sends its ID with an inline `request`, a registered `request_uri` or a pushed request URI. Inline and hosted JWT fields take precedence over browser values. A signed pushed request supplies the complete set of authorization parameters. The server stores the compact object and verifies it again when the browser opens the pushed URI. This lets a client rotate its keys between requests.

| Client attribute | Effect |
| --- | --- |
| `request.object.required` | `request only` selects inline delivery, `request_uri only` selects URI delivery and `request or request_uri` accepts either with a signed object. |
| `request.object.signature.alg` | Pins the JWS algorithm. Confidential clients can sign with their current secret using an advertised HMAC algorithm. Asymmetric verification uses the client's registered public keys. |
| `request.object.encryption.alg` and `request.object.encryption.enc` | Pin the algorithms for nested encrypted objects. The `secure-request-object` executor can require encryption. |
| `request.uris` | Lists exact hosted URLs separated by `##`. The server also checks `clientRequestOrigins` or `KC_CLIENT_REQUEST_ORIGINS` before fetching. |

Dynamic registration uses `request_uris`, `request_object_signing_alg`, `request_object_encryption_alg` and `request_object_encryption_enc`. The client policy executor `secure-request-object` checks scope, expiration, audience, issue time and consistency with browser parameters. Enable `verify-nbf` to enforce a bounded validity window using `available-period` and `allowed-clock-skew` in seconds. Set `encryption-required` to require nested encryption.

TypeScript accepts signed JWTs up to 32 KiB, optionally wrapped in JWE within the same limit. It validates supplied issuer, client ID, audience and time claims and uses RSA-OAEP or ECDH for key management. The [local tests](../test/request-object.test.mjs) cover every advertised signature algorithm, all 36 encryption combinations, key rotation, hosted URL restrictions and policy changes during sign-in.

### JWT-secured authorization responses

The [shared comparison](../test/authorization-response-contract.mjs) covers JARM discovery, signed and encrypted errors, successful code redemption, silent sign-in, dynamic registration and the `secure-response-type` policy. Run `npm run test:jarm` to exercise the [Chrome workflow](../scripts/authorization-response.mjs) with signed pushed requests and encrypted callbacks.

| Requested mode | Callback for code flow |
| --- | --- |
| `jwt` or `query.jwt` | The query string carries a single `response` parameter. |
| `fragment.jwt` | The URL fragment carries `response`. The browser client reads the fragment. |
| `form_post.jwt` | The realm submits one hidden `response` field to the registered callback. |

The signed JWT identifies the realm in `iss` and the client in `aud`. The realm's `accessCodeLifespan` determines `exp`. Both success and error responses preserve the submitted state. The switch `exclude.session.state.from.auth.response` controls the session identifier. The switch `exclude.issuer.from.auth.response` applies to ordinary callbacks. The JWT always includes its issuer.

| Client attribute | Dynamic registration | Default |
| --- | --- | --- |
| `authorization.signed.response.alg` | `authorization_signed_response_alg` | Realm signing algorithm |
| `authorization.encrypted.response.alg` | `authorization_encrypted_response_alg` | Signed response |
| `authorization.encrypted.response.enc` | `authorization_encrypted_response_enc` | `A128CBC-HS256` when encryption is enabled |

The application chooses JARM per request. With the `secure-response-type` executor active, Java Keycloak 26.8.4 requires the literal `response_mode=jwt` for code flow. Its `auto-configure` option sets `id.token.as.detached.signature` to `true` on client creation and update. The hybrid branch accepts `code id_token` and adds `code id_token token` when `allow-token-response-type` is enabled.

The server resolves keys before admitting the session. It then creates the session and authorization code, consumes any pushed request and prepares the response in one database transaction. The [local tests](../test/authorization-response.test.mjs) verify rollback on storage failure, key rotation during login, consent refusal, each advertised asymmetric signing algorithm and all 36 RSA-OAEP or ECDH encryption combinations.

### Implicit and hybrid authorization

The [shared comparison](../test/implicit-contract.mjs) verifies discovery, each token-returning combination, token lifetimes, nonce, signature hashes, UserInfo, code redemption, dynamic registration and client policies. Run `npm run test:implicit` for the [Chrome workflow](../scripts/implicit.mjs) with `keycloak-js`. The [local tests](../test/implicit.test.mjs) cover shared sign-in, logout, nested encryption, detached signatures, session limits and policy changes during sign-in.

| Response types | Required client settings | Token lifetime |
| --- | --- | --- |
| `id_token`, `token`, `id_token token` | Implicit flow | Realm `accessTokenLifespanForImplicitFlow`, initially 900 seconds |
| `code id_token`, `code token`, `code id_token token` | Standard and implicit flows | Client `access.token.lifespan` or realm `accessTokenLifespan` |

The active session maximum caps both lifetimes. A request for an ID token includes a nonce. The ID token binds the state, code and access token through `s_hash`, `c_hash` and `at_hash` when those values are present. The client attribute `id.token.as.detached.signature` selects the minimal ID token for a browser callback. The token endpoint applies the full ID token mappers when the application redeems its code.

Token-returning flows default to `fragment`. They also accept `form_post`, `fragment.jwt` and `form_post.jwt`. The `jwt` alias selects `fragment.jwt`. To use `query.jwt`, configure both authorization response encryption attributes. A token-only JWT response reports the scopes the client requested. UserInfo uses the effective scopes of the access grant.

Dynamic registration accepts the `implicit` grant. Explicit `response_types` determine which browser flows the client enables. Discovery includes the OAuth `token` response type, while registration reads list the OpenID Connect combinations. The `reject-implicit-grant` policy can enforce code flow for existing clients at authorization and push time.

### Browser session status

The [shared API comparison](../test/session-frame-contract.mjs) checks OpenID Connect discovery, the login status iframe, both third-party cookie pages, resource version handling and the initialization endpoint. Run `npm run test:browser` for the [two-tab workflow](../scripts/session-frame.mjs) against Keycloak 26.8.4 or TypeScript with SQLite, PostgreSQL or MySQL.

The iframe calls `login-status-iframe.html/init` once with `client_id` and `origin`. An enabled client can use the issuer origin, a configured web origin, or an origin derived from a redirect URI through `+`. Relative redirect paths use the client’s root URL. The endpoint returns an empty 204 on approval and an empty 403 on denial. Reloading the iframe starts a new origin check.

The parent sends a client ID and a session ID separated by one space. The session ID stays inside the browser. The iframe uses Web Crypto to compare a SHA-384 fingerprint with `KEYCLOAK_SESSION` and can read the legacy three-part cookie. With an empty session ID, the absence of a cookie means `unchanged`. A different sign-in or browser logout returns `changed`. Origin rejection, initialization failure and denied storage access return `error`.

The adapter’s cookie probe tests browser storage separately and reports `supported` or `unsupported`. The Chrome comparison uses a fresh second tab for silent SSO, checks request counts across repeated messages, and simulates denial of the Storage Access API. [Local checks](../test/session-frame.test.mjs) run the served module with controlled storage and network responses, including concurrent messages and failed initialization.

**Upgrade behavior.** The earlier TypeScript implementation queried the session database on every check. The iframe now reports browser cookie changes. Server-side revocation reaches applications through token checks or configured back-channel logout. Use a secure browser context for Web Crypto. The current browser comparison covers Chrome on loopback.

### OpenID Connect browser logout

Run `npm run test:browser-logout` for the [Chrome comparison](../scripts/browser-logout.mjs) with Java Keycloak 26.8.4 or TypeScript on SQLite, PostgreSQL or MySQL. The [shared API checks](../test/browser-logout-contract.mjs) also cover form submissions, signed-out pages, redirect configuration and logout error events.

| Request to the end session endpoint | Browser behavior |
| --- | --- |
| Signed ID token for the current sign-in | Closes that sign-in and its linked applications immediately. |
| Signed ID token for another sign-in | Asks for confirmation. Approval ends the indicated session if it still exists and clears the current browser’s sign-in cookies. If that session has ended, approval closes the current browser session. |
| Active browser session, ID token omitted | Asks for confirmation before ending the browser session. |
| Signed-out browser, client ID and valid return URL | Returns directly to the application. |
| Signed-out browser, ID token and return URL both omitted | Shows the confirmation page. |

The server accepts a signed, expired ID token as a logout hint after checking its issuer, client, audience and session binding. Access and refresh tokens retain their usual expiration checks. Each confirmation uses a one-time code bound to the browser and tab. The realm’s `accessCodeLifespanUserAction` controls the confirmation lifetime in seconds and defaults to 300. [Local checks](../test/browser-logout.test.mjs) cover simultaneous submissions, changed identities, callback changes, localized text and offline access.

For HTTP and HTTPS return URLs, `post.logout.redirect.uris` defaults to the client’s login redirects. Use `##` between entries, `+` to include login redirects alongside explicit entries, or `-` to disable return URLs. Send `state` separately. The client setting `logout.confirmation.enabled=true` replaces the automatic redirect with a signed-out page and a link back to the application.

**Upgrade behavior.** A browser GET or form POST with a valid ID token now returns an HTML page with HTTP 200 when the caller omits the return URL. A client-authenticated POST with `refresh_token` retains the HTTP 204 response. Browser logout invokes configured [front-channel](#openid-connect-front-channel-logout) and [back-channel](#openid-connect-back-channel-logout) notifications. An [upstream logout notification](#inbound-openid-connect-broker-logout) can also close brokered sessions. A brokered browser session can also [sign out at the upstream provider](#upstream-openid-connect-browser-logout).

### Remember Me

Run `npm run test:remember-me` for the [shared browser comparison](../scripts/remember-me.mjs) with Java Keycloak 26.8.4 or TypeScript on SQLite, PostgreSQL or MySQL. The check copies persistent cookies into a fresh Chrome context, requests silent sign-in to another application, forces password reauthentication and logs out. It also compares the admin session representation, login event details and token lifetimes.

| Cookie | Purpose | Lifetime |
| --- | --- | --- |
| `KEYCLOAK_IDENTITY` | HTTP-only browser sign-in | Browser session by default. A remembered sign-in uses the configured Remember Me maximum, falling back to the SSO maximum. |
| `KEYCLOAK_SESSION` | Browser-readable SHA-384 fingerprint of the sign-in ID | Corresponding maximum lifetime |
| `KEYCLOAK_REMEMBER_ME` | HTTP-only username hint for the sign-in form | One year, cleared on explicit browser logout or an ordinary sign-in |

A remembered sign-in uses the larger of each regular and Remember Me timeout for server-side idle and maximum checks. A client can impose shorter deadlines. Client settings can extend up to the Remember Me limits while the option is enabled. Ordinary sessions keep the standard SSO bounds. The [local checks](../test/remember-me.test.mjs) advance time through policy changes, verify OTP enrollment and authentication, and exercise migration and restart.

Turning the realm option off suspends remembered access. Re-enabling it can restore an otherwise valid sign-in. A refresh attempt while the option is off ends that sign-in. An offline grant retains the Remember Me flag and its separate offline deadlines. The browser needs a live online session for silent authentication.

Migration `044-remember-me` classifies existing sessions as ordinary. The TypeScript identity cookie carries an opaque random value. Each deployment validates its own sessions. The shared comparison checks behavior with cookies issued by the same server.

### Online client timeouts

The [shared API checks](../test/session-timeout-contract.mjs) compare the Keycloak 26.8.4 responses for password grants, refresh, service accounts and token previews. A positive client setting takes precedence over the realm’s client default. A zero client timeout inherits that default, which in turn inherits the corresponding SSO limit at zero. Client idle and maximum settings each have their own SSO upper bound.

| Lifetime | Deadline |
| --- | --- |
| Browser sign-in | Earlier of the last activity plus the SSO idle timeout and the original sign-in plus the SSO maximum |
| Application session and refresh token | Earliest of the browser deadline, the application’s idle deadline and the application’s absolute maximum |
| Access and ID tokens | Earliest of the configured token expiry and the absolute application and SSO deadlines |

The `access.token.lifespan` client attribute overrides `accessTokenLifespan`. A value of `-1` uses the remaining SSO lifetime within the client maximum. A value of `0` produces an immediate expiry. For offline access, an explicit `client.offline.session.max.lifespan` also caps tokens when the realm offline maximum is off.

Run `npm run test:session-timeouts` for the [Chrome comparison](../scripts/session-timeouts.mjs) on Java or TypeScript with SQLite, PostgreSQL or MySQL. After an idle timeout, UserInfo returns 401 and the application leaves the sign-in’s client map. The client session count can still include the stored association. A silent visit can start a new application session with the same browser session ID. Repeat visits to an active application keep its original maximum.

Migration `043-client-session-timeouts` stores a separate start and deadline for each application grant. Older rows use the recorded sign-in start because that schema stored one start time. The [local tests](../test/session-timeouts.test.mjs) advance the clock through renewal, shorter settings, expiry, a SQLite upgrade and restart. Each grant keeps its own renewal state. Distributed cache grace periods remain separate work.

### Offline sessions

[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#OfflineAccess) describes offline access. The [Keycloak administration guide](https://www.keycloak.org/docs/latest/server_admin/index.html#_offline-access) describes the server settings and grant types. The TypeScript implementation follows the Keycloak 26.8.4 workflows, including direct grants for clients that allow them and service accounts with `client_credentials.use_refresh_token` enabled.

The server stores the scope ID, user, client, issue time, last refresh, deadline and a digest of the refresh token. Offline sessions have a separate lifetime from browser SSO. Renewals check the original scope, current role mapping, current consent and the realm's refresh rotation settings. The idle timeout slides on renewal. The absolute maximum stays anchored to the original session start. Session statistics return string counts for `active` and `offline`, while the per-client count endpoints return numbers.

Session expiration uses the configured timestamps. The server checks them on access and periodically deletes expired rows. Deployment-specific cache grace periods, cross-node invalidation and offline requesting party tokens remain areas for further work.

### Fine-grained admin permissions V2

The server enables V2 by default. Each realm starts with delegated permissions off. Set `adminPermissionsEnabled` to `true` on realm creation or update, then read `adminPermissionsClient.id` from the realm. The [reviewer example](../AUTHORIZATION.md#give-a-reviewer-access-to-one-user) uses the official admin client. In the Admin Console, open **Permissions** to review the policies and edit their scope permissions.

The resource server publishes five resource types and 18 distinct scopes. Create a policy to identify the callers, then associate it with a scope permission. Set `resourceType` to `Users`, `Groups`, `Clients`, `Roles` or `Organizations`. Use the realm object's ID in `resources`. An empty list grants the scope across that type. A specific permission takes precedence over a type-wide permission for the same scope. Applicable permissions use unanimous decisions. Grant `view` for reading and `manage` for changes. The `query-users`, `query-groups` and `query-clients` roles let callers search for objects they can view.

For a parameterized scope such as `delegate:bob`, the policy identifies Bob and the permission names the signed-in user as the resource with scope `delegate`. A group permission can instead grant `delegate-members` on the signed-in user's group. For client delegation, the policy can identify the client or its service account. The server rechecks the permission at refresh and binds each value to the original account ID.

Turning off the realm switch pauses evaluation while retaining the client and policies. Use `KC_FEATURES_DISABLED=admin-fine-grained-authz` or `adminFineGrainedAuthz: false` to switch off the feature for a server. Select `admin-fine-grained-authz:v1` for the legacy API.

For transfer, export clients, groups and roles. Supply the original user IDs in the import's `users` array when a permission targets individual users. The [transfer tests](../test/admin-v2.test.mjs) verify that destination IDs are rebound, missing targets stop the import, and deleted targets release their resources. The partial export contains realm configuration and excludes user accounts.

Run `npm run test:admin-v2` for the API checks and `npm run test:admin-v2-console` for the browser edit workflow. With the reference distribution configured, use `npm run test:java -- --admin-v2` and `npm run test:java -- --admin-v2 --console`. The schema also advertises actions outside the tested routes, including impersonation.

### Management permissions

The feature name `admin-fine-grained-authz:v1` selects Keycloak’s deprecated v1 management API. The default profile returns HTTP 501 for these routes. Selecting V1 switches the server to the legacy administration model.

The [shared test](../test/management-contract.mjs) enables and disables management permissions for users, groups, clients, identity providers, realm roles and client roles. The two ways of addressing a realm role by name and by ID return the same permission references. With all six sample targets enabled, the `realm-management` authorization server contains six resources, sixteen shared scopes and twenty-five scope permissions.

The server evaluates the associated policies at request time. The test verifies client viewing and configuration, group viewing, member access, user viewing, role assignment and group membership changes. Assigning a role requires permission to change the target’s mappings and permission to map the role. Membership changes likewise check the user and the destination group. Removing the association revokes the delegated access on the next request. The scope catalog also carries metadata for operations beyond the tested administration paths.

Disabling permissions removes the generated resource and its permissions while keeping shared scopes and independent policies. For transfer, include clients, groups and roles in the export and enable v1 on the destination. The [local transfer test](../test/management.test.mjs) verifies regenerated IDs and a role-based policy. User-specific policies require the referenced users to exist at import time. The partial realm export omits user accounts.

### Authorization Services

The [Keycloak Authorization Services guide](https://www.keycloak.org/docs/latest/authorization_services/index.html) describes the resource server, policy model and UMA protocol. Each enabled client has a SQL record for its resources, scopes, policies and permissions. Writes lock the record during an update. Import resolves named references in the destination realm and commits the settings as one transaction. Disabling authorization removes that client's settings. Export settings before disabling a configured resource server.

Implemented policies include roles, users, groups with optional subgroups, clients, client scopes, UTC time ranges, regular expressions and aggregates. Regular expressions use RE2JS syntax. Permissions target resources, resource types or scopes. The shared workflows verify negative logic, unanimous and affirmative decisions, and a consensus tie. Administrators use `view-authorization` for inspection and `manage-authorization` for changes.

Discover the protection endpoints at `/realms/{realm}/.well-known/uma2-configuration`. A service account with the resource server's `uma_protection` role can register resources and request tickets. The TypeScript server uses opaque, one-time permission tickets with a lifetime of up to five minutes. It checks current membership and the active policies at redemption. Bearer and service account requests support the UMA ticket grant, resource names or IDs, exact URIs, trailing `/*` matches, repeated permissions and scoped decisions. Refresh re-evaluates the previous grants. Eligible online user sessions receive requesting party refresh tokens with either rotation setting.

#### Resource selection

The [selection workflow](../test/uma-selection-contract.mjs) checks the token endpoint, ticket creation and the admin and protection APIs against Java Keycloak 26.8.4. The [browser workflow](../scripts/uma-adapter.mjs) covers resource types, named tickets and scope-only tickets with the official JavaScript adapter.

| Value of `permission` | Candidates for policy evaluation |
| --- | --- |
| `Invoice#view` | Resources named Invoice owned by the requester or the server, plus scopes shared by other owners. |
| `resource-type:invoice#view` | Server-owned resources of type invoice. |
| `resource-type-instance:invoice#view` | User-owned resources of this type. |
| `resource-type-owner:invoice#view` | Resources of this type owned by the requester. |
| `resource-type-any:invoice#view` | All resources of this type. |
| `#view` | Resources with a directly assigned view scope. A standalone scope permission can also return a grant containing only `scopes` when the scope is independent of all resources. |

Type names may contain colons. User-owned instances inherit scopes and permissions from server-owned resources of the same type. The admin resource’s `/scopes` and `/permissions` endpoints include inherited entries. A resource’s own representation describes its direct assignments. Additional scope names in the form field `scope` are space-separated and combined with the requested permission scopes.

A ticket can use a resource ID, a server-owned resource name, or just `resource_scopes`. Named tickets bind the resolved resource ID at issuance. Scope-only tickets store the scope IDs and resolve matching resources at redemption, including resources added since issuance. Owner inbox submissions apply to explicitly identified resources. The [local checks](../test/uma-selection.test.mjs) cover template changes, stale tickets, isolation between owners and renewal of standalone scopes.

URI selection uses an exact match first. For fallback matching, set `permission_resource_matching_uri=true` on a URI permission or `matchingUri=true` on a resource search. The server normalizes the requested path and considers server-owned patterns. It compares path segments from left to right, giving literals priority over parameters such as `{id}`, then wildcards such as `/*` and `/*.pdf`. The most specific matching resource supplies the policy.

**Upgrade changes.** A lookup by an unshared third party’s resource name returns HTTP 400 with `invalid_resource`. A known ID still reaches policy evaluation. With an existing `rpt`, use explicit resource IDs and scopes for incremental grants. Java and TypeScript both return HTTP 403 for an incremental type selector. The browser adapter includes the previous RPT on subsequent entitlement requests. Use the returned scope list to authorize each operation.

#### Permission limits and metadata

The [limit workflow](../test/uma-limits-contract.mjs) compares requests with Java Keycloak 26.8.4. The [adapter check](../scripts/uma-adapter.mjs) sets `metadata.responsePermissionsLimit` when adding a ticket to an earlier grant.

The token endpoint checks `response_permissions_limit` before starting each selector. Each distinct resource selected for evaluation uses one place, including resources that the policy later denies. Direct requests with the same selector combine scope names in their first position. URI aliases for the same resource combine in the same way. A selector by type finishes its entire group once started. For example, a limit of one with `resource-type-any:invoice#view` can return three invoices if the policy permits all three.

| Request order | Limit | Result when every scope is allowed |
| --- | --- | --- |
| `A#view`, `B#edit` | 1 | A with view |
| `A#view`, `B#edit`, `A#edit` | 1 | A with view and edit |
| `A#edit` with an earlier RPT for `A#view` | 1 | A with edit |
| `A#edit` with an earlier RPT for `A#view` | 2 | A with edit and view |

The server processes new requests first and carries forward prior resource grants while room remains. Request standalone scopes again when building an incremental token. A refresh rechecks the existing standalone grants. For a ticket with multiple entries for one resource, put every requested scope in the first entry. The resource selection uses that entry’s scopes.

Use `response_include_resource_name=false` to identify each resource by ID. The setting applies to both signed tokens, introspection and refresh. A fresh incremental request can include resource names again.

A zero or negative limit selects zero permissions and returns HTTP 403. TypeScript returns HTTP 400 with `invalid_request` for malformed or out-of-range integers and keeps a valid ticket available for a corrected request. The Java comparison returned HTTP 500 for malformed limits. The [local tests](../test/uma-limits.test.mjs) cover these inputs and verify that owner inboxes receive requests only for selected resources.

#### Inspect permission configuration

The [admin comparison](../test/permission-admin-contract.mjs) covers typed scope permissions, validation and expanded list responses. On the `permission/scope` endpoint, every selected scope must belong to at least one of the selected resources. This includes inherited scopes. The server checks the union of the resources’ scopes. A rejected update leaves the saved permission intact. Scope permissions with a resource type or independent scopes can be configured separately.

On the resource server’s `policy` and `permission` list endpoints, use `policyId` for a specific record, `resourceType` for a configured type, or `resource` and `scope` for linked IDs or names. A lookup for an unknown resource or scope returns HTTP 204. With `fields=*`, each result includes the ID arrays `resources` and `scopes`, plus `resourcesData` and `scopesData` for populated associations. Pagination applies before expansion.

#### UMA claims and signed subjects

The [shared claims workflow](../test/uma-claims-contract.mjs) compares Java Keycloak 26.8.4 and TypeScript. The [browser check](../scripts/uma-adapter.mjs) uses the official JavaScript adapter to request publication with a review status provided by the resource server.

| Source | How to use it |
| --- | --- |
| Permission ticket | A protection client supplies a `claims` object on a permission request. Each key maps to an array of strings. All permissions on the ticket share this context. Later entries replace earlier entries with the same key. |
| Request context | Set `claim_token_format` to `urn:ietf:params:oauth:token-type:jwt` and send base64url-encoded JSON in `claim_token`. The caller supplies these unsigned attributes. Ticket values take precedence. Direct submission requires a confidential client. Public clients can include context when redeeming a ticket. |
| ID token | A confidential client authenticates at the token endpoint and supplies its signed ID token in `claim_token`. The default format for a supplied token is `http://openid.net/specs/openid-connect-core-1_0.html#IDToken`. |
| Access token | A bearer authorization header takes precedence for identity. A confidential client can also authenticate and pass its own access token in `subject_token` with the request context format. |

Regex policies with `targetContextAttributes: true` read the first value of a context attribute. Other regex policies read the verified identity. The server reserves the `kc.` prefix. Treat caller context as user input. For a trusted decision, have the resource server supply an explicit value for the relevant key on every ticket and check a verified identity or role as well.

A regex policy can select a nested value such as `review.steps[0].approved`. For context attributes, supply JSON text as the first string in the `review` array. For identity attributes, select a mapped JSON object on the signed token. Whole arrays in nested fields use a list representation such as `[red, blue]`. The admin preview takes comma-separated strings in `context.attributes` and returns the distinct values on the associated permission. The [local tests](../test/authorization-attributes.test.mjs) cover typed values, reserved fields, group visibility, role claims and reevaluation on refresh.

Each granted permission carries its own context in `response_mode=permissions` and in the signed access and refresh tokens. The server deduplicates values in insertion order. RPT introspection exposes the permission identifiers and scopes and keeps the context private. Use non-sensitive attributes that may be visible to the application. On an incremental request with `rpt`, the current request supplies the evaluation context for every resource. A previous grant survives when the current context and policies still allow it. Retained resources keep their own claims. For an explicitly requested resource, matching keys combine the current and previous values. A refresh evaluates each resource with its saved context and the current policies.

The [local tests](../test/uma-claims.test.mjs) cover active sessions, identity separation, DPoP, malformed input and changes to a policy between renewals. TypeScript requires an active grant for an ID token and checks the issuing client for a subject token. It returns HTTP 400 for a malformed claim map. Java returned HTTP 500 for a scalar value during the comparison. TypeScript caps the combined permission claims in a newly issued token at 1 MiB.

#### Permission token audiences

The [audience contract](../test/uma-audience-contract.mjs) compares signed claims and introspection with Java Keycloak 26.8.4. The application remains the authorized party (`azp`) throughout.

| Step | Mapper source | Audience behavior |
| --- | --- | --- |
| Initial UMA grant | Resource server and its default scopes | When the mapped audience already includes the resource server, the full audience is preserved. Otherwise the server becomes the sole audience. |
| Renewal | Issuing application | The current application mappers supply the audience. Add an [audience mapper](../AUTHORIZATION.md#keep-an-api-in-the-audience-after-renewal) to keep the resource server eligible for introspection. |
| Refresh token | Grant being renewed | The realm issuer is `aud`. The `aud_x` claim records the mapped access audience before the initial UMA audience adjustment. |
| Introspection with `requesting_party_token` | Signed metadata | The default audience check also applies to this hint. An eligible caller receives token metadata and any permissions, including both `rsid` and `resource_id`. |

Incremental requests accept an earlier token through `rpt`. The server binds each new permission token to its resource server separately from `aud`, including tokens with multiple audiences. Java and TypeScript report `upgraded: true` when each earlier resource permission has a match. For scoped permissions, one overlapping scope on the same resource is sufficient. For example, changing `view,edit` to `edit` can still return `true`. Always check the actual grant for the required scope. Live policies and owner decisions are checked again during renewal. Java's default refresh provider copies the prior permissions during renewal.

The TypeScript server keeps a pairwise application subject private when the resource server uses public subjects. The Java comparison returned the public subject on that initial grant. A resource server with its own pairwise mapper supplies its sector subject for the initial token. The [local checks](../test/uma-audience.test.mjs) cover both cases, lightweight tokens, mapper changes, the introspection compatibility setting and browser origins.

Run `npm run test:uma-adapter` for the [Chrome workflow](../scripts/uma-adapter.mjs). It uses the official JavaScript adapter to discover UMA, handle a denial, request entitlements and combine a ticket with an existing grant. An application at a registered web origin also grants and revokes access through the owner’s account API.

#### Refresh token rotation

When `revokeRefreshToken` is enabled, each new login or permission grant receives a distinct `reuse_id`. A refresh keeps that identifier and replaces the token ID. The current token starts the next generation. The immediately preceding token can be used up to `refreshTokenMaxReuse` additional times. The latest replacement is the one to keep.

Java Keycloak 26.8.4 returns `invalid_grant` for excess reuse or a stale token and detaches the issuing application from the sign-in. The TypeScript server now does the same for online and offline grants. The check applies to the matching user, realm, client, sign-in and session type. Refresh token introspection reads the rotation state and leaves the token unconsumed. A failed permissions check leaves the original grant available for another evaluation.

Migration `049-uma-refresh` adds a table for permission token families. The first successful rotation stores the digests, use count and expiry under the issuing session and family ID. A database transaction serializes concurrent renewals and updates session deadlines. Removing the session also removes its rotation history. An older permission grant uses its signed token ID to start a family. New UMA refresh tokens use the realm issuer as `aud` and carry the resource server separately.

The [shared contract](../test/refresh-rotation-contract.mjs) checks retries and independent grants. The [local tests](../test/refresh-rotation.test.mjs) cover a database upgrade, restart, concurrent workers, DPoP, introspection and permission changes. Run `npm run test:refresh-rotation` for the [Chrome comparison](../scripts/refresh-rotation.mjs).

#### Owner-managed resources

The [sharing contract](../test/sharing-contract.mjs) exercises the same workflow on Java Keycloak 26.8.4 and the TypeScript server. The realm switch `userManagedAccessAllowed` defaults to false. It controls the account endpoints and the **Resources** page. Existing grants and the protection API continue to work when the page is disabled. The resource setting `ownerManagedAccess` controls sharing for each resource.

| Endpoint under the realm | Behavior |
| --- | --- |
| `account/resources` and `account/resources/{id}` | List owned resources and view their client, URIs and scopes. |
| `account/resources/{id}/permissions/requests` | Group pending scopes by requester for the owner. |
| `account/resources/{id}/permissions` | Read approved scopes or replace the grants for each named user in a single transaction. |
| `account/resources/{id}/user?value=…` | Look up the owner or a requester by username or email. |
| `account/resources/shared-with-others` and `account/resources/shared-with-me` | Inspect outgoing shares and the scopes granted to the current user. |
| `account/resources/pending-requests` | List each outstanding scope for the requester. |
| `authz/protection/permission/ticket` | List, create and update decisions using a protection token. Use `/count` for a filtered count and `DELETE /{id}` for removal. |
| `authz/protection/uma-policy` | List the caller’s policies. Filter by `name`, `resource` or `scope` and page with `first` and `max`. |
| `authz/protection/uma-policy/{resourceId}` | Create a policy with `POST`. The response contains its ID and the authenticated owner. |
| `authz/protection/uma-policy/{policyId}` | Read, update or delete a policy with `GET`, `PUT` or `DELETE`. |

The [owner policy workflow](../test/uma-owner-contract.mjs) checks the `policy_endpoint` from UMA discovery. Use a token issued to the resource server's client for the resource owner. Owners can manage their own rules independently of the realm's account sharing page. The client controls remote management through `allowRemoteResourceManagement`.

On creation, omitted or empty `scopes` selects the scopes assigned directly to the resource. On update, omitting `scopes` keeps the current selection and an empty list clears it. A resource with zero scopes supports a resource-level grant. Within one condition, any matching entry suffices. Across `users`, `groups`, `roles` and `clients`, the policy's decision strategy applies. Use usernames, group paths, realm role names, `clientId/roleName` or client IDs. The TypeScript server validates these references before saving a rule. It accepts declarative conditions and rejects scripted conditions.

Request the resource by ID or ticket. Java Keycloak 26.8.4 and the TypeScript server keep this authorization separate from discovery by name and bulk entitlement requests. The [browser check](../scripts/uma-adapter.mjs) redeems tickets before creation, after approval and after deletion. [Local checks](../test/uma-owner.test.mjs) exercise membership changes, token renewal, concurrent writes and scope removal. Policy records live in the resource server snapshot. Ownership transfer and account deletion remove the affected rules.

Migration `048-uma-permissions` creates an empty permission table. One row holds the decision for each resource server, resource, requester and scope. Repeated requests preserve existing approvals. Scope removal, ownership changes and disabling owner management revoke the affected shares in the resource update transaction. Account and client deletion cascade to stored decisions. A one-time permission ticket issued before this upgrade needs to be issued again, since new tickets bind the original owner and management setting.

[Local checks](../test/sharing.test.mjs) cover upgrade and restart behavior, duplicate resource names, concurrent submissions, transactional rollback and refresh after revocation. The [console check](../scripts/sharing.mjs) uses separate Chrome sessions for the two users. The SQL checks also submit requests concurrently against PostgreSQL and MySQL.

For development and interoperability testing, use the sharing checks above to verify the policy rules and resource URIs your application uses.

### Client certificates and encryption

The client certificate API stores public material. Generation returns the new private key once, either as base64 PKCS#1 DER or inside a password-protected PKCS12, JKS or BCFKS archive. The server commits the certificate and any enabled audit event before sending a generated keystore. Subsequent downloads contain public certificates. The client certificate and optional realm trust entry have separate aliases. Uploads read the requested certificate by alias and return public information. The [PKIjs PKCS12 implementation](https://pkijs.org/examples/other/working-with-pkcs-12-files/) handles modern stores. Older Bouncy Castle exports with RC2 certificate bags use [OpenSSL 3](https://docs.openssl.org/3.0/man1/openssl-pkcs12/) in certificate-only mode.

Server info exposes the available archive formats in `cryptoInfo.supportedKeystoreTypes`. The [Java archive adapter](../src/certificates/java-keystore.ts) uses JDK `keytool` for JKS and the configured Bouncy Castle provider for BCFKS. Passwords pass through the child process environment. Each request uses a private temporary directory that holds password-protected archives and public certificates. The server removes it after each operation. Java-format exports use trimmed passwords of six or more characters and single-line aliases starting with a character other than `-` or `@`. The implementation limits simultaneous conversions to four per process and each tool invocation to 15 seconds.

Run `npm run test:keystores` with a JDK on `PATH`. Set `TEST_BCPROV_JAR` to the absolute path of a trusted provider JAR to include BCFKS. Use `node scripts/java.mjs --keystores` with `KEYCLOAK_HOME` set to a dedicated 26.8.4 distribution for live exchange between servers. The [shared check](../test/keystore-contract.mjs) opens each archive with the [Java KeyStore API](../test/fixtures/KeyStoreCheck.java), signs a service-account assertion, verifies the public trust entry and imports certificates for clients and identity providers. The [browser check](../scripts/keystore-console.mjs) runs with `npm run test:keystore-console` and the official consoles installed. It generates a key, downloads the archive, replaces the certificate and restores it from the archive.

The [OpenID Connect encryption workflow](https://openid.net/specs/openid-connect-core-1_0.html#Encryption) uses RSA-OAEP, RSA-OAEP-256 or ECDH-ES with direct agreement or AES key wrapping. Content encryption supports A128GCM, A192GCM, A256GCM, A128CBC-HS256, A192CBC-HS384 and A256CBC-HS512. The Java default is A128CBC-HS256. The selected public key must have `use: "enc"` and a matching `alg`. Encryption failures return an error. Local tests verify the advertised algorithms, rotated remote keys, role boundaries, key redaction and refresh after a configuration error.

ID tokens carry a signed JWT inside the encrypted response. Applications can supply the decrypted signed ID token as a logout hint. UserInfo encryption wraps JSON directly when signing is disabled and a JWT with issuer and audience when signing is enabled. Client update requests merge individual attributes and clear values sent as empty strings. Remote JWKS uses a separate origin allowlist, direct connections, a five-second timeout and a 256 KiB response limit.

### Client types

The default server returns HTTP 501 from `/admin/realms/{realm}/client-types`, matching Keycloak 26.8.4. Enable the feature with `KC_FEATURES=client-types` or `features: ['client-types']`. The versioned name `client-types:v1` also works. Use `view-realm` to list definitions and `manage-realm` to replace the realm list. A GET returns `client-types` and `global-client-types`. PUT replaces only the realm list.

This PUT body defines a public OpenID Connect application with the password grant disabled.

```json
{
  "client-types": [
    {
      "name": "browser-app",
      "provider": "default",
      "parent": "oidc",
      "config": {
        "publicClient": { "applicable": true, "value": true },
        "directAccessGrantsEnabled": { "applicable": false }
      }
    }
  ]
}
```

Child settings take priority over parent settings. A fixed value applies to every client of the type. An applicable field with an omitted value lets the client choose. Fields marked `applicable: false` use their inactive values. The [shared workflow](../test/client-type-contract.mjs) verifies that a parent edit changes an existing client's grant eligibility.

The TypeScript server applies changes to affected clients in one transaction. It rejects cycles, missing parents and removal of types still in use. This keeps clients readable when an edit would break their inheritance chain. A realm export carries the local definitions in `attributes["client-types"]` and each client's type in `type`. Enable the feature on the destination before importing. Use the Admin REST API to manage typed clients. The catalog exposes additional metadata for compatibility. For example, setting `implicitFlowEnabled` saves that field, and the server supports browser sign-in through the authorization code flow.

### Client policies and secret rotation

The admin endpoints `client-policies/profiles` and `client-policies/policies` return the realm configuration. The queries `include-global-profiles=true` and `include-global-policies=true` include the server catalog. The default catalog comes from Keycloak 26.8.4. Realm export carries the local definitions.

The policy editor supports conditions for all clients, access type, protocol, client attributes, client scopes, requested authentication context, grant type, identity provider alias, client roles, update source, updater roles, updater groups and source hosts. Enabled rules combine conditions and apply the matching profiles. Implemented checks include browser flow selection, PKCE S256, consent, restricted role scope, grant restrictions, client authenticator and URI checks, protocol mapper restrictions, registration token handling, secure logout, pushed and signed requests, JWT authorization responses, lightweight access tokens, mutual TLS, SAML settings and client secret rotation. Each executor applies at its relevant stage, such as registration or token issuance.

The runtime supports all 38 executor types across the ten global profiles and all 13 condition types. Activation validates the condition and executor names, including those inside global profiles. A policy referencing a profile must be updated before removing that profile. Java accepted deletion while the reference was still present. This implementation keeps the active policy enforceable.

Access to profiles and policies uses `view-realm` and `manage-realm`. Secret operations require `manage-clients`. The rotated credential has its own expiry and storage record. A new rotation replaces that record. The admin client view exposes lifetime metadata, while the credential is available through the dedicated secret endpoint. SQLite checks cover expiration, persistence, audit redaction and export. The SQL and SQLite suites repeat concurrent regeneration and check that only the current and immediately preceding values work.

#### URI and session policies

The [shared workflow](../test/uri-policy-contract.mjs) exercises all 24 URI fields, dynamic registration, direct and pushed authorization requests and refresh responses against Java and TypeScript. The [portal example](../SESSIONS.md#limit-client-redirects-and-require-sign-in-parameters) combines two executors.

`secure-client-uris-pattern` checks the values supplied at creation or update. Omit `client-uri-fields` or supply an empty list to check all fields. For a selected list, use the exact names in the [field catalog](../src/clients/client-policy-catalog.ts). The executor skips unrecognized names. Each value must match at least one complete expression in `allowed-patterns`. TypeScript uses RE2 syntax and Java uses Java Pattern syntax. Both skip invalid expressions and require at least one usable pattern for a populated field.

| Field group | Policy names |
| --- | --- |
| Application | `rootUrl`, `adminUrl`, `baseUrl`, `redirectUris`, `webOrigins` |
| Protocol endpoints | `jwksUri`, `requestUris`, `backchannelLogoutUrl`, `frontChannelLogoutUrl`, `postLogoutRedirectUris`, `cibaClientNotificationEndpoint` |
| Published metadata | `logoUri`, `policyUri`, `tosUri`, `sectorIdentifierUri` |
| SAML | `saml_assertion_consumer_url_post`, `saml_assertion_consumer_url_redirect`, `saml_artifact_binding_url`, `saml_single_logout_service_url_post`, `saml_single_logout_service_url_artifact`, `saml_single_logout_service_url_redirect`, `saml_single_logout_service_url_soap`, `saml_artifact_resolution_service_url`, `saml.metadataDescriptorUrl` |

Each entry in `request.uris` and `post.logout.redirect.uris` is checked separately, using `##` as the separator. A literal `+` and a relative URI each need a matching pattern. The Admin REST API reports the field in a 400 `invalid_client_metadata` response. Dynamic registration returns 403 `insufficient_scope` with the description `invalid_client_metadata`.

`secure-session` checks for a `nonce` when the requested scope includes `openid` and for `state` on other authorization requests. For a pushed request the check runs when the browser presents the request URI. The built-in `fapi-1-baseline` and `fapi-1-advanced` profiles include this executor.

`suppress-refresh-token-rotation` keeps the initial refresh token in the grant response. On refresh it omits the replacement token and sets `refresh_expires_in` to zero. Realm rotation and reuse settings still apply. Choose compatible realm settings for clients that continue using the initial token.

#### Intent binding

The [intent binding example](../SESSIONS.md#verify-an-intent-before-sign-in) uses `intent-client-bind-checker`. Configure both `intent-name` and `intent-client-bind-check-endpoint` in the profile JSON. The Keycloak 26.8.4 editor catalog lists the endpoint, and the Java executor also reads the claim name.

The verifier receives a JSON POST containing only the client ID and the essential ID token claim's single string value. The server uses a dedicated origin list and requires a direct successful response with a boolean `is_bound`. All checks for one request share a five-second deadline. The response limit is 256 KiB. Each configured verifier must approve.

The [comparison workflow](../test/intent-binding-contract.mjs) exercises direct requests, pushed requests, missing and malformed claims, approval, refusal and request contents. Run `npm run test:intent-binding` locally, then repeat with `REFERENCE_URL`, `REFERENCE_USER` and `REFERENCE_PASSWORD` set for a dedicated local Java server. The workflow starts its own loopback verifier.

The [TypeScript tests](../test/intent-binding.test.mjs) also cover signed requests, origin isolation, verifier response validation and policy changes. A pending form retains a digest of the checked endpoint, claim name and request body. The server verifies that binding before processing the form and before granting access. Changing the binding requires a fresh sign-in. An unchanged sign-in uses the original approval through consent.

#### Token exchange claim checks

Use `jwt-claim-enforcer` to check the verified subject access token during standard token exchange. The policy conditions select the client requesting the exchange. The claim comes from the original token. For example, the following profile accepts tokens issued to the `terminal` or `checkout` client and requires an issue time.

```js
const inbound = {
  name: 'Inbound token',
  executors: [
    { executor: 'jwt-claim-enforcer', configuration: { 'claim-name': 'azp', 'allowed-value': 'terminal|checkout' } },
    { executor: 'jwt-claim-enforcer', configuration: { 'claim-name': 'iat' } },
  ],
};
const exchangeOnly = {
  name: 'Exchange requests',
  enabled: true,
  conditions: [{
    condition: 'grant-type',
    configuration: { grant_types: ['urn:ietf:params:oauth:grant-type:token-exchange'] },
  }],
  profiles: [inbound.name],
};
```

Each executor reads one top-level claim by its exact name. A missing or blank `allowed-value` requires the claim to exist with a value other than `null`. This accepts booleans, arrays and objects as well as strings and numbers. With a pattern, the claim must be a string or number whose text matches the entire RE2 expression. Every executor must pass. The [Java comparison](../test/exchange-policy-contract.mjs) covers updates to a live policy, claim types, value matching and configuration errors.

#### Token exchange scope restrictions

The [scope policy example](../SESSIONS.md#limit-scopes-during-token-exchange) enables `downscope-assertion-grant-enforcer` for standard token exchange. Both this executor and `jwt-claim-enforcer` run on the verified subject access token in profile order. This implementation covers their token exchange behavior. JWT bearer authorization grants remain separate work.

| Input | Effect |
| --- | --- |
| Explicit `scope` | Every requested name, including `openid`, must occur in the subject token and pass the requesting client's usual scope checks. A missing name returns `invalid_scope`. |
| Omitted `scope` | The requesting client receives its eligible defaults. Optional scopes require an explicit request. |
| Visible default | The scope and its mappers run when the subject token contains the name. |
| Hidden default | A default with `include.in.token.scope=false` keeps its mappers, including custom mappers. |
| Dedicated client mappers | Java compares the client's display name with the allowed scope names. TypeScript also preserves the client's pairwise subject binding. |

The [shared workflow](../test/downscope-contract.mjs) checks access tokens, ID tokens, duplicate names, empty parameters and live profile changes against Java 26.8.4. Scope order can vary between servers.

The [follow-up checks](../test/downscope.test.mjs) cover a deliberate difference. Java rebuilt default and dedicated claims at UserInfo and introspection during the comparison. TypeScript records the restriction in the signed token identifier and uses that token's issued scope at both endpoints. Previously issued tokens keep their individual treatment across policy changes. Hidden defaults still apply.

#### Client roles and updater identity

The [role and group workflow](../test/policy-identity-contract.mjs) compares administrative changes, dynamic registration and password grants with Java Keycloak 26.8.4. The [policy example](../SESSIONS.md#apply-a-client-policy-by-role-or-group) combines two conditions in strict mode.

| Condition | What matches |
| --- | --- |
| `client-roles` | Any named role defined by the target application. A newly created application starts with this condition abstaining. |
| `client-updater-source-roles` | Any effective role of the authenticated user, including composites and roles from ancestor groups. Use `realm-management.realm-admin` for a client role. The longest matching client ID takes precedence when names contain dots. |
| `client-updater-source-host` | A match between the connection peer and a `trusted-hosts` entry. This selects profiles for client creation, updates and client mapper changes. |
| `client-updater-source-groups` | Direct membership in any listed group. Use a full path such as `/Team/Blue` to distinguish nested groups with the same name. |

The `client-attributes` condition reads the saved attributes before an edit. Its configuration accepts the Java representation, such as `attributes: JSON.stringify([{ key: 'tier', value: 'review' }])`, and a string-valued object. Each key must appear once and each value must match. The `client-access-type` condition considers both the original and proposed access type.

A policy in `DEFAULT` mode needs a positive vote and every applicable condition must match. `STRICT` requires a positive vote from each condition. Negative logic flips a match or a mismatch and preserves abstentions. Both modes require at least one positive vote.

The `allowed-protocol-mappers` executor checks single and bulk additions on a client. The whole batch must pass before the server writes any mapper. Existing mappers can retain their provider and configuration when the list of allowed types changes. The workflow checks that a rejected edit preserves the original claim value.

#### Policy-selected browser flows

The [configuration example](../SIGN-IN.md#select-a-sign-in-flow-by-authentication-context) pairs the `acr-condition` condition with the `auth-flow-enforcer` executor. For OpenID Connect authorization, policies match names from both `acr_values` and `claims.id_token.acr`, including `value` and `values`. The client default supplies missing choices and the client minimum filters them. An essential claim still takes precedence when choosing the token’s `acr`.

A matching selector uses a top-level browser flow alias. The last selection replaces the alias and optional level together. A selected level can trigger additional steps in the flow. Completing the flow credits at least that level to the grant. Refresh retains the grant level. Reuse on a later sign-in follows the separate timers on the flow’s level conditions.

The [shared workflow](../test/flow-policy-contract.mjs) compares authorization requests, pushed requests, client overrides, multiple selectors, silent sign-in, token claims, direct password grants and refresh with Java Keycloak 26.8.4. The [Chrome check](../scripts/assurance.mjs) verifies that a policy selects a flow requiring OTP even when the client has its own password flow.

The [local tests](../test/flow-policy.test.mjs) check changes during sign-in, registration and return to login, device approval, validation and session limits. A changed selection, level or selected flow configuration requires a fresh sign-in. A missing selector target returns HTTP 400 here. Java returned HTTP 500 in the same check. Registration and password recovery earn only their own authentication results.

### Realm keys

Each realm starts with four providers for RS256, RSA-OAEP, HS512 and AES. The Admin REST components API supports generated RSA, ECDSA, Ed25519, HMAC, AES and ECDH keys and RSA imports with an optional matching X.509 certificate. RSA keys start at 2048 bits. The highest-priority active provider for an algorithm signs new tokens. Passive providers continue to verify earlier tokens. Retirement is an administrator decision. Public JWKS responses include enabled asymmetric keys and certificate thumbprints. RSA encryption providers supply the public certificates for SAML broker metadata and the private keys for receiving encrypted assertions.

The realm setting `defaultSignatureAlgorithm` selects the default signature. Clients can override it through `access.token.signed.response.alg` and `id.token.signed.response.alg`. Supported choices are RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA with Ed25519. A missing active signing provider is generated on first use at priority −100. Refresh tokens use HS512. The migration preserves the previous RSA key and existing SAML certificate for each realm. Generated certificates renew on realm access within 30 days of expiry. Administrators supply replacements for imported certificates.

### SAML service providers

The realm publishes active and passive RS256 certificates in SAML metadata and persists the providers in SQL. The default signing profile uses RSA-SHA256, SHA-256 digests and exclusive XML canonicalization. Requests and responses support HTTP Redirect with raw DEFLATE and POST with base64 XML. Clients register exact HTTP or HTTPS destinations. Authentication requests require a signature by default. A client can explicitly opt into unsigned authentication requests with `saml.client.signature` set to `false`. Logout requires a signed request, the issued NameID and a single session index. It ends the associated local SSO sessions.

#### Signed SAML metadata

The [realm example](../AUTHORIZATION.md#sign-the-realm-metadata) signs the identity provider descriptor. The [broker example](../PROVIDERS.md#sign-in-through-a-saml-identity-provider) signs the service provider descriptor independently of the authentication request policy. Both use the active RS256 provider, exclusive XML canonicalization and an enveloped signature over the root `EntityDescriptor` ID. Verify that signature using a trusted copy of the signing certificate. Metadata import reads the supplied settings and public certificates. Establish trust in the metadata source separately.

| Descriptor | Signing settings | Cache duration in seconds |
| --- | --- | --- |
| `/realms/{realm}/protocol/saml/descriptor` | The realm attribute `saml.signature.algorithm` enables signing and selects the algorithm. The key name is the active key ID. | `saml.descriptor.cache.seconds` on the realm, including zero |
| `/realms/{realm}/broker/{alias}/endpoint/descriptor` | Set `signSpMetadata=true` in the SAML provider configuration. Choose `signatureAlgorithm` and `xmlSigKeyInfoKeyNameTransformer`. Defaults are `RSA_SHA256` and `NONE`. | Positive `descriptorCacheSeconds` on the provider |
| `/admin/realms/{realm}/identity-provider/instances/{alias}/export` | The authorized export uses the same provider configuration and includes disabled connections. | Same as the public broker descriptor |

Both signing switches default to off. The supported algorithms are `RSA_SHA256`, `RSA_SHA512`, `RSA_SHA256_MGF1` and `RSA_SHA512_MGF1`. The XML `cacheDuration` describes the lifetime of the metadata. Provider and realm key changes appear on the next fetch. Send the full realm attribute map when editing it. Omitting the two SAML descriptor settings from a replacement map restores the defaults.

For a SAML broker, attribute importers, attribute-to-role mappers and XPath attribute mappers contribute requested attributes to the descriptor. The service name defaults to the realm display name or realm name, with the realm’s default locale or English. Set `attributeConsumingServiceName` and `attributeConsumingServiceIndex` to customize them. The descriptor defaults to index 1. An explicit index also appears in the outgoing authentication request. Requested names and friendly names are public. Local user fields, expressions and role values stay in the provider configuration.

The client description converter accepts a single service provider by itself or inside `EntitiesDescriptor`. It reads the first UI logo, prefers the English privacy URL, and chooses the default artifact resolution endpoint or the lowest index. Each requested attribute becomes a SAML user attribute mapper. Choose the local user field before issuing its value. Dynamic registration applies the realm’s mapper policies.

Run `npm run test:saml-descriptor` to exercise the [shared Java comparison](../test/saml-descriptor-contract.mjs) and [local checks](../test/saml-descriptor.test.mjs). They cover signing, rotation, disabled connections, cache duration, service indexes, public and administrative downloads, conversion and registration.

#### SAML certificate rotation

The [configuration guide](../PROVIDERS.md#follow-certificate-rotation-through-saml-metadata) covers the two independent metadata switches. Enabling one makes that descriptor the sole key source for its connection. The configured HTTPS origin and the operator of the descriptor establish trust. The server checks the expected entity and role and uses the descriptor’s contents directly, including when the document carries an XML signature. Same-server realm and broker descriptors resolve locally with the current database connection.

A single `EntityDescriptor` or one matching direct child of `EntitiesDescriptor` must contain one matching SAML 2.0 role. Each of up to 64 key descriptors supplies its first X.509 certificate. The server accepts current RSA certificates of at least 2048 bits. The `use` attribute selects signing or encryption. An omitted value permits both. Signature verification tries eligible signing keys, and encryption uses the first eligible encryption key. A missing required key fails the operation. Java Keycloak 26.8.4 requires `Name` when reading a requested attribute, including when its own exporter emitted only `FriendlyName`.

Each server caches up to 128 remote entries per origin list. Cache entries include the realm, connection and configuration. Concurrent requests share a download. The earliest of five minutes, the relevant XML `validUntil` and `cacheDuration` limits, and certificate expiry determines the refresh time. A signature mismatch on a cached key can trigger one more fetch at most once every ten seconds per entry. A fresh download gets one verification pass. Remote reads require a direct response within five seconds and at most 256 KiB. The XML parser accepts up to 131,072 characters.

The provider’s `reload-keys` action needs `manage-identity-providers`. A failed refresh preserves an unexpired entry. A disabled provider returns `false` here. The Java 26.8.4 reference returned HTTP 500 for that case. With `manage-realm`, `POST /admin/realms/{realm}/clear-keys-cache` returns 204 and clears cached upstream OpenID Connect and SAML keys and application SAML keys on the serving instance. Repeat on each instance.

The [rotation tests](../test/saml-key-source.test.mjs) change signing keys independently, replace the encryption recipient, check failed refreshes and exercise incoming artifacts, browser logout and SOAP logout. They also verify that clearing keys in one realm preserves the cache in another. The [browser workflow](../scripts/saml-broker.mjs) accepts `--metadata-keys --encrypted --signatures`. With a Java reference, add `--typescript-issuer` to exercise Java as the broker.

#### Response bindings and signatures

Java Keycloak 26.8.4 and this server create SAML clients with `saml.force.post.binding=true`. Set it to `false` to enable binding selection. The [shared comparison](../test/saml-redirect-contract.mjs) checks selection, error responses, metadata and signing identifiers against both servers.

| Flow | Binding and destination |
| --- | --- |
| Application sign-in | For direct responses, forced POST takes precedence. Otherwise an explicit `ProtocolBinding` wins, with the request binding as fallback. The application can supply an exact registered assertion consumer URL. When omitted, the server uses the selected binding’s consumer and then the client’s admin URL. |
| Identity-provider-initiated sign-in | The server prefers the POST consumer, then the admin URL, then the Redirect consumer. The query’s RelayState overrides the configured default. |
| Service-provider-initiated logout | A signed LogoutRequest receives a response on its incoming binding, subject to forced POST when a POST logout destination exists. Configure `saml_single_logout_service_url_post` and `saml_single_logout_service_url_redirect` or use the admin URL. |
| Installation descriptor | Artifact clients publish an HTTP-Artifact consumer. Other clients publish POST when forced and Redirect otherwise. |

Choose `RSA_SHA256`, `RSA_SHA512`, `RSA_SHA256_MGF1` or `RSA_SHA512_MGF1` with the client attribute `saml.signature.algorithm` or the broker setting `signatureAlgorithm`. The MGF1 profiles use RSA-PSS with a digest-length salt. The realm uses its active RSA signing certificate. A signed POST response carries an XML signature. A signed Redirect response carries a detached query signature covering `SAMLResponse`, optional `RelayState` and `SigAlg` in that order. Existing application query parameters stay separate. Assertion signing is independent of the response binding.

Set `saml.server.signature.keyinfo.ext=true` to include Keycloak’s signing-key extension in signed Redirect login and logout responses. The attribute `saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer` selects `KEY_ID` (default), `CERT_SUBJECT` or `NONE` for key names. The configured certificate remains the basis for verification.

Run `npm run test:saml -- --redirect-logout` to verify signed logout with Node-SAML. For large responses, choose POST to accommodate browser and proxy URL limits. Protect access logs and browser history when using Redirect because the URL carries the message.

#### SAML artifact binding

An application can request `urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact` in the AuthnRequest’s `ProtocolBinding` or enable `saml.artifact.binding=true` on the client. The realm uses the exact registered assertion consumer in the request, then `saml_artifact_binding_url`, then the admin URL. For a signed LogoutRequest, configure both `saml.artifact.binding=true` and `saml_single_logout_service_url_artifact` to receive a logout response by artifact.

The browser carries `SAMLart` and optional `RelayState`. POST is the default transport. With `saml.force.post.binding=false`, a Redirect request for HTTP-Artifact receives a Redirect. For Redirect delivery, choose a destination with an empty query string because the artifact fields replace the query. Each base64 value represents a 44-byte type `0x0004` artifact with endpoint index zero, a source identifier derived from the issuer and a random 20-byte handle.

The realm descriptor advertises `/realms/{realm}/protocol/saml/resolve` as a SOAP resolution service. POST a SOAP 1.1 envelope containing one `ArtifactResolve` using `text/xml` or `application/soap+xml`. The service requires a signed request by default, follows the client’s `saml.client.signature` policy and verifies every supplied signature. The realm signs the populated `ArtifactResponse` according to `saml.server.signature`. The outer response identifies the resolution request and the inner response identifies the original SAML request.

SQL stores a digest of the reference alongside the pending response. Resolution checks the client, settings and expiry and, for sign-in, the session and enabled user. A conditional delete releases the response once across workers. The realm’s `accessCodeLifespan` limits the exchange. An expired or previously consumed reference returns an empty success response. A logout response remains available after the session ends.

For broker sign-in, use `artifactBindingResponse=true` and the imported `artifactResolutionServiceUrl`. The broker uses `wantAuthnRequestsSigned` for SOAP requests and requires a signed resolution response. It checks both request identifiers and applies the configured assertion signature and encryption policies. Remote resolvers use the approved identity provider origins. Realms on the same server resolve directly.

The [shared comparison](../test/saml-artifact-contract.mjs) checks metadata, POST and Redirect, message signatures, correlation and single use against Java Keycloak 26.8.4. The [storage and protocol tests](../test/saml-artifact.test.mjs) cover competing workers, restart, expiry, revocation, configuration changes, signed logout, registration and encrypted local sign-in. Run `npm run test:saml-broker -- --artifact --encrypted --signatures` for browser coverage. With the reference variables set, Java issues the responses. Add `--typescript-issuer` to use Java as the broker or `--link` for account linking.

#### Application-issued SAML artifacts

Register the application’s SOAP URL as `saml_artifact_resolution_service_url` and approve the origin through `KC_CLIENT_REQUEST_ORIGINS` or `clientRequestOrigins`. Use HTTPS for remote applications. The resolver accepts a direct SOAP response up to 256 KiB within five seconds. The realm descriptor lists HTTP-Artifact for sign-in and logout.

Send a type `0x0004` artifact as `SAMLart` by GET or form POST to `/realms/{realm}/protocol/saml`. Optional `RelayState` can carry up to 80 bytes. Migration `054-saml-artifact-sources` builds a realm-scoped index for existing applications and preserves open sign-ins. The server derives `saml.artifact.binding.identifier` from the UTF-8 entity ID on creation and rename. Like Keycloak, it uses one registered resolver per application for all endpoint indexes.

The realm reserves a digest of the artifact before contacting the application. For a browser POST, a same-origin form restores the browser cookie before redemption. The SOAP request uses the application entity ID as issuer and follows `saml.server.signature`. The realm checks the response issuer, time, success status, correlation, optional destination, current client configuration and every supplied signature. The response carries one message. Sign the enclosed message when `saml.client.signature=true` and always sign a `LogoutRequest`.

Run `npm run test:saml-incoming` for the [shared comparison](../test/saml-incoming-contract.mjs) covering GET with optional client signatures, signed POST login and signed POST logout. Use POST for signed messages across both servers. Java Keycloak 26.8.4 applies Redirect signature rules to GET. This server also verifies an embedded XML signature on the resolved GET message.

Run `npm run test:saml-frontchannel -- --incoming` for cross-site browser POST with direct logout replies. The TypeScript extension `npm run test:saml-frontchannel -- --artifact-return` also returns a signed `LogoutResponse` inside an artifact. Java Keycloak 26.8.4 accepts the direct POST reply and reports an unrecognized message for the enclosed logout reply. The [local checks](../test/saml-incoming.test.mjs) cover browser state, single use, correlation, signature checks, registration changes and upgrades.

#### SAML browser logout

Set `frontchannelLogout=true` on each participating SAML client. At sign-in the realm seals the NameID, format, SessionIndex and logout destination with the realm AES key. This uses the same nullable binding column as [back-channel logout](#saml-back-channel-logout). Sign in again after enabling the feature to populate the binding.

| Client settings | Browser delivery |
| --- | --- |
| Forced POST with a registered POST logout URL | Signed form POST to `saml_single_logout_service_url_post` by default |
| Forced or requested HTTP-Artifact with an artifact logout URL and forced POST disabled | An artifact at `saml_single_logout_service_url_artifact` resolves to a LogoutRequest over SOAP |
| Other applications | Prefer the sign-in binding when available, then the configured alternate service. The client admin URL is the fallback. |

A signed SAML LogoutRequest with the matching browser session or an OpenID Connect browser logout starts the sequence. The server closes local grants before contacting applications. It visits a configured upstream OpenID Connect provider, sends one request for each remaining SAML SessionIndex, loads any OpenID Connect front-channel frames, then completes the original protocol. The initiating SAML application receives a LogoutResponse with its original RelayState. OpenID Connect returns to the registered post-logout URL with the application state.

The service provider sends its LogoutResponse by POST or Redirect. Each request ID identifies a single-use SQL ticket for the realm’s user action code lifetime. The browser also needs the matching HTTP-only cookie. Cross-site POST uses a first-party form to resume with the SameSite=Lax cookie. The server checks the issuer, destination, request ID, response time, current client settings and configured signature requirement. Each supplied signature is verified. An authenticated failure status lets the remaining applications continue signing out. Invalid or expired responses stop that browser return. Local grants stay closed if the browser leaves midway.

Run `npm run test:saml-frontchannel` for the [Chrome comparison](../scripts/saml-frontchannel.mjs) with Java Keycloak 26.8.4. Four service providers exercise signed POST, Redirect and artifact resolution with both initiating protocols. The [local checks](../test/saml-frontchannel.test.mjs) cover concurrent returns, expiry, a new browser sign-in, changed registration, mixed frames and original state. [Provider tests](../test/upstream-logout.test.mjs) cover both initiating protocols through an upstream OpenID Connect provider. The [database suite](../scripts/test-db.mjs) checks single use across two servers.

#### SAML back-channel logout

Run `npm run test:saml-backchannel` for the [service provider comparison](../test/saml-backchannel-contract.mjs) with Java Keycloak 26.8.4. It checks administrator logout after an email change, sign-out from an OpenID Connect application sharing the browser session and a legacy POST with a transient NameID. The application verifies each XML signature against the realm descriptor and matches the NameID, format and SessionIndex from sign-in.

For an enabled SAML client with `frontchannelLogout=false`, the realm prefers `saml_single_logout_service_url_soap`. Metadata import accepts a `SingleLogoutService` with the SAML SOAP binding. With the SOAP setting empty, the realm uses `saml_single_logout_service_url_post` or the client’s admin URL. Legacy POST carries a base64 `SAMLRequest` and `BACK_CHANNEL_LOGOUT=BACK_CHANNEL_LOGOUT`. Configure the destination origin in `clientAdminOrigins` or `KC_CLIENT_ADMIN_ORIGINS`. A registered SOAP destination takes priority even when delivery fails.

The realm signs outgoing requests according to `saml.server.signature` and the client’s signature profile. The SOAP receiver returns a successful SAML 2.0 `LogoutResponse` with its entity ID and the request ID in `InResponseTo`. The server checks the response signature with the registered application certificate whenever `saml.client.signature` is enabled or a signature is supplied.

Migration `053-saml-logout` adds a nullable encrypted binding to `saml_sessions`. New sign-ins seal the original subject, format, client, issuer, endpoint and session index with the realm’s AES key. Existing sessions continue to support local sign-out. A changed destination or retired key leaves logout local. Deleting the session removes its binding.

The [local tests](../test/saml-backchannel.test.mjs) cover restart, concurrent logout, repeated sign-in, origin checks, response validation and application-initiated logout. The initiating application receives its browser response and the other participating applications receive their callbacks. Delivery starts after commit and follows the shared ten-second batch deadline. SOAP allows up to five seconds per request and legacy POST allows three. Redirects and delivery failures leave local sign-out committed. The server reports a generic client delivery error through `onError`.

#### Assertion encryption

Set `saml.encrypt=true` and supply a current RSA certificate of at least 2048 bits in `saml.encryption.certificate` as PEM or base64 DER. The signing and encryption certificates have independent metadata entries. The service provider receives the signed assertion inside `EncryptedAssertion` when assertion signing is enabled. Response signing covers the encrypted document. Status-only responses and the administrative mapping preview stay readable.

| Client attribute | Default | Supported settings |
| --- | --- | --- |
| `saml.encryption.algorithm` | `http://www.w3.org/2009/xmlenc11#aes256-gcm` | AES-GCM with 128, 192 or 256 bits |
| `saml.encryption.keyAlgorithm` | `http://www.w3.org/2009/xmlenc11#rsa-oaep` | RSA-OAEP in XML Encryption 1.1 or the explicit 1.0 profile below |
| `saml.encryption.digestMethod` | `http://www.w3.org/2001/04/xmlenc#sha256` | SHA-1 or SHA-224/256/384/512 with a matching MGF1 hash |
| `saml.encryption.maskGenerationFunction` | `http://www.w3.org/2009/xmlenc11#mgf1sha256` | The matching XML Encryption 1.1 MGF1 URI |

For applications using the XML Encryption 1.0 OAEP profile, set the key algorithm to `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` and digest to `http://www.w3.org/2000/09/xmldsig#sha1`. That profile fixes MGF1 to SHA-1. Use the default profile for new integrations and supply the recipient certificate. Sign-in stops before issuance if the algorithm combination falls outside these profiles or the certificate is missing.

For an upstream SAML provider, `wantAssertionsEncrypted=true` requires encryption on every successful response. Broker metadata publishes active RSA encryption certificates. Passive keys can finish existing exchanges while providers refresh metadata. Disabled keys leave the decryption set. The broker verifies signed responses before decrypting and applies the configured assertion signature checks to the recovered XML. Java 26.8.4 supplies a detached response signature on encrypted Redirect responses. Use POST for a signed inner assertion.

The [shared comparison](../test/saml-encryption-contract.mjs) uses Web Crypto to read both servers’ responses. The [broker tests](../test/saml-encryption.test.mjs) cover rotation, signature requirements, metadata registration and changes during login. Run `npm run test:saml -- --encrypted` for Node-SAML with the 1.0 OAEP profile or `npm run test:saml-broker -- --encrypted` for the default profile. With the reference variables set, the latter uses a Java issuer and a TypeScript broker. Add `--typescript-issuer` to run a TypeScript issuer and Java broker.

#### Subjects and attributes

The [mapper comparison](../test/saml-mapper-contract.mjs) checks the names, categories, priorities and configuration fields of all 14 SAML mapper types and six built-in templates from Java Keycloak 26.8.4. The [browser example](../scripts/saml.mjs) checks signed assertions through Redirect, POST, forced sign-in, identity-provider-initiated sign-in, passive sign-in and logout. The admin preview uses the same attribute and audience logic and leaves sessions unchanged.

| Setting | Behavior |
| --- | --- |
| NameID | Clients can select username, email, persistent or transient identifiers. A matching `saml-user-attribute-nameid-mapper` selects the first value of a user attribute for its configured format. Use a unique, administrator-managed value. |
| User attributes | User values take precedence over group values. The mapper searches memberships from each child toward its parents. Set `aggregate.attrs` to `true` to combine distinct user and group values. |
| Group list | `full.path` selects full paths or short names. `single` selects one attribute with multiple values or a separate attribute for each direct membership. |
| Role list | Scoped roles use their original names or the first matching rename. Qualify client roles with the client ID and a dot. The role list also includes hardcoded roles. The default `role_list` emits one attribute per role. |
| Audience | Each assertion includes its service provider. The explicit audience mapper prefers a configured client ID over a custom URI. Audience resolution includes SAML applications for which the user has a client role in scope. |
| Organizations | With organizations enabled, the membership mapper lists enabled organization aliases. The organization group mapper adds paths under `organization.{alias}.groups`. Enable `addGroupRoleMappings` for organization-specific realm and client roles. |

A missing value on a matching NameID mapper produces HTTP 404 in the preview and a signed `InvalidNameIDPolicy` response during sign-in. The server creates the assertion and the session together in a transaction, preserving previously active sessions when mapping fails. Logout checks the subject and format issued for that session.

Migration `052-saml-scopes` creates missing `saml_organization` and `AuthnContextClassRef` defaults for future clients. It preserves existing client assignments and custom scopes with those names. The [upgrade and session tests](../test/saml-mappers.test.mjs) exercise both cases.

#### Requested authentication contexts

The [shared context tests](../test/saml-context-contract.mjs) compare `exact`, `minimum`, `maximum` and `better` with Java. The client attribute `acr.loa.map` maps context URIs to numeric levels. The realm can provide a fallback by mapping reference names to levels in `acr.loa.map` and to URIs in `acr.uri.map`. The client can set a floor with `minimum.acr.value`.

The ordinary flow emits `urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified`. With an empty assurance map, requested class references leave that behavior unchanged. With a configured map, the first compatible choice determines the requested level. An incompatible request produces a signed `NoAuthnContext` response. A request above the ordinary flow's baseline level of 1 ends with HTTP 400. For stronger requests, configure a [step-up flow](../SIGN-IN.md#ask-for-a-stronger-sign-in) and assign the `AuthnContextClassRef` client scope.

With a recorded level, the mapper emits the selected context URI when the user has achieved that level or higher. When the request leaves the context open, the mapper uses the first URI in alphabetical order at the achieved level. The [Chrome comparison](../scripts/assurance.mjs) verifies signatures on the response and assertion, request correlation and the emitted URI for a password session that completes OTP, then requests a lower level and finally leaves the choice open.

Further interoperability work includes additional XML Encryption profiles, the Enhanced Client or Proxy profile and additional certificate administration formats.

### Lifecycle workflows

The [shared contract](../test/workflow-contract.mjs) checks JSON and YAML definitions, search and pagination, edits with active steps, manual activation, scheduled times, step migration, cancellation and deletion. It verifies that a realm administrator can list workflows and that an administrator with only `manage-realm` receives HTTP 403.

A workflow that grants a role or adds a group membership can start another workflow. The shared test verifies both changes on the same user. Workflows can start on user or client creation and authentication, user role changes, group membership changes and identity provider link changes. Conditions support `has-user-attribute`, `is-member-of`, `has-role` and `has-identity-provider-link` with parentheses and the operators `and`, `or` and `not`. The periodic scheduler uses `schedule.after` and starts up to `schedule.batch-size` eligible resources per scan, with a default of 100. It skips resources already running that workflow.

The [execution tests](../test/workflow.test.mjs) cover user attributes, required actions, groups, roles, notifications, invitations, identity provider links, account and client changes, and restart steps. Pending work survives a server restart. A failed step stays in place and retries after five seconds with exponential backoff up to one hour. Workers lock the current job during execution. Email delivery is at least once. A crash after SMTP accepts a message and before the database commits can cause a duplicate.

The current expression parser supports the predicates listed above. Partial realm exports include workflow and step identifiers and provider names with empty configuration objects. Transfer workflow definitions through the workflow API using `includeId=false` and create them in the destination realm. Keep scheduled runs in their original database.

### Client node notifications

Administrators register hostnames under `clients/{id}/nodes`. Each registration records the current Unix time in seconds. A positive `nodeReRegistrationTimeout` expires stale registrations during notification processing. The default value of −1 preserves the registration until removal. The server uses the registered hostnames with the scheme, port and path of the client administration URL. With an empty set it uses the original URL. An unset client administration URL produces an empty report.

`manage-clients` authorizes node changes, availability checks and client pushes. Realm pushes use `manage-realm`. The server signs adapter actions with RS256 and a 30-second expiration. It checks the final origin against `clientAdminOrigins` before delivery and lists destinations blocked by policy or affected by a connection failure in `failedRequests`. The notification batch allows four concurrent requests, a three-second timeout per request and a ten-second overall deadline. A push sends the current revocation time. Change `notBefore` first to set a new cutoff.

Applications use form-encoded POST requests to `/realms/{realm}/clients-managements/register-node` and `/realms/{realm}/clients-managements/unregister-node`. The [application example](../SESSIONS.md#register-an-application-instance) uses `client_cluster_host` with a confidential client. The [shared workflow](../test/node-management-contract.mjs) exercises HTTP Basic and form authentication, IPv4, IPv6, repeated removal and successful and rejected operations. Enable `REGISTER_NODE`, `UNREGISTER_NODE`, `REGISTER_NODE_ERROR` and `UNREGISTER_NODE_ERROR` in the realm event configuration to retain those records.

The `secure-client-node-hostname` profile executor reads `hostname-allowed-patterns`. It uses RE2-compatible regular expressions up to 300 characters, matches the full lowercase host and strips IPv6 brackets for matching. Each selected executor must have a valid matching pattern. The server validates every supplied node for new clients and dynamic registration. Administrative client edits check newly added names, preserving existing entries across policy changes. Each batch commits together. Node removal remains available after a policy change.

The [local tests](../test/node-management.test.mjs) cover concurrent updates, per-client isolation, callback origin restrictions, policy changes and rollback. Hostname validation applies to every registration, including realms that use the default policy settings.

Credential registration discovery lists enabled OTP, WebAuthn and recovery code registration actions. Administrator access requires realm viewing rights. Disabling a credential type requires user management rights.

### OpenID Connect front-channel logout

Run `npm run test:frontchannel-logout` for the [Chrome workflow](../scripts/frontchannel-logout.mjs) against Java Keycloak 26.8.4 or TypeScript on SQLite, PostgreSQL and MySQL. It holds one application response open, checks the visible **Continue** link and verifies that the browser returns with the original state after all frames finish. The server session and sign-in cookies are already cleared while the page waits.

| Configuration method | Enable the callback | Include the issuer and session ID |
| --- | --- | --- |
| Admin API | Set `frontchannelLogout` to `true` and set `frontchannel.logout.url` in `attributes` | `frontchannel.logout.session.required` defaults to `'true'` |
| OpenID Connect registration | Supply `frontchannel_logout_uri` | `frontchannel_logout_session_required` defaults to `false` |

A registration PUT that omits the callback URL removes it and resets the session flag. The [registration comparison](../test/frontchannel-contract.mjs) covers create, read, update, removal, metadata conversion and the `secure-logout` client policy. By default this executor rejects front-channel registration and direct front-channel GET logout for matching clients. A user can still approve logout through the confirmation form. Set `allow-front-channel-logout` to `true` to permit both operations.

A browser request with a live identity cookie or a matching session status cookie can trigger iframe delivery. An ID-token request from a separate HTTP client can end the server session directly. Each live application gets one callback for the sign-in, including applications with repeated authorizations. A client using front-channel logout receives the browser GET. Other clients can receive signed back-channel POSTs during the same logout.

Use absolute HTTP or HTTPS frame URLs. The page restricts frame sources to participating origins, escapes application names, and sends the optional `sid` and `iss` as query parameters. An application’s own framing policy and browser storage rules affect local sign-out. The [local checks](../test/frontchannel-logout.test.mjs) cover overlapping requests, expired client sessions, token exchange, response headers, callback validation and the return URL.

### OpenID Connect back-channel logout

Run `npm run test:backchannel-logout` for the [shared workflow](../scripts/backchannel-logout.mjs) with Java 26.8.4 or TypeScript on SQLite, PostgreSQL and MySQL. It verifies [OpenID Connect Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html) discovery and client metadata. The receiver checks signed form posts for refresh-token logout, administrator logout, online and offline session deletion, session eviction and browser sign-out. Deleting a user is a separate administrative operation and produces zero callbacks in this comparison.

A client opts in through `backchannel.logout.url` with front-channel logout disabled. Relative admin URLs resolve against the client's root URL. The final origin must appear in `clientAdminOrigins`. OpenID Connect registration uses `backchannel_logout_uri`, `backchannel_logout_session_required` and `backchannel_logout_revoke_offline_tokens`. In the tested registration update, omitting these fields preserves the URL and resets the flags to `true` and `false`, respectively. For clients created through the admin API, set `backchannel.logout.session.required` explicitly to `true` to receive a session ID.

The realm signs each two-minute logout token with the client's ID token signing algorithm. The workflow verifies RS256 and RS512, the `logout+jwt` header, subject, audience, issuer, unique token ID and logout event. Enabling `backchannel.logout.revoke.offline.tokens` adds the Keycloak `revoke_offline_access` event flag. This signals the receiver to revoke offline access. The server's offline grant lifecycle is described separately.

The [local checks](../test/backchannel-logout.test.mjs) cover transaction rollback, simultaneous sign-outs, workflow execution, app-specific logout, independent refresh rotation, event attribution and callback failures. Delivery starts after commit, uses up to four requests at a time, rejects redirects and allows three seconds per request within a ten-second batch deadline. The session stays closed even if delivery fails. Delivery is best effort. For durable retries, track outstanding notifications in your application.

### Upstream OpenID Connect browser logout

Run `npm run test:upstream-logout` for the [Chrome comparison](../scripts/upstream-logout.mjs) on Java Keycloak 26.8.4 or TypeScript with SQLite, PostgreSQL and MySQL. Add `-- --external` for two independent servers. With the reference environment set, TypeScript handles the application session and Java handles the upstream session.

The comparison checks the default ID token hint, explicit client ID with confirmation in both realms, and a server-side GET with `backchannelSupported`. It verifies a distinct provider state, the application's original state, both client notifications, closed sessions in both realms and HTTP 400 on a repeated return. Both servers ignore the deprecated `initiating_idp` parameter by default.

**Completion order differs.** Java marks the session as logging out and uses the session ID as state. It finishes local browser logout on return. TypeScript closes the local grants before redirecting so they stay closed if the user leaves the upstream page. Application back-channel delivery follows the local commit. The browser returns with a random, single-use state and a matching HTTP-only cookie. The ticket lasts for the realm’s user action code lifetime. The return checks the provider, the registered application redirect and the current front-channel configuration before continuing.

Migration `046-upstream-logout` adds a nullable `broker_logout` column. An approved provider endpoint and an active realm AES key enable encrypted storage on new online sign-ins. The encrypted data binds the provider, issuer, client, endpoint and subject. The ID token is optional. Offline grants retain the session and subject digests for incoming notifications. The [local tests](../test/upstream-logout.test.mjs) cover restart, key retirement, configuration changes, concurrent returns, expiration, browser changes and front-channel frames.

The [provider settings](../PROVIDERS.md#sign-out-at-the-upstream-provider) apply to OpenID Connect and SAML browser logout with a matching identity cookie. Server-side delivery uses a five-second timeout and follows zero redirects. Administrator and refresh-token logout can also [notify the provider](#server-initiated-provider-logout).

### Server-initiated provider logout

Run `npm run test:provider-backchannel` for the [two-realm comparison](../scripts/provider-backchannel.mjs) with Java Keycloak 26.8.4 or TypeScript on SQLite, PostgreSQL and MySQL. Add `-- --external` to use independent servers. With the reference environment configured, TypeScript processes the logout request and Java hosts the upstream session.

The [provider settings](../PROVIDERS.md#forward-server-side-logout-to-a-provider) require an approved logout endpoint, `backchannelSupported` and a retained ID token hint. The server checks the provider settings and key again after the session removals commit. The provider receives a GET with `state`, `id_token_hint` and optionally `client_id`. Application callbacks remain signed form POSTs. Delivery uses up to four concurrent requests with a five-second provider timeout and a ten-second batch deadline. The server treats HTTP 200 through 399 as successful delivery and stops at the first response.

| Operation | Provider behavior |
| --- | --- |
| Delete an online session, submit a refresh token to the logout endpoint or supply an ID token hint from a separate HTTP client | End the associated upstream session. |
| Sign out a user through the admin API | Forward logout for each distinct sign-in with a usable hint. |
| End an offline session explicitly | Notify the offline applications and the upstream provider, then leave both the offline and corresponding online sessions closed. |
| Revoke a token, end one application’s access, or sign out the whole realm | Keep upstream sessions active. |
| Receive a signed provider logout | Notify the affected applications and terminate the notification chain locally. |

**Device activity.** The [session list and device groups](../SESSIONS.md#let-users-sign-out-their-own-devices) use separate online and offline records. The account session list shows online sign-ins. Device activity includes both, groups them by operating system and version, and reports the latest activity for each group. Applications in one browser share one online entry. The displayed expiry is the realm’s maximum session deadline, with the offline idle interval used when the offline maximum is disabled. Idle and per-application limits still govern actual access.

Migration `066-device-activity` adds a nullable session field and fills missing display names on built-in clients. Existing sign-ins retain their IDs with generic device labels. New sign-ins store parsed browser, operating system, device family and mobile status. The parser uses the same `uap-core` data as Keycloak 26.8.4 and accepts headers up to 512 characters. A bounded in-memory cache uses header digests. The original header stays out of session storage. Refresh and browser single sign-on retain the initial labels.

Run `npm run test:account-devices` for the [shared API check](../test/account-devices-contract.mjs) and `npm run test:device-console` for the [Chrome workflow](../scripts/device-console.mjs) with the official consoles installed. For Java comparisons, set `KEYCLOAK_HOME` to a dedicated distribution and run `node scripts/java.mjs --account-devices`. Add `--console` for the console comparison.

**Account API.** The [shared checks](../test/account-logout-contract.mjs) cover individual deletion, repeated deletion, another user’s ID, offline sessions, the `current` option and logout events. Deleting a missing session now returns HTTP 204. Java and TypeScript both treat an offline session as distinct from the active online session in the default `DELETE /account/sessions` selection. If their public IDs match, ending that offline session also closes the current online sign-in.

**Upgrade behavior.** New offline grants from an existing browser session share its public ID and retain separate token identifiers. Existing grants keep their old IDs. TypeScript retains an encrypted provider hint on offline conversion only when the provider already supports server-side logout and sends ID hints. Enabling it later takes effect for new offline grants. The [local tests](../test/provider-backchannel.test.mjs) cover concurrent logout, rollback, changed provider targets, redirect handling, redacted diagnostics, renewal and per-client session counts.

### Inbound OpenID Connect broker logout

Run `npm run test:broker-logout` for the [two-realm comparison](../scripts/broker-logout.mjs) against Java Keycloak 26.8.4 or TypeScript on SQLite, PostgreSQL and MySQL. Add `-- --external` to use two independent servers. With the reference environment configured, Java issues the signed notifications and TypeScript processes them. The test captures each upstream notification at a loopback receiver and submits the original form token to the destination.

The endpoint accepts a form POST at `/realms/{realm}/protocol/openid-connect/logout/backchannel-logout`. The [shared validation checks](../test/broker-logout-contract.mjs) cover issuer matching, audience, authorized party, time checks, required claims, event type, nonce rejection and repeat delivery. The server always verifies the signature. It supports the provider’s JWKS or a configured public verification key. External JWKS retrieval uses the configured provider origins. The TypeScript receiver applies a five-minute lifetime to notifications that omit `exp`, with the configured clock tolerance.

| Notification | Result |
| --- | --- |
| Valid token with `sid` | Closes linked grants for that upstream session. When both `sid` and `sub` are present, TypeScript requires both to match. |
| Valid token with only `sub` as the session selector | Closes matching sessions for that subject through the verified provider and client. |
| `revoke_offline_access` enabled in `events` | Extends the same selection to offline grants. |
| Local logout succeeds, including a repeated delivery | HTTP 200 with an empty body. |
| Invalid notification | HTTP 400 with `invalid_request`. |
| A downstream application callback fails | HTTP 504. The local sign-in stays closed. |

Migration `045-broker-logout` adds two indexed digest columns to sessions. Each digest includes the provider’s internal ID, issuer and client ID. The session identifier comes from the verified ID token’s `sid` with the token response’s `session_state` as a fallback. Linked applications inherit the sign-in binding. Existing rows keep their previous lifetime and acquire a binding on a new provider sign-in.

The server records a digest of the notification ID in the same transaction as the session removals and logout events. Repeated notifications leave later sign-ins intact. The [local tests](../test/broker-logout.test.mjs) cover concurrent delivery, provider key rotation, restart, migration, event history and replay. The endpoint receives upstream sign-out and forwards it to applications through the [back-channel delivery settings](#openid-connect-back-channel-logout).

### Account disablement and re-enablement

The [shared account checks](../test/account-state-contract.mjs) compare Java 26.8.4 and TypeScript through the admin client and OpenID Connect endpoints. They run as part of `npm test`, `npm run test:reference` and `npm run test:db`. Both an administrator setting `enabled: false` and a workflow executing `disable-user` suspend the account. Online and offline sessions stay listed. UserInfo returns HTTP 401, refresh token introspection reports `active: false`, and password and refresh grants return `invalid_grant`. After re-enablement, unexpired grants can resume. Explicit user logout ends both kinds of sessions permanently.

**Upgrade behavior.** Earlier TypeScript versions closed sessions on disablement. To continue that policy, follow disablement with `admin.users.logout({ id })`. The [browser comparison](../scripts/backchannel-logout.mjs) checks that configured applications receive callbacks for explicit logout. A disabled account can still end a session using an ID token hint or a refresh token. Refresh token revocation closes the session silently. A pending authorization code fails redemption during suspension. A silent login attempt during suspension clears the browser identity cookie, so that browser needs a fresh login after re-enablement.

When admin history is enabled, an actual transition records `previous_enabled` and `updated_enabled` as strings in the event details. The representation setting controls the request body independently. Explicitly enabling an account clears a temporary lockout or the saved failure record of a disabled user. The [local checks](../test/account-state.test.mjs) cover validation rollback, restart, account API access, rotation, access token revocation and the server's separate password replacement policy.

### Client and realm disablement

The [shared lifecycle checks](../test/client-state-contract.mjs) compare Java 26.8.4 and TypeScript on SQLite, PostgreSQL and MySQL. They run through `npm test`, `npm run test:reference` and `npm run test:db`. Administrator updates and `disable-client` workflows preserve online and offline sessions. Counts, sign-in IDs and the clients attached to a session remain visible. Enabling a client or realm again allows valid grants to resume until expiry or explicit logout.

| Request | Disabled client | Disabled realm with an enabled client |
| --- | --- | --- |
| Browser authorization | HTTP 400 | HTTP 400 |
| Refresh and introspection | HTTP 401, `invalid_client` | HTTP 403, `access_denied` |
| UserInfo and account device list with an existing access token | HTTP 401 | HTTP 200 for an authorized, active grant |
| Refresh token logout | HTTP 401 | HTTP 204, session closed |
| Refresh token revocation | HTTP 401 | HTTP 403 |

A suspended realm continues publishing discovery, realm metadata, signing keys and its SAML descriptor. Account reads still check the user, client, session and role permissions. This server keeps account writes and new grant flows closed during realm suspension. The master realm stays enabled.

The [Chrome comparison](../scripts/backchannel-logout.mjs) checks browser sign-in across two clients and logout while a client or realm is disabled. Explicit logout ends all connected grants and sends back-channel notifications to enabled recipients. The [local tests](../test/client-state.test.mjs) cover restart, rotation, application-specific sign-out and shorter session deadlines. Reducing a realm's online idle or maximum lifetime now shortens existing session deadlines, including during suspension. Increasing a limit preserves already expired sessions as expired.

Enable `USER_INFO_REQUEST` and `INTROSPECT_TOKEN` in the realm event settings to record successful requests. Their `_ERROR` counterparts record request errors. A disabled client produces `client_disabled` for authenticated client operations. UserInfo returns `invalid_token` for that client’s token. Introspection success records the token ID, type and issuing client. The server stores event metadata separately from credential and token values.

### Concurrent sign-ins

The [shared Chromium and admin client workflow](../scripts/session-count.mjs) covers Java 26.8.4 and TypeScript with SQLite, PostgreSQL and MySQL. Run `npm run test:session-count` to check the `user-session-limits` provider in copies of the browser and direct grant flows.

The provider advertises a realm limit of three and a client limit of zero in its configuration form. Realms opt in by adding a configured, required execution. Blank and nonpositive limits are inactive. The **Deny new session** behavior returns an HTML 403 page for both form sign-in and password grants. The page uses the configured message or the realm translation for `sessionLimitExceeded`. A rejected sign-in records `LOGIN_ERROR`.

**Terminate oldest session** checks the last activity of each online sign-in. When both limits apply, the server first frees the required slots for the requested client, then removes additional sign-ins to satisfy the realm limit. It ends every application session attached to the selected sign-in and records one `LOGOUT` event per sign-in. The database transaction serializes admission for that user. The TypeScript checks submit three concurrent grants for the last slot and verify that exactly one succeeds. The Java comparison exercises sequential admission.

**Upgrade behavior.** Migration `041-session-groups` links existing rows that share a browser sign-in. User and client session lists, counts and account device views now group the associated applications. Ending a sign-in through the admin or account session endpoint ends access for all its clients. The application-specific sign-out endpoint keeps its narrower scope. An explicit `prompt=login` for the same user preserves the sign-in ID while recording fresh authentication. Migration `042-device-authentication` records which credential types a user completed during device approval so the server can evaluate the flow again when the device requests tokens.

The [local checks](../test/session-count.test.mjs) cover activity order, expiry, offline grants, separate users, device approval, post-login flows, account sign-out and upgrade from an earlier SQLite database. The browser authorization response, token response, access token, ID token and refresh token now use the same public sign-in ID across applications. Each grant keeps its own refresh state. Existing tokens with a client-specific session ID remain valid until their normal expiration or revocation. Distributed session caches remain separate work.

### Password hashing and denylists

The realm's `hashAlgorithm` and `hashIterations` rules apply to newly created or changed passwords. The default algorithm is `argon2`. Omit the iteration rule or use `hashIterations(-1)` for the selected provider's default. These values match Keycloak 26.8.4.

| Provider | Algorithm | Default iterations | Output bytes |
| --- | --- | ---: | ---: |
| `argon2` | Argon2id 1.3, 7,168 KiB, one lane | 5 | 32 |
| `pbkdf2-sha512` | PBKDF2-HMAC-SHA512 | 210,000 | 64 |
| `pbkdf2-sha256` | PBKDF2-HMAC-SHA256 | 600,000 | 32 |
| `pbkdf2` | Legacy PBKDF2-HMAC-SHA1 | 1,300,000 | 64 |

Use Argon2id for new realms. Earlier TypeScript releases generated Argon2id records with 65,536 KiB and three iterations. A policy refresh keeps the higher memory setting on those records. Explicit iteration counts range from 1 to 32 for Argon2id and 1 to 10,000,000 for PBKDF2. The importer accepts PBKDF2 results of 16–128 bytes with salts of 8–64 bytes. A successful sign-in refreshes the active credential when its provider, iterations or output length differ from policy. The update checks that both the credential and policy still match the versions used at sign-in. Its creation time, label, identity, position and history remain intact. Password validation metrics describe the record used for verification.

`regexPattern` uses RE2JS and checks the entire value. Use RE2-compatible patterns when moving a Java realm. Repeated patterns resolve to the final expression, matching Java's policy builder. The server checks expressions when saving the realm. `passwordBlacklist` accepts a single filename in the configured server directory. Text lists use one UTF-8 entry per line and case-insensitive matching. Keycloak 26.8.4's precomputed Guava `.bloom` files use the same lookup. Bloom filters can reject a value by chance. The probability setting below controls newly built text filters.

| Embedded `passwordBlacklist` option | Environment variable | Default |
| --- | --- | --- |
| `directory` | `KC_SPI_PASSWORD_POLICY__PASSWORD_BLACKLIST__BLACKLISTS_PATH` | `data/password-blacklists` |
| `checkIntervalSeconds` | `KC_SPI_PASSWORD_POLICY__PASSWORD_BLACKLIST__CHECK_INTERVAL_SECONDS` | 60 |
| `falsePositiveProbability` | `KC_SPI_PASSWORD_POLICY__PASSWORD_BLACKLIST__FALSE_POSITIVE_PROBABILITY` | 0.0001 |

Each server loads the named list on first use and checks for updates on subsequent password changes after the interval. Zero keeps the initial version until restart. A reload failure keeps the last complete version. Place regular files directly in the directory. A missing file on first load returns HTTP 400 when saving the policy. Java 26.8.4 returned HTTP 500 in the comparison. Offline exports carry the filename. Deploy the corresponding list separately before restore.

Run `npm run test:password-policy` locally and `npm run test:java -- --password-policy` with the Java distribution and Chrome to compare the [provider checks](../test/password-hash-contract.mjs) and [list checks](../test/password-list-contract.mjs). The [password migration check](../test/password-hash-migration.mjs) uses `npm run test:realm-files-java -- --password-hash` to sign in on Java with each exported provider, then sign in on TypeScript with the records refreshed by Java.

### Password history and expiration

The [shared Chromium workflow](../scripts/password-policy.mjs) passed against Java 26.8.4 and the TypeScript server with SQLite, PostgreSQL and MySQL. Run `npm run test:password-policy` to check policy metadata, reset behavior, temporary passwords, browser retries, authorization code redemption and direct grants.

`passwordHistory(n)` counts the active password as one of the protected values. `passwordAge(d)` checks the original creation date of each password against a rolling window of `d` days. A password covered by either rule stays protected. Both rules check the active password even with a value of zero. Setting a reuse or expiration rule to `-1` disables that rule. The server checks retained hashes one at a time using the provider recorded on each credential and prunes history on each successful replacement.

`forceExpiredPasswordChange(d)` uses elapsed days at whole-second precision. With **Update Password** enabled, browser sign-in persists that action after successful authentication. An expired direct grant returns `invalid_grant` and leaves the account's required actions unchanged.

**Upgrade behavior.** Migration `040-password-identity` preserves existing credential IDs. Password changes keep the public ID and rotate the internal record so earlier forms expire. The admin credential list includes `password-history` records when retention is enabled. Credential metadata includes algorithm settings and creation dates. Supplying a password in the `credentials` array of an administrator user update now replaces the password, applies the same policies and ends existing sessions.

The [local tests](../test/password-policy.test.mjs) check day boundaries, combined rules, profile rollback, stale forms, migration and restart. The [email tests](../test/email.test.mjs) check recovery retries and single-use confirmation links.

### Dedicated WebAuthn Passwordless Authenticator

The [configuration guide](../SIGN-IN.md#choose-when-a-sign-in-flow-asks-for-a-passkey) covers the dedicated execution `webauthn-authenticator-passwordless`. It uses credentials of type `webauthn-passwordless` and the passwordless policy. The ordinary security key execution `webauthn-authenticator` uses credentials of type `webauthn` and its own policy. The dedicated screen takes precedence over inline passkey controls in flows with a dedicated execution.

A discoverable credential supplies a user handle. After username selection, the challenge includes the account’s credentials for the current relying party. This lets the server verify a non-discoverable credential using the selected account. Any returned handle must identify that same account. A later OTP challenge uses the verified credential as its proof. Password and passkey alternatives follow the available credential order, and the server checks the selection again on submission.

The [shared workflow](../test/passkey-primary.mjs) compares the authentication method references on the ID token, including both references when both credentials are required. The [local checks](../test/passkey-primary.test.mjs) cover client overrides, realm transfer, device approval, changes to active forms, SSO and accounts with a single available method. The [provider workflow](../scripts/broker-post.mjs) checks a linked account with a required passkey and with an OTP alternative.

Run `npm run test:passkeys` and `npm run test:broker-post -- --passkey`. For the reference runs, set `KEYCLOAK_HOME` to an unpacked Java 26.8.4 distribution and run `node scripts/java.mjs --passkeys` and `node scripts/java.mjs --broker-passkey`.

### Password and OTP recovery

The [same browser check](../scripts/reset-credentials.mjs) passed on Java Keycloak 26.8.4 and TypeScript with SQLite, PostgreSQL and MySQL. It compares the six default executions and their configuration metadata. A loopback SMTP inbox receives a real reset link for a password-only account. After OTP enrollment, the check repeats recovery with each device policy and reads the saved credentials through the admin API. It checks the resulting user ID after PKCE code exchange and the completion screen when a new sign-in is required.

The [recovery binding](../SIGN-IN.md#choose-how-users-recover-their-authenticators) supports required user selection, email delivery and password reset in that order, with an optional OTP execution or OTP subflow. The validator checks that sequence before activating a copy. Required action priorities determine form order.

Java removes the chosen devices before it displays the setup screen. TypeScript commits removal and enrollment together after verifying the replacement code. [Local tests](../test/reset-credentials.test.mjs) cover interrupted enrollment, retries, simultaneous submissions, account privacy, policy changes, realm transfer and upgrading the earlier recovery policy.

Run `npm run test:reset-credentials` locally. Set `KEYCLOAK_HOME` to a disposable Java distribution and run `node scripts/java.mjs --reset-credentials` for the reference check.

### Separate username and password forms

[Configure two pages](../SIGN-IN.md#ask-for-the-username-before-the-password) with one `auth-username-form` followed by one `auth-password-form` in the same browser subflow. The realm binding, application override and realm transfer preserve the order. A required top-level X.509 execution can also identify the account for a standalone required **Password Form**.

Account selection stores the account ID, username and directory link in a single-use browser ticket. The password step checks the selected account again and applies the realm’s credential policy. A changed username, directory link or form binding requires fresh sign-in. The server establishes a session after successful authentication and any additional required checks. Each form can contribute its own authentication method reference.

An unrecognized username stays on the first page. This makes account existence visible to visitors. The password page shows the selected username and offers restart and enabled password recovery. Fresh authentication can use the account from the active session. A linked account can choose a provider or continue to the password page. Session-only sign-in stays session-only.

Run `npm run test:username-first` for the [Chromium comparison](../scripts/username-first.mjs) and `npm run test:passkeys` for both passkey paths. With `KEYCLOAK_HOME` set to a local Java distribution, run `node scripts/java.mjs --username-first` and `node scripts/java.mjs --passkeys` for the reference checks. The [flow tests](../test/username-first.test.mjs) cover enrollment, OTP, device approval, language changes, account selection and flow transfer. The [directory test](../test/ldap-integration.mjs) covers first-use import and unlinking between pages.

### Client authentication flow overrides

The [application example](../SIGN-IN.md#choose-a-sign-in-flow-for-one-application) assigns a top-level flow by ID. Both client creation and update accept `authenticationFlowBindingOverrides` with `browser` and `direct_grant` entries. An omitted entry keeps its current value. A blank string or null clears one entry. Each unassigned binding follows the current realm setting.

The [shared client workflow](../test/client-flow-contract.mjs) checks these operations against Java Keycloak 26.8.4. It compares authentication method references in access and ID tokens across password sign-in, direct grants and refresh, then checks a second application, flow renaming and resets. The [Chromium workflow](../scripts/broker-review.mjs) with `--client-flow` routes only the selected application to the provider.

The [local tests](../test/client-flow.test.mjs) cover cookie sign-in, OTP enrollment and verification, SAML sign-in and device approval. Session limits use the selected flow at admission. An application that switches to a different browser flow during an open sign-in requires a fresh request.

TypeScript checks assignments against the current realm and supported executions when saving a client. It returns HTTP 400 for invalid bindings and protects assigned flows from deletion and incompatible execution changes. Clear or move each assignment before removing the flow. Java returned HTTP 500 in the deletion check for an assigned flow. Keep Kerberos executions disabled when copying a browser flow. TypeScript preserves these entries on round-trip. Active Kerberos authentication is a roadmap item.

Full realm import maps source flow IDs to the destination’s built-in and custom flows by alias. Partial client imports use IDs from the destination realm. The [transfer workflow](../test/realm-roundtrip.mjs) checks custom browser and direct grant bindings in both directions.

### Conditional sign-in rules

The [configuration example](../SIGN-IN.md#require-an-authenticator-for-a-sensitive-scope) shows how to request OTP for a particular client scope. Conditions inside **Forms** apply during password sign-in. A successful SSO cookie skips that alternative. A required access check at the browser flow root also applies on SSO.

The [shared comparison](../test/conditional-flow-contract.mjs) combines an inherited realm role, an attribute on a parent group and an optional or default scope. **Deny access** returns HTTP 401 and renders the configured message on both the login page and the password grant endpoint. The [Chrome check](../scripts/otp.mjs) checks the same account twice, once with the OTP-triggering scope and once with that scope omitted. The server evaluates client scope conditions using the requested scopes and assigned defaults before selecting claims for the token.

The [subflow comparison](../test/subflow-contract.mjs) checks `conditional-sub-flow-executed` against Java. A rule can require a previous subflow to have completed successfully or select the fallback path when that subflow was skipped or missing. Each sign-in evaluates results in execution order within its own top-level flow.

The [local checks](../test/conditional-flow.test.mjs) cover dotted client and role names, negation, group membership changes, SSO and device redemption. TypeScript keeps an active challenge mandatory when the user's roles change and checks newly applicable rules before session creation. Regular expressions match the whole attribute value using RE2JS. Java supports additional regular expression syntax.

**Compatibility change.** Password and service account grants accept omitted scopes, repeated names and trailing spaces. An explicitly empty scope, a leading space before a name or consecutive spaces between names produce `invalid_scope`. Clients can omit the field to use their defaults.

### Conditional OTP Form

The [setup guide](../SIGN-IN.md#choose-when-users-need-an-authenticator-code) shows how to add `auth-conditional-otp-form` to a browser flow. The execution also works in an identity provider’s post-login flow. For users with an enrolled authenticator, the first matching rule determines the outcome.

| Order | Configuration keys | Decision |
| --- | --- | --- |
| 1 | `otpControlAttribute` | Read the first value of the named user attribute, trim whitespace and recognize `skip` or `force`. Restrict edits to administrators. |
| 2 | `skipOtpRole`, `forceOtpRole` | Check the skip role first. A role can be a realm role or a client role written as `clientId.role`. Effective roles include inherited memberships. |
| 3 | `noOtpRequiredForHeaderPattern`, `forceOtpForHeaderPattern` | Match a complete `Name: value` pair, ignoring case. A trusted proxy can supply a skip match. A force match applies on any connection. |
| 4 | `defaultOtpOutcome` | Use `skip` to continue or `force` to ask for a code. The default is `force`. |

For **first-time setup**, Keycloak evaluates the realm’s conditional OTP configurations together. A force vote from any policy can require enrollment, including a policy attached to another flow. Within a policy, a matching force role can require setup even when the user attribute says `skip`. With an enrolled device, the user attribute takes precedence. A separate assigned `CONFIGURE_TOTP` action also requests setup.

For a proxy deployment, use `KC_PROXY_HEADERS=forwarded` or `KC_PROXY_HEADERS=xforwarded` with a comma-separated `KC_PROXY_TRUSTED_ADDRESSES` list of IP addresses or CIDR ranges. The embedded options are `proxyHeaders` and `proxyTrustedAddresses`. These settings control eligibility for header-based OTP exemptions. The server checks the immediate network peer. Configure the proxy to overwrite the policy header with a verified value and restrict direct access to the listener.

TypeScript uses RE2-compatible expressions and checks them when saving the configuration. Java uses Java regular expressions. The TypeScript login stores the header decision for the account and execution so later consent and device requests can reuse it. Header contents stay on the original request. Only a successful OTP challenge contributes its configured authentication method reference to the token.

Run `npm run test:conditional-otp` for the [browser comparison](../scripts/conditional-otp.mjs) and add `-- --trusted-proxy` to test an explicitly trusted loopback peer. Set `KEYCLOAK_HOME` to a dedicated Java 26.8.4 installation and run `npm run test:java -- --conditional-otp` with the optional `--trusted-proxy` flag. The [local tests](../test/conditional-otp.test.mjs) also cover device approval, copied configurations and token claims.

### Authentication assurance and step-up

The [setup guide](../SIGN-IN.md#ask-for-a-stronger-sign-in) builds a browser flow with separate password and OTP timers. OpenID Connect discovery advertises numeric levels from the realm browser flow and names from the realm’s `acr.loa.map`. A client can supply its own map, set `default.acr.values` with `##` between choices and set `minimum.acr.value` to constrain requests.

The [shared workflow](../test/assurance-contract.mjs) checks optional `acr_values`, essential `claims.id_token.acr`, client overrides, access and ID tokens, introspection and refresh against Java Keycloak 26.8.4. Essential choices take precedence. The lowest eligible alternative sets the requested level. A successful response can report a higher requested alternative when the user has completed it. Choose an essential level within the flow’s reach. A higher requirement produces HTTP 400. A silent request that needs fresh authentication returns `login_required`. A required enrollment can return `interaction_required`.

The [Chrome workflow](../scripts/assurance.mjs) covers first-time enrollment, reuse, forced sign-in and OTP-only step-up. Credential actions use the level assigned to the credential in the browser flow. A user with a password can enroll a first authenticator. Adding a second requires the configured OTP level. The [local tests](../test/assurance.test.mjs) also exercise credential removal, expiration boundaries, concurrent grants, changes during an open form and server restarts.

**Upgrade behavior.** Migration `056-authentication-levels` keeps existing grants at the previous default level of 1. New grants record the achieved level. In an ordinary flow, active authentication produces `1` and cookie-only authentication produces `0`. A step-up flow can reuse a recorded level through the last second of its configured lifetime. A zero-second lifetime limits that verification to the current request. An expired lower level ends reuse of higher levels.

**Request isolation.** TypeScript records the requested names and achieved level for each grant. Refreshing an earlier password grant after a later step-up preserves its password level. In the Java comparison, a subsequent request from the same client could inherit an earlier essential `acr` choice when it omitted `claims`. Sending `claims={}` with the new `acr_values` gave the same lower selection on both servers.

### Recent authentication

The [configuration guide](../SIGN-IN.md#set-the-sign-in-age-for-account-changes) shows how to set the sign-in age for application-initiated actions. The default age is 300 seconds. At the boundary a sign-in exactly 300 seconds old still qualifies. Zero always requests a new sign-in. With `prompt=none`, an action that needs a form returns `interaction_required`. A request that needs a new sign-in returns `login_required`.

The `039-session-authentication` migration adds the original authentication time to new sessions. Existing sessions retain ordinary SSO. The first action or explicit age check on a legacy session asks for a fresh sign-in, since the earlier stored timestamp records grant creation. The server checks the browser cookie, session, current policy and request age again when a form is submitted. Restart the action if the window closes while editing. Online grants retain the original session lifetime across SSO.

**Behavior changes.** Recent authentication can open account forms directly. Interactive password changes retain other sessions by default. Selecting **Sign out of other sessions** keeps the current browser sign-in and ends the others. Password recovery through an email link continues to end previous sessions.

Run `npm run test:action-age` for the [shared Chromium workflow](../scripts/action-age.mjs). It checks password changes, policy precedence, time preservation, silent requests and cancellation of password, profile, authenticator and passkey setup. The [local tests](../test/action-age.test.mjs) cover migration, refresh, exact time boundaries, session termination, changes to an open form’s policy and required actions. The account console checks cover email changes and cancellation of passkey removal.

### Authenticator apps

The [setup guide](../SIGN-IN.md#configure-authenticator-apps) covers time-based and counter-based authenticators. Run `npm run test:otp` for the [Chromium comparison](../scripts/otp.mjs). It uses an eight-digit SHA-256 HOTP device starting at counter 7 and an eight-digit SHA-512 TOTP device with a 60-second period. The same workflow checks the recovery code prompt after OTP enrollment, account registration metadata and explicit TOTP reuse.

**Upgrade behavior**. The `038-otp-policy` migration keeps existing provisioning keys and derives public credential metadata from each stored authenticator. New and upgraded realms default to `otpPolicyCodeReusable: false`. Select `true` for the earlier time-based reuse behavior. Users choose whether to sign out other sessions during enrollment. The account API now advertises `CONFIGURE_TOTP` through `createAction` in place of `updateAction`.

Each successful TOTP verification records a keyed fingerprint scoped to the credential. Its lifetime in seconds is `period × (2 × lookAheadWindow + 1)`. Enrollment records the first use in the same transaction as the device. HOTP verification uses a conditional database update to advance the counter once. The [local tests](../test/otp.test.mjs) cover concurrent SQLite workers, restarts, migration, expiry, device labels, cancellation and session choices.

The realm accepts 6, 7 or 8 digits, SHA-1, SHA-256 or SHA-512, periods of 1–300 seconds and windows of 0–10 steps. TOTP checks both sides of the current time step. HOTP checks from the stored counter through the end of the window. The admin and account APIs expose the method, algorithm, digit count, period and counter as credential data. Keep the database and backups private because verification uses the original device keys.

### Recovery codes

The [setup guide](../SIGN-IN.md#give-users-a-backup-sign-in-method) covers enrollment, replacement and configuration. The `037-recovery-codes` migration adds the remaining count, registers the required action and adds the disabled execution to the built-in browser flow. Existing custom flows keep their prior steps and bindings.

Each user can have one active set of 12 codes. The sign-in page requests a numbered code and accepts both hyphenated and continuous forms. The next position advances in the same transaction that consumes the code. New sets use Java Keycloak’s SHA-512 representation. Existing sets retain their original ID-bound hash format until replacement. The pending setup ticket holds a fingerprint of the list. The admin API exposes the algorithm and counts. The account endpoint also reports usage and low-code warnings.

Run `npm run test:recovery -- --exhaust` for the [Chromium comparison](../scripts/recovery-codes.mjs). It checks setup, application-initiated rotation, warnings and replacement after the last code against Java 26.8.4 or TypeScript. The TypeScript run checks the numbered download as well. The [local suite](../test/recovery-codes.test.mjs) covers concurrent sign-ins, independent SQLite workers, restart, setup cancellation, OTP selection, external sign-in and migration. Recovery codes apply to interactive authentication. Direct grants retain their configured OTP policy.

### Verification method selection

The [method picker](../SIGN-IN.md#let-users-choose-a-verification-method) supports OTP, WebAuthn and recovery codes in local browser flows and provider post-login flows. The [Chromium comparison](../scripts/broker-post.mjs) uses the same user journey with Java 26.8.4 and TypeScript. It checks both directions of switching, the default method after credential reordering and selection of a second authenticator app. Each eligible method appears once in stored credential order. The OTP page shows individual device labels and submits `selectedCredentialId`. A form submission that omits this field uses the first OTP credential. This change applies to interactive login.

**Try another way** uses the `tryAnotherWay` form field. Method selection submits the execution ID through `authenticationExecution`. Each choice receives a fresh form and WebAuthn challenge when applicable. The server rechecks the available choices and the existing sign-in proof. The [selection tests](../test/factor-selection.test.mjs) cover the OTP retry count, required steps inside a selected broker subflow, changed choices and device ordering.

### LDAP user federation

[Connect a directory](../DIRECTORY.md#connect-a-read-only-ldap-directory) using the LDAP user storage component with `importEnabled=true` and `syncRegistrations=false`. The default edit mode is `READ_ONLY`. The server connects only to endpoints approved at startup. Choose LDAPS or enable `startTls` on an `ldap://` endpoint. Use plain LDAP only for loopback testing. Search can use a service account or anonymous access. Component reads and realm exports mask the service account password. A restored provider with a masked credential stays disabled until an administrator supplies the credential and enables it.

The [shared directory workflow](../test/ldap-contract.mjs) ran on Java Keycloak 26.8.4 and this server with `inetOrgPerson`, `uid` and `entryUUID`. It checks the admin client, connection and authentication tests, directory controls, extensions and features from the root DSE, a page size of one, username and email sign-in, authorization code flow with PKCE, UserInfo, read-only profile and password behavior, export masking and account lifecycle. A successful first password sign-in can import a user on demand.

In [`UNSYNCED` mode](../DIRECTORY.md#keep-ldap-changes-local-with-unsynced), both servers keep profile and password changes local. The shared workflow checks mapper defaults, admin edits, account profile permissions, signed token claims, full sync and rediscovery by the original directory email. It also verifies password reset, browser password changes, switching modes, removing the local password and signing in after unlinking. The [integration tests](../test/ldap-integration.mjs) cover password history, persistence across restart, live field settings, provider disablement and directory outages. The linked account requires a valid LDAP identity even when the local password takes precedence.

[Admin user searches](../DIRECTORY.md#find-directory-users-before-synchronization) can also import users. The shared workflow compares local-first pagination with a one-entry LDAP batch, skipped matches, repeated reads, multiword prefix searches, wildcards, quoted terms, name and email filters, mapped text attributes and direct ID, username and email lookups. The count endpoint normally reports locally stored matches. Explicit username and email lookups can populate local storage during a count. An ordinary list request includes local matches and imports directory results up to the end of the requested page. The order of new matches follows each provider’s response. Later requests use the local username ordering for imported users.

The [local search tests](../test/admin-user-search.test.mjs) cover date boundaries, service accounts, custom profile fields and linked identity filters. Live directory checks cover disabled providers, provider priority, overlapping directories, user filters, local username and email conflicts, and stable IDs across renames. Directory searches use the configured LDAP base, scope, object classes and custom user filter. Each new entry has its own savepoint so an ownership conflict leaves other matches available. During a directory outage, local storage and the remaining providers can still supply a partial list.

Full sync upserts entries by stable directory ID. Changed sync uses the creation and modification timestamp mappers from the start of the last successful run. These default to `createTimestamp` and `modifyTimestamp`, or `whenCreated` and `whenChanged` for Active Directory. Keep the directory and application clocks synchronized. Synchronization updates the entries it receives. Directory password sign-in requires a live bind. Imported users also receive a live identity check during session creation and token use. An administrator can disable a provider to sign out its linked users. Scheduled jobs claim a provider in the database and renew ownership before refreshing definitions and processing each user page. With `ldapSyncIntervalMs: 0`, call `server.runLdapSync()` to process due jobs.

Both Java and TypeScript refresh group and role definitions before full and changed-user imports. The shared workflow verifies nested groups, mapped and local attributes, selective group cleanup, realm and client roles and zero user counts when only definitions change. It also checks that mapper edits, priority changes and clearing imported users preserve the incremental cutoff. A full sync leaves missing accounts for validation on access.

TypeScript applies the definition changes in one transaction over a single LDAP connection. The [failure and recovery test](../test/ldap-integration.mjs) removes a mapper’s destination group, checks that earlier role creation and group cleanup roll back on manual and scheduled runs, then repairs the configuration and verifies a successful retry. A change to the directory source resets the incremental cutoff.

[Live attribute mappers](../DIRECTORY.md#choose-which-ldap-attributes-to-read-live) use `always.read.value.from.ldap` per field. The server requests those fields with the stable ID check and reuses the result within a request. The Java and TypeScript workflow compares admin reads, account profile updates, UserInfo, token previews and signed access and ID tokens. It checks repeated sign-in, refresh, multivalued attributes, removal of a directory value, switching back to stored values, a full sync and a move with the same directory ID. The SQLite restart check inspects the saved user directly. The new distinguished name persists alongside the last synchronized profile. A local edit to an unrelated field preserves that profile.

[Binary attribute and GUID checks](../DIRECTORY.md#map-binary-ldap-attributes-and-directory-guids) use the same UnboundID fixture on Java 26.8.4 and TypeScript. The fixture defines octet-string equality for `objectGUID` and `guid`. Both servers read the same 16 bytes as `33221100-5544-7766-8899-aabbccddeeff` for Active Directory and `00112233-4455-6677-8899-aabbccddeeff` for eDirectory. The workflow checks Base64 fallback, multiple photo values, removal, signed access and ID tokens, refresh, UserInfo, changed-user sync, disablement and re-enablement.

The TypeScript checks also cover lookup by `LDAP_ID`, bidirectional group membership, renames, malformed identifiers, local profile edits, restart persistence and the `UNSYNCED` account status setting. A paged check uses mixed-case attribute names, GUIDs beginning with a UTF-8 byte order mark and a 256 KiB photo. The [fixture](../test/fixtures/DirectoryFixture.java) models these fields on a local LDAP server. Native Active Directory and eDirectory deployments remain separate validation targets.

[Full names](../DIRECTORY.md#import-a-full-name-from-one-ldap-field) use `full-name-ldap-mapper`. The shared workflow verifies the `cn` naming defaults, changing the source to `displayName`, exact first and last name queries, multiword and single-word names and preservation of imported values when the source disappears. On both servers, substring filters on a composite name return HTTP 400.

[Fixed attributes](../DIRECTORY.md#assign-a-fixed-value-to-directory-users) use `hardcoded-attribute-mapper`. The same workflow changes a department between imports and compares the saved profile with UserInfo, signed tokens from password and browser sign-in, and refreshed tokens. It also checks `enabled` and `emailVerified`, refresh denial and removal of the mapper. TypeScript checks cover masked realm transfer and the effect of directory availability and user filters on an explicit enablement rule. Fixed account flags accept `true` and `false`. Username and email stay under the directory identity mappers.

[Missing user validation](../DIRECTORY.md#choose-how-to-handle-missing-directory-users) uses the stable ID, provider, realm, object classes, user search filter and configured scope. With the default `removeInvalidUsersEnabled=true`, a confirmed miss removes the import and its sessions. With `false`, the account appears disabled until the original directory ID returns. A disabled provider also projects a disabled account. Ordinary user counts stay local. User lists validate the selected page. A failed directory bind, referral, ambiguous identifier or lookup error preserves the import.

The shared Java 26.8.4 workflow moves a user outside the configured subtree, checks admin reads and password and refresh grants, then restores the original entry. It compares removal, temporary disablement and restoration. The TypeScript server rechecks missing IDs under the provider lock before cleanup. A replacement entry with the same name gets a fresh local identity and separate local grants. During a directory outage, Java and TypeScript return HTTP 400 with `invalid_grant` and `User disabled` at refresh. Both preserve the local record.

The [group mapper](../DIRECTORY.md#map-ldap-groups-and-inherited-roles) supports `READ_ONLY` and `IMPORT` on a read-only provider. The shared workflow compares paged group sync counts, nested paths, text attributes, local grants and reverse member lists. It moves a directory membership between two users and checks the parent role in signed access tokens after refresh and fresh sign-in. One-time imports remain local across repeated user syncs. The workflow also exercises a separate group subtree with cleanup enabled. Reverse sync returns zero changes for these read-only modes.

The default retrieval strategy matches the group’s `member` attribute against the user DN. For flat UID membership, set `membership.attribute.type` to `UID`, select the group attribute with `membership.ldap.attribute` and the user identifier with `membership.user.ldap.attribute`. For user-side memberships, choose `GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE` and set `memberof.ldap.attribute`. Use `groups.ldap.filter` to restrict group selection. Preserving the group hierarchy requires DN membership and a single parent per subgroup. The mapper validates the tree before saving it. Live role checks use the linked user’s stable LDAP ID and follow the user’s group ancestors within one request.

The [role mapper](../DIRECTORY.md#map-ldap-entries-to-realm-and-client-roles) targets the realm or a client by its public client ID. The shared Java workflow checks filtered imports, repeat sync counts, direct and effective grants, role member lists, local role edits, missing clients and preservation of composite roles. It verifies signatures and issuer on tokens after sign-in and refresh, including a client with restricted role scope. Moving the LDAP membership removes the live grant from the next token and preserves independent local and one-time grants. Already issued tokens retain their original claims. A missing target client yields zero sync changes. When the test directory stops, live role evaluation returns HTTP 503 and refresh returns HTTP 400 with `invalid_grant`. Local account lookups remain available.

Use `LOAD_ROLES_BY_MEMBER_ATTRIBUTE` for DN or UID membership, or `GET_ROLES_FROM_USER_MEMBEROF_ATTRIBUTE` with `memberof.ldap.attribute` for links stored on the user. Direct grant lists and effective role checks share one membership lookup per user per request. Role and group member lists can discover and import matching users before the first synchronization. Local grants appear first. Directory results follow provider priority and directory response order. For a fixed role or group, the shared checks verify configuration against existing targets, membership on linked users, inherited permissions, protection against local removal and cleanup when the mapper is deleted.

[Recursive Active Directory membership](../DIRECTORY.md#resolve-nested-active-directory-memberships) uses the server-side matching rule `1.2.840.113556.1.4.1941` for group and role retrieval in both directions. The [test directory](../test/fixtures/DirectoryFixture.java) implements this rule over live DN links and delegates the search base, filters and paging to UnboundID. The same tests on Java Keycloak 26.8.4 and TypeScript exercise nested links across organizational units, local-first pagination, discovery before sync, role filters, signed access tokens and revocation on refresh. Native Active Directory testing remains a separate deployment check.

TypeScript tests cover tree and flat group layouts, binary user identifiers, repeated paths, cycles, local ownership conflicts, one-time imports and a directory that rejects the requested matching rule. Reverse member lookups use the configured user base, object classes and user filter. A direct DN lookup compares the complete DN so two branches can safely share a relative name.

The [live integration checks](../test/ldap-integration.mjs) cover TLS trust, password rotation, renamed accounts, incremental imports, conflicts, persistence, first-login memberships, UID and user-side group attributes, cycles, missing groups, multiple parents and two servers sharing SQLite. Additional checks cover isolation between same-named roles, a 105-role paged sync and user-side role lookup. On SQLite, PostgreSQL and MySQL, two servers discover the same user concurrently through user searches and nested role member lists and return one matching ID. They also compete for a scheduled import of users, groups and roles, resolve a shared role at first sign-in using one role ID and report the same missing account during concurrent cleanup. A competing import can restart the whole search up to three times so paging uses a fresh view of local accounts. Use a JDK, OpenSSL and the [UnboundID LDAP SDK 7.0.3](https://repo.maven.apache.org/maven2/com/unboundid/unboundid-ldapsdk/7.0.3/) for these optional local checks.

```sh
export LDAP_TEST_JAR=/path/to/unboundid-ldapsdk-7.0.3.jar
npm run test:ldap
node --test test/ldap-integration.mjs
```

Set the [reference variables](#compare-with-java) to run the shared workflow against a local Java server. For [SQL checks](#sql-checks), set `LDAP_TEST_JAR` alongside the dedicated test database settings. The verified mapper scope covers text and binary user attributes, directory GUIDs, Active Directory account enablement, full names, fixed profile values and account flags, direct and recursive group memberships, realm and client roles and fixed group and role grants. Additional targets include directory writes, direct directory access with local imports disabled and Kerberos.

### External identity providers

The provider API stores settings for `oidc`, `keycloak-oidc`, `saml` and `jwt-authorization-grant`. The `types` field describes the upstream provider family. Browser sign-in supports `oidc` and `keycloak-oidc` with explicit endpoints, authorization code flow, S256 PKCE, a signed ID token, and optional UserInfo. The [client authentication settings](#upstream-client-authentication-and-verification) cover shared secrets, signed JWTs and public clients. Upstream SAML support covers provider settings, metadata import, service provider descriptor export and browser sign-in. Protect the database and backups as sensitive material because provider configuration includes credentials. Settings with vault expressions and administrative role mapping require additional implementation.

The admin API imports discovery JSON or SAML XML from a multipart file or a URL. Local URLs resolve directly against enabled realms. External downloads use `identityProviderOrigins`, a five-second timeout, a 256 KiB limit and direct responses. The XML parser additionally limits input to 131,072 characters. Review the returned settings and signing certificates before saving a provider. For malformed metadata, the server returns HTTP 400.

Administrators with `view-identity-providers` can inspect the mapper catalog and export a SAML descriptor. Import, certificate upload and signing key refresh require `manage-identity-providers`. Refresh loads a public signature key set for the configured provider. Each server caches up to 128 key sets for five minutes, scoped to the realm, provider, issuer and key URL. A failed refresh returns `false` and preserves the previous set until expiry.

Browser callbacks use a short-lived, single-use state record and a browser cookie. The server checks the provider settings, original application redirect and identity link before continuing. Distinct provider origins require an explicit allowlist. The authorization server, JWKS and UserInfo endpoints must share the issuer origin. Users with matching local email addresses authenticate locally to link accounts. Issuer, client ID and key endpoint changes for linked providers require a new provider.

For SAML, the broker sends an authentication request by POST or Redirect. The upstream provider can return either binding or a [SAML artifact](#saml-artifact-binding). The broker validates a supported RSA signature over the response or assertion against the configured signing certificates, including during certificate rotation. Signature verification always applies. Set `wantAssertionsSigned=true` to require an assertion signature. The broker checks both signatures when both are present. It verifies the issuer, destination, request ID, recipient, audience, bearer confirmation and validity times. A browser POST continues on the destination origin so the sign-in cookie keeps its SameSite=Lax setting.

The [SAML broker tests](../test/saml-broker.test.mjs) cover first sign-in, account matching, repeated sign-in, certificate rollover, provider changes and required signatures. The default principal is the NameID. A stable attribute can identify the user through `principalType=ATTRIBUTE` or `FRIENDLY_ATTRIBUTE` and `principalAttribute`. Linked providers keep their entity IDs, NameID policy and principal selection stable. The current profile supports service-provider-initiated sign-in with a single signed or response-authenticated assertion, optional [assertion encryption](#assertion-encryption) and simple attribute values. Further work includes unsolicited responses and upstream single logout.

The [username templates](../PROVIDERS.md#choose-usernames-for-linked-accounts) run before account lookup. OpenID Connect resolves nested claims and treats a backslash before a dot as a literal dot in a claim name. SAML keeps the original NameID available when a separate attribute supplies the principal. The [OpenID Connect workflow](../scripts/broker.mjs) checks the same names and identifiers with Java and TypeScript destinations. The [SAML workflow](../scripts/saml-broker.mjs) checks all three targets against Java and TypeScript issuers.

Each provider accepts one username template per target. Missing template inputs stop sign-in. The browser checks the mapper configuration again at the callback and at local confirmation. A change requires a fresh sign-in. Once accounts are linked, changing their ID template requires a new provider. A unique fingerprint of the original upstream subject also binds each mapped ID to its source. The `034-broker-subjects` migration initializes that fingerprint from existing subject keys. An administrator-created link receives its fingerprint on the first successful upstream sign-in. The [upgrade test](../test/broker-mappers.test.mjs) checks the existing link after restart.

The attribute mappers process OpenID Connect claims, SAML attributes by name or friendly name, and hardcoded attribute values. The browser workflow checks the surname-to-first-name mapping. The provider can retain a verified ID token for [upstream logout](#upstream-openid-connect-browser-logout). Additional mapper families and general upstream token retrieval remain separate work.

[Role and group mappers](../PROVIDERS.md#assign-roles-and-groups-at-sign-in) support hardcoded assignments, individual claim or attribute rules for roles, and advanced conditions for roles and groups. Advanced rules require a nonempty list of key and value pairs. Each pair must match, including repeated keys. Regular expressions use RE2 syntax and match the full value. SAML rules accept attribute names and friendly names. Local targets include realm roles, client roles and nested realm groups. The broker checks administrative roles, composites and group ancestry at the time of assignment. Organization membership uses its own enrollment flow.

For Keycloak OpenID Connect, conditional access rules check the signed access token first, followed by ID token and UserInfo claims. The broker verifies the access token signature with the configured ID token algorithm and issuer keys, checks the issuer, subject, expiry, authorized party and Bearer token type, and uses this token alone for External Role to Role. Generic OpenID Connect rules use ID token and UserInfo claims. Profile review and account linking carry the resulting decisions until confirmation.

The [shared browser checks](../test/broker-access-contract.mjs) exercise `IMPORT`, `FORCE`, and overlapping conditions. A matching active rule keeps the direct grant regardless of mapper order. Java 26.8.4 can remove a hardcoded grant when a conditional mapper for the same role runs later. TypeScript preserves that grant. The [mapper tests](../test/broker-access.test.mjs) also cover inherited sync settings, legacy claim updates and array conditions.

[User session notes](../PROVIDERS.md#share-a-sign-in-value-with-an-application) support matching string claims and hardcoded values. The `036-session-notes` migration adds a nullable column to existing sessions. The server persists the selected notes with their session, carries them through profile review and consent, and makes them available during browser single sign-on and offline renewal. A new local login starts with its own notes. For a matching local email, account confirmation retains the provider alias and broker username. Application-initiated linking carries fixed and synchronized mapper values into the resulting session. The protocol mapper checks reserved internal note names at configuration and issuance.

OpenID Connect applications can select regular and lightweight access tokens, ID tokens, UserInfo, the token response and introspection individually. Nested paths and escaped dots work with string, boolean, integer, safe long and JSON values. UserInfo inherits the ID token setting and introspection inherits the access token setting when their switches are omitted. Introspection evaluates current protocol mappers for existing grants. The browser comparison removes a mapper and checks its effect on introspection of the original access and refresh tokens. SAML applications choose individual notes for assertion attributes. Run `npm run test:broker -- --notes` for the [browser comparison](../test/broker-notes-contract.mjs) and see the [persistence tests](../test/session-notes.test.mjs) for review and offline restart coverage.

The [first sign-in review](../PROVIDERS.md#review-a-profile-on-first-sign-in) supports the built-in flow and copies with the same creation and verification steps. The Review Profile execution uses `update.profile.on.first.login` with `missing`, `on` and `off`. The server validates the mapped profile before user creation and retains editable values on a retry. A pending review is bound to the browser and the current provider, mappers, review mode and profile settings. A matching email requires authentication as the local user. The TypeScript flow uses local reauthentication for link confirmation. Email-only linking and additional execution trees remain further work.

The `035-first-broker-login` migration adds the flow to existing realms. The [review tests](../test/broker-review.test.mjs) cover migration, copied flow transfer, repeated submissions, overlapping reviews and changes to the provider or flow while the form is open. The [SAML tests](../test/saml-broker.test.mjs) exercise a missing surname and verify the resulting link.

[Provider post-login flows](../PROVIDERS.md#require-a-second-factor-after-external-sign-in) apply to new and returning OpenID Connect and SAML identities. External sign-in uses the provider’s selected flow. Leaving the setting empty skips local browser factors. Local password sign-in and confirmation of a matching local account retain the realm browser checks.

Basic flows support required OTP, WebAuthn and recovery codes, credential-ordered alternatives, nested conditional checks, Allow access and Deny access. Conditions cover enrolled authenticators, previously used credential types, effective realm and client roles, scopes requested by the local application, the outcome of an earlier subflow, and user or inherited group attributes. Regular expressions use full-value RE2 matching. A skipped conditional branch needs a successful sibling for sign-in to complete. Further work includes additional authenticator types and custom Java extensions.

The server checks the provider configuration, flow and account link again before accepting a factor and before issuing a session. Renaming a flow updates provider bindings. Select a replacement before deleting a bound flow. The [browser comparison](../scripts/broker-post.mjs) covers Java 26.8.4 and TypeScript. [Local tests](../test/post-broker.test.mjs) exercise profile review, enrollment changes, provider events and conditions on mapped roles and group attributes. The [SAML suite](../test/saml-broker.test.mjs) verifies enrollment and a returning challenge for the same subject.

Event history records selected authentication and profile actions and successful administrative writes. Detail capture uses an allowlist of ordinary fields. Java supports additional event types, provider integrations and richer event representations. The TypeScript implementation applies the realm retention window to both histories.

The [language guide](#language-selection-and-fallback) describes how realm messages, bundled translations and saved user preferences work together.

### Upstream client authentication and verification

For `oidc` and `keycloak-oidc` connections, the [broker example](../PROVIDERS.md#authenticate-the-broker-with-a-signed-jwt) configures the client registered with the upstream issuer. The broker uses S256 PKCE with all six authentication methods.

| `clientAuthMethod` | Token endpoint authentication |
| --- | --- |
| `none` | Public client with its client ID |
| `client_secret_post` | Client ID and secret in the form body |
| `client_secret_basic` | HTTP Basic with form-encoded client ID and secret |
| `client_secret_basic_unencoded` | HTTP Basic using the original UTF-8 credentials |
| `client_secret_jwt` | Client assertion signed with the shared secret. The default is HS256. HS384 and HS512 are also supported. |
| `private_key_jwt` | Client assertion signed with the active realm key. The default is RS256. The configured realm signing algorithms include RSA, RSA-PSS, ECDSA and EdDSA. |

Each assertion has a unique ID, one audience, issue and expiry times and the client ID in both `iss` and `sub`. The default audience is the configured token endpoint. The broker sends the assertion, its type and the client ID in the form. The [local tests](../test/broker-auth.test.mjs) verify those fields, the optional RSA certificate thumbprint, key rotation during sign-in, an ECDSA assertion, the three HMAC algorithms and masked secret updates.

The [key settings](../PROVIDERS.md#verify-the-upstream-provider-with-a-fixed-key) select a remote JWKS, a fixed SPKI public key or a fixed public JWKS. Setting `validateSignature=true` requires the selected URL or public key when saving the provider. For a fixed source, the broker verifies signatures locally and `reload-keys` returns `false`. The server checks ID token signatures on every sign-in. A signed UserInfo response must pass signature, subject, issuer and audience checks with the configured provider. The [shared logout comparison](../test/broker-logout-contract.mjs) verifies both fixed formats with Java Keycloak 26.8.4.

The [Chrome workflow](../scripts/broker.mjs) accepts `--private-key-jwt` or `--client-secret-jwt`, `--fixed-key` or `--fixed-jwks`, and `--signed-userinfo`. With a Java reference, `--external` uses Java as the issuer and `--typescript-issuer` uses Java as the broker. The PostgreSQL and MySQL workflows also exercise both signed client methods with fixed keys.

### Provider selection and silent sign-in

The built-in browser flow includes **Identity Provider Redirector** at priority 25. A copy can set `defaultProvider` to the provider alias. An application hint takes precedence, including an empty hint that selects local sign-in. Disabling the execution turns off automatic routing while the login form still offers visible providers. Missing and disabled provider aliases fall back to local sign-in.

**Upgrade behavior.** Migration `055-provider-redirector` adds the execution to existing built-in browser flows. The [migration test](../test/provider-redirector.test.mjs) checks that custom flows keep their bindings and execution IDs. For a custom browser flow created before this migration, add the redirector as an alternative execution to enable automatic routing with `kc_idp_hint`.

The [request tests](../test/broker-request.test.mjs) cover direct, pushed and signed OpenID Connect requests and provider selection on the local page. The broker forwards values selected by the provider, including literal custom parameter names, `acr_values`, `claims`, `display` and `resource`. It generates its own client and callback parameters, state, nonce and PKCE challenge. Dedicated switches control `login_hint`, the resolved locale and `max_age`. Custom names use letters, digits, periods, underscores, hyphens and tildes. Each custom name and value supports up to 2,000 UTF-16 code units.

When `passMaxAge` is active, the broker uses the ID token’s numeric `auth_time` and checks the requested maximum age before fetching UserInfo. TypeScript requires a nonnegative whole second at or before the current time. With a maximum age, the claim is required. When the request omits the maximum age, the local sign-in time can stand in for an absent claim. The local session keeps a separate start time for expiration and administrative listings.

For `prompt=none`, an eligible local session takes precedence. OpenID Connect providers opt in with `acceptsPromptNoneForwardFromClient=true`. TypeScript also requires a compatible provider prompt to keep this path silent. Pending profile review, local link confirmation, additional verification, required actions, organization choices and consent return `interaction_required` to the application.

Run `npm run test:broker-review -- --parameters --redirector --claims` against either server. The [Chromium workflow](../scripts/broker-review.mjs) checks provider selection, encoded application values, silent sign-in and required interaction. It redeems codes in both realms and compares the original authentication time with the brokered and subsequent local ID tokens.

### Upstream claim and profile checks

The [claim filter](../PROVIDERS.md#require-an-id-token-claim-at-sign-in) runs on additional claims in the signed ID token for both `oidc` and `keycloak-oidc`. Dots in the name are literal. The JWT fields `jti`, `exp`, `nbf`, `iat`, `iss`, `aud`, `sub`, `typ` and `azp` are outside this set. A mismatch returns the localized HTTP 502 broker error and records `IDENTITY_PROVIDER_LOGIN_ERROR` when event recording is enabled.

TypeScript checks an enabled filter when saving the provider. It accepts names of 1–512 UTF-16 code units and RE2 expressions up to 4,096 units. The matcher accepts strings, numbers and booleans, individually or as direct array members. Java can stringify composite values. TypeScript skips objects, nested arrays and nulls.

A generic provider with `isAccessTokenJWT=true` and every Keycloak provider must supply a signed access token from the configured issuer. The broker checks expiry, matches the subject against the ID token and checks `azp` against the client ID when present. Keycloak access tokens also require `iat`, `azp`, a `typ` claim of `Bearer` and the configured ID token signing algorithm. Generic providers that use opaque access tokens can leave `isAccessTokenJWT` disabled.

UserInfo supplies the profile names when available. If both given and family names are absent, the broker splits `name` at the final space. The username falls back from `preferred_username` to email and then subject. The [profile tests](../test/broker-profile.test.mjs) also check that name fallbacks leave the original mapper inputs intact.

The selected email comes from UserInfo when present and otherwise from the ID token. A UserInfo verification flag applies to its own address. If that flag is absent, the broker can use the ID token flag when the addresses match ignoring case or when the ID token omits email. With `trustEmail` enabled, a new or changed provider address defaults to verified when the provider omits its verdict. On a returning sign-in, `IMPORT` preserves the local status. With trust enabled, `FORCE` applies an explicit verdict even to an unchanged address and preserves its status when the verdict is absent.

The [profile workflow](../scripts/broker-review.mjs) with `--claims` compares these sign-in decisions with Java Keycloak 26.8.4. In the [organization workflow](../scripts/broker.mjs), `--unverified-email` uses a trusted provider that reports an unverified guest address. With TypeScript as the broker, membership stays pending until the guest completes local verification.

## Further work

The compatibility target includes the full admin and account APIs, additional authentication providers and flow conditions, hardware authenticator testing, additional identity provider flows and mappers, additional LDAP modes and Kerberos, extended SAML support, extended UMA flows, offline bulk migration, additional event types, session policies, external key stores, additional cache and transaction metrics and distributed deployments. Validate each area with upstream clients, the Java server and deployment-level checks before relying on it.

Further rotation comparisons include clustered session caches and failover between database replicas.
