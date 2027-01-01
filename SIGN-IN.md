# Registration, sign-in and user management

[Project overview](README.md) · [Quick start](README.md#quick-start) · [CLI](README.md#command-line) · [Features](FEATURES.md) · [Guide](GUIDE.md)

- [Registration and sign-in](#registration-and-sign-in)
- [Email verification and password recovery](#email-verification-and-password-recovery)
- [Lifecycle workflows](#lifecycle-workflows)
- [Search and move realm groups](#search-and-move-realm-groups)
- [Organizations](#organizations)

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

The same method picker works in [external sign-in flows](PROVIDERS.md#require-a-second-factor-after-external-sign-in). Set each method to `REQUIRED` when users must complete both steps.

### Give users a backup sign-in method

Recovery codes give users a backup sign-in method for times when they lose access to their phone or security key. Each set contains 12 numbered codes. During setup, save the list in a private place using **Print**, **Download** or **Copy**, then confirm that you saved it. At sign-in, choose **Try another way** and enter the requested code. The server accepts each code once, in list order.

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

The account console warns users when fewer than four codes remain. To change this threshold, set `warning_threshold` in the required action configuration. The realm password policy `recoveryCodesWarningThreshold(4)` supplies the fallback. Use the same recovery execution in an identity provider’s [post-login flow](PROVIDERS.md#require-a-second-factor-after-external-sign-in) to offer backup codes after external sign-in.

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
