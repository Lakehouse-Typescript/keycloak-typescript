// Adapted from Keycloak 26.8.4 client policy metadata and keycloak-default-client-profiles.json (Apache-2.0).
// Keep the advertised catalog separate from the executors supported at runtime.
import type { Data } from '../model.js';
export interface ClientProfile {
  name: string;
  description?: string;
  executors?: Executor[];
}
export interface Executor {
  executor: string;
  configuration: Data;
}
interface Provider {
  id: string;
  properties: { name: string; type: string; defaultValue?: unknown; options?: string[] }[];
}
export const conditionTypes: Provider[] = [
  { id: 'acr-condition', properties: [{ name: 'acr-property', type: 'String' }] },
  { id: 'any-client', properties: [{ name: 'is-negative-logic', type: 'boolean', defaultValue: false }] },
  {
    id: 'client-access-type',
    properties: [
      { name: 'is-negative-logic', type: 'boolean', defaultValue: false },
      {
        name: 'type',
        type: 'MultivaluedList',
        defaultValue: 'confidential',
        options: ['confidential', 'public', 'bearer-only'],
      },
    ],
  },
  {
    id: 'client-attributes',
    properties: [
      { name: 'is-negative-logic', type: 'boolean', defaultValue: false },
      { name: 'attributes', type: 'Map' },
    ],
  },
  {
    id: 'client-roles',
    properties: [
      { name: 'is-negative-logic', type: 'boolean', defaultValue: false },
      { name: 'roles', type: 'MultivaluedString' },
    ],
  },
  {
    id: 'client-scopes',
    properties: [
      { name: 'is-negative-logic', type: 'boolean', defaultValue: false },
      { name: 'scopes', type: 'MultivaluedString', defaultValue: 'offline_access' },
      { name: 'type', type: 'List', defaultValue: 'Optional', options: ['Default', 'Optional', 'Any'] },
    ],
  },
  {
    id: 'client-type',
    properties: [
      { name: 'protocol', type: 'List', defaultValue: 'saml', options: ['saml', 'openid-connect'] },
    ],
  },
  {
    id: 'client-updater-context',
    properties: [
      { name: 'is-negative-logic', type: 'boolean', defaultValue: false },
      {
        name: 'update-client-source',
        type: 'MultivaluedList',
        defaultValue: 'ByAuthenticatedUser',
        options: ['ByAuthenticatedUser', 'ByAnonymous', 'ByInitialAccessToken', 'ByRegistrationAccessToken'],
      },
    ],
  },
  {
    id: 'client-updater-source-groups',
    properties: [
      { name: 'is-negative-logic', type: 'boolean', defaultValue: false },
      { name: 'groups', type: 'MultivaluedString', defaultValue: 'topGroup' },
    ],
  },
  {
    id: 'client-updater-source-host',
    properties: [
      { name: 'is-negative-logic', type: 'boolean', defaultValue: false },
      { name: 'trusted-hosts', type: 'MultivaluedString' },
    ],
  },
  {
    id: 'client-updater-source-roles',
    properties: [
      { name: 'is-negative-logic', type: 'boolean', defaultValue: false },
      { name: 'roles', type: 'MultivaluedString', defaultValue: 'admin' },
    ],
  },
  {
    id: 'grant-type',
    properties: [
      { name: 'is-negative-logic', type: 'boolean', defaultValue: false },
      {
        name: 'grant_types',
        type: 'MultivaluedList',
        options: [
          'authorization_code',
          'implicit',
          'refresh_token',
          'password',
          'client_credentials',
          'urn:ietf:params:oauth:grant-type:token-exchange',
          'urn:ietf:params:oauth:grant-type:device_code',
          'urn:ietf:params:oauth:grant-type:jwt-bearer',
        ],
      },
    ],
  },
  {
    id: 'identity-provider-alias',
    properties: [
      { name: 'identity_provider_aliases', type: 'IdentityProviderMultiList' },
      { name: 'is-negative-logic', type: 'boolean', defaultValue: false },
    ],
  },
];
export const clientUriFields = [
  'rootUrl',
  'adminUrl',
  'baseUrl',
  'redirectUris',
  'webOrigins',
  'jwksUri',
  'requestUris',
  'backchannelLogoutUrl',
  'frontChannelLogoutUrl',
  'postLogoutRedirectUris',
  'cibaClientNotificationEndpoint',
  'logoUri',
  'policyUri',
  'tosUri',
  'sectorIdentifierUri',
  'saml_assertion_consumer_url_post',
  'saml_assertion_consumer_url_redirect',
  'saml_artifact_binding_url',
  'saml_single_logout_service_url_post',
  'saml_single_logout_service_url_artifact',
  'saml_single_logout_service_url_redirect',
  'saml_single_logout_service_url_soap',
  'saml_artifact_resolution_service_url',
  'saml.metadataDescriptorUrl',
];
export const executorTypes: Provider[] = [
  {
    id: 'allowed-protocol-mappers',
    properties: [
      {
        name: 'allowed-protocol-mapper-types',
        type: 'MultivaluedList',
        options: [
          'oidc-claims-param-token-mapper',
          'oidc-usermodel-realm-role-mapper',
          'saml-user-attribute-nameid-mapper',
          'oidc-claims-param-value-idtoken-mapper',
          'oidc-usersessionmodel-note-mapper',
          'saml-authn-context-class-ref-mapper',
          'oidc-sub-mapper',
          'oidc-address-mapper',
          'oidc-organization-group-membership-mapper',
          'oidc-organization-membership-mapper',
          'saml-audience-resolve-mapper',
          'saml-organization-membership-mapper',
          'saml-user-session-note-mapper',
          'oidc-role-name-mapper',
          'oidc-usermodel-client-role-mapper',
          'oidc-acr-mapper',
          'oidc-usermodel-property-mapper',
          'saml-audience-mapper',
          'saml-group-membership-mapper',
          'docker-v2-allow-all-mapper',
          'oidc-hardcoded-role-mapper',
          'oidc-nonce-backwards-compatible-mapper',
          'oidc-hardcoded-claim-mapper',
          'oidc-sha256-pairwise-sub-mapper',
          'saml-role-name-mapper',
          'saml-user-property-mapper',
          'oidc-amr-mapper',
          'saml-role-list-mapper',
          'oidc-full-name-mapper',
          'oidc-allowed-origins-mapper',
          'oidc-audience-mapper',
          'oidc-usermodel-attribute-mapper',
          'oidc-session-state-mapper',
          'saml-hardcode-attribute-mapper',
          'oidc-group-membership-mapper',
          'saml-user-attribute-mapper',
          'oidc-admin-api-audience-mapper',
          'saml-organization-group-membership-mapper',
          'saml-hardcode-role-mapper',
          'oidc-audience-resolve-mapper',
        ],
      },
    ],
  },
  {
    id: 'auth-flow-enforcer',
    properties: [
      { name: 'auth-flow-alias', type: 'String' },
      { name: 'auth-flow-loa', type: 'Integer', defaultValue: 1 },
    ],
  },
  { id: 'confidential-client', properties: [] },
  { id: 'consent-required', properties: [{ name: 'auto-configure', type: 'boolean', defaultValue: true }] },
  { id: 'downscope-assertion-grant-enforcer', properties: [] },
  {
    id: 'dpop-bind-enforcer',
    properties: [
      { name: 'auto-configure', type: 'boolean', defaultValue: false },
      { name: 'enforce-authorization-code-binding-to-dpop', type: 'boolean', defaultValue: false },
      { name: 'allow-only-refresh-token-binding', type: 'boolean', defaultValue: false },
    ],
  },
  {
    id: 'full-scope-disabled',
    properties: [{ name: 'auto-configure', type: 'boolean', defaultValue: true }],
  },
  {
    id: 'holder-of-key-enforcer',
    properties: [{ name: 'auto-configure', type: 'boolean', defaultValue: false }],
  },
  {
    id: 'intent-client-bind-checker',
    properties: [
      {
        name: 'intent-client-bind-check-endpoint',
        type: 'String',
        defaultValue: 'https://rs.keycloak-fapi.org/check-intent-client-bound',
      },
    ],
  },
  {
    id: 'jwt-claim-enforcer',
    properties: [
      { name: 'claim-name', type: 'String' },
      { name: 'allowed-value', type: 'String' },
    ],
  },
  { id: 'pkce-enforcer', properties: [{ name: 'auto-configure', type: 'boolean', defaultValue: false }] },
  { id: 'registration-access-token-rotation-disabled', properties: [] },
  {
    id: 'reject-implicit-grant',
    properties: [{ name: 'auto-configure', type: 'boolean', defaultValue: false }],
  },
  { id: 'reject-request', properties: [] },
  { id: 'reject-ropc-grant', properties: [{ name: 'auto-configure', type: 'boolean', defaultValue: false }] },
  { id: 'saml-avoid-redirect', properties: [] },
  { id: 'saml-secure-client-uris', properties: [{ name: 'allow-wildcard-redirects', type: 'boolean' }] },
  { id: 'saml-signature-enforcer', properties: [] },
  {
    id: 'secret-rotation',
    properties: [
      { name: 'expiration-period', type: 'String', defaultValue: 2505600 },
      { name: 'rotated-expiration-period', type: 'String', defaultValue: 172800 },
      { name: 'remaining-rotation-period', type: 'String', defaultValue: 864000 },
    ],
  },
  {
    id: 'secure-ciba-req-sig-algorithm',
    properties: [
      {
        name: 'default-algorithm',
        type: 'List',
        defaultValue: 'PS256',
        options: ['PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512'],
      },
    ],
  },
  { id: 'secure-ciba-session', properties: [] },
  {
    id: 'secure-ciba-signed-authn-req',
    properties: [{ name: 'available-period', type: 'String', defaultValue: '3600' }],
  },
  { id: 'secure-client-authentication-assertion', properties: [] },
  {
    id: 'secure-client-authenticator',
    properties: [
      {
        name: 'allowed-client-authenticators',
        type: 'MultivaluedList',
        options: ['client-jwt', 'client-secret', 'federated-jwt', 'client-x509', 'client-secret-jwt'],
      },
      {
        name: 'default-client-authenticator',
        type: 'List',
        defaultValue: 'client-jwt',
        options: ['client-jwt', 'client-secret', 'federated-jwt', 'client-x509', 'client-secret-jwt'],
      },
    ],
  },
  {
    id: 'secure-client-node-hostname',
    properties: [{ name: 'hostname-allowed-patterns', type: 'MultivaluedString' }],
  },
  { id: 'secure-client-uris', properties: [] },
  {
    id: 'secure-client-uris-pattern',
    properties: [
      { name: 'allowed-patterns', type: 'MultivaluedString' },
      {
        name: 'client-uri-fields',
        type: 'MultivaluedList',
        options: clientUriFields,
      },
    ],
  },
  {
    id: 'secure-logout',
    properties: [{ name: 'allow-front-channel-logout', type: 'boolean', defaultValue: false }],
  },
  { id: 'secure-par-content', properties: [] },
  {
    id: 'secure-redirect-uris-enforcer',
    properties: [
      { name: 'allow-ipv4-loopback-address', type: 'boolean', defaultValue: false },
      { name: 'allow-ipv6-loopback-address', type: 'boolean', defaultValue: false },
      { name: 'allow-private-use-uri-scheme', type: 'boolean', defaultValue: false },
      { name: 'allow-http-scheme', type: 'boolean', defaultValue: false },
      { name: 'allow-wildcard-context-path', type: 'boolean', defaultValue: false },
      { name: 'allow-permitted-domains', type: 'MultivaluedString' },
      { name: 'oauth-2-0-compliant', type: 'boolean', defaultValue: false },
      { name: 'oauth-2-1-compliant', type: 'boolean', defaultValue: false },
      { name: 'allow-open-redirect', type: 'boolean', defaultValue: false },
    ],
  },
  {
    id: 'secure-request-object',
    properties: [
      { name: 'verify-nbf', type: 'boolean', defaultValue: true },
      { name: 'available-period', type: 'String', defaultValue: '3600' },
      { name: 'encryption-required', type: 'boolean', defaultValue: false },
      { name: 'allowed-clock-skew', type: 'String', defaultValue: '15' },
    ],
  },
  {
    id: 'secure-response-type',
    properties: [
      { name: 'auto-configure', type: 'boolean', defaultValue: false },
      { name: 'allow-token-response-type', type: 'boolean', defaultValue: false },
    ],
  },
  { id: 'secure-session', properties: [] },
  {
    id: 'secure-signature-algorithm',
    properties: [
      {
        name: 'default-algorithm',
        type: 'List',
        defaultValue: 'PS256',
        options: ['PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512'],
      },
    ],
  },
  {
    id: 'secure-signature-algorithm-signed-jwt',
    properties: [{ name: 'require-client-assertion', type: 'boolean', defaultValue: false }],
  },
  { id: 'suppress-refresh-token-rotation', properties: [] },
  {
    id: 'tls-client-auth-ca-subject-dn',
    properties: [
      { name: 'ca-subject-dn', type: 'String' },
      { name: 'enforced', type: 'boolean', defaultValue: false },
    ],
  },
  { id: 'use-lightweight-access-token', properties: [] },
];
function executor(executor: string, configuration: Data = {}): Executor {
  return { executor, configuration };
}
export const globalProfiles: ClientProfile[] = [
  {
    name: 'fapi-1-baseline',
    description:
      "Client profile, which enforce clients to conform 'Financial-grade API Security Profile 1.0 - Part 1: Baseline' specification.",
    executors: [
      executor('secure-session'),
      executor('pkce-enforcer', { 'auto-configure': true }),
      executor('secure-client-authenticator', {
        'allowed-client-authenticators': ['client-jwt', 'client-secret-jwt', 'client-x509'],
        'default-client-authenticator': 'client-jwt',
      }),
      executor('secure-client-uris'),
      executor('consent-required', { 'auto-configure': true }),
      executor('full-scope-disabled', { 'auto-configure': true }),
    ],
  },
  {
    name: 'fapi-1-advanced',
    description:
      "Client profile, which enforce clients to conform 'Financial-grade API Security Profile 1.0 - Part 2: Advanced' specification.",
    executors: [
      executor('secure-session'),
      executor('confidential-client'),
      executor('secure-client-authenticator', {
        'allowed-client-authenticators': ['client-jwt', 'client-x509'],
        'default-client-authenticator': 'client-jwt',
      }),
      executor('secure-client-uris'),
      executor('secure-request-object', { 'available-period': '3600', 'verify-nbf': true }),
      executor('secure-response-type', { 'auto-configure': true, 'allow-token-response-type': false }),
      executor('secure-signature-algorithm', { 'default-algorithm': 'PS256' }),
      executor('secure-signature-algorithm-signed-jwt', { 'require-client-assertion': false }),
      executor('consent-required', { 'auto-configure': true }),
      executor('full-scope-disabled', { 'auto-configure': true }),
      executor('holder-of-key-enforcer', { 'auto-configure': true }),
    ],
  },
  {
    name: 'fapi-ciba',
    description:
      "Client profile, which enforce clients to conform 'Financial-grade API: Client Initiated Backchannel Authentication Profile' specification (Implementer's Draft ver1'). To satisfy FAPI-CIBA, both this profile and fapi-1-advanced global profile need to be used.",
    executors: [
      executor('secure-ciba-req-sig-algorithm', { 'default-algorithm': 'PS256' }),
      executor('secure-ciba-session'),
      executor('secure-ciba-signed-authn-req', { 'available-period': '3600' }),
    ],
  },
  {
    name: 'fapi-2-security-profile',
    description:
      "Client profile, which enforce clients to conform 'FAPI 2.0 Security Profile Final' specification.",
    executors: [
      executor('confidential-client'),
      executor('secure-client-authenticator', {
        'allowed-client-authenticators': ['client-jwt', 'client-x509'],
        'default-client-authenticator': 'client-jwt',
      }),
      executor('secure-client-uris'),
      executor('secure-signature-algorithm', { 'default-algorithm': 'PS256' }),
      executor('secure-signature-algorithm-signed-jwt', { 'require-client-assertion': false }),
      executor('consent-required', { 'auto-configure': true }),
      executor('full-scope-disabled', { 'auto-configure': true }),
      executor('reject-implicit-grant', { 'auto-configure': 'true' }),
      executor('holder-of-key-enforcer', { 'auto-configure': 'true' }),
      executor('pkce-enforcer', { 'auto-configure': 'true' }),
      executor('secure-client-authentication-assertion'),
      executor('secure-par-content'),
    ],
  },
  {
    name: 'fapi-2-message-signing',
    description:
      "Client profile, which enforce clients to conform 'FAPI 2.0 Message Signing Final' specification.",
    executors: [
      executor('confidential-client'),
      executor('secure-client-authenticator', {
        'allowed-client-authenticators': ['client-jwt', 'client-x509'],
        'default-client-authenticator': 'client-jwt',
      }),
      executor('secure-client-uris'),
      executor('secure-signature-algorithm', { 'default-algorithm': 'PS256' }),
      executor('secure-signature-algorithm-signed-jwt', { 'require-client-assertion': false }),
      executor('consent-required', { 'auto-configure': true }),
      executor('full-scope-disabled', { 'auto-configure': true }),
      executor('reject-implicit-grant', { 'auto-configure': 'true' }),
      executor('holder-of-key-enforcer', { 'auto-configure': 'true' }),
      executor('pkce-enforcer', { 'auto-configure': 'true' }),
      executor('secure-par-content'),
      executor('secure-request-object', {
        'verify-nbf': true,
        'available-period': '3600',
        'encryption-required': false,
      }),
      executor('secure-client-authentication-assertion'),
    ],
  },
  {
    name: 'oauth-2-1-for-confidential-client',
    description: "Client profile, which enforce confidential clients to conform 'OAuth 2.1' specification.",
    executors: [
      executor('confidential-client'),
      executor('secure-client-authenticator', {
        'allowed-client-authenticators': ['client-jwt', 'client-x509'],
        'default-client-authenticator': 'client-jwt',
      }),
      executor('secure-redirect-uris-enforcer', {
        'allow-ipv4-loopback-address': 'true',
        'allow-ipv6-loopback-address': 'true',
        'allow-private-use-uri-scheme': 'true',
        'oauth-2-1-compliant': 'true',
      }),
      executor('pkce-enforcer', { 'auto-configure': 'true' }),
      executor('holder-of-key-enforcer', { 'auto-configure': 'true' }),
      executor('reject-implicit-grant', { 'auto-configure': 'true' }),
      executor('reject-ropc-grant', { 'auto-configure': 'true' }),
    ],
  },
  {
    name: 'oauth-2-1-for-public-client',
    description: "Client profile, which enforce public clients to conform 'OAuth 2.1' specification.",
    executors: [
      executor('secure-redirect-uris-enforcer', {
        'allow-ipv4-loopback-address': 'true',
        'allow-ipv6-loopback-address': 'true',
        'allow-private-use-uri-scheme': 'true',
        'oauth-2-1-compliant': 'true',
      }),
      executor('pkce-enforcer', { 'auto-configure': 'true' }),
      executor('dpop-bind-enforcer', {
        'auto-configure': 'true',
        'enforce-authorization-code-binding-to-dpop': 'false',
        'allow-only-refresh-token-binding': 'false',
      }),
      executor('reject-implicit-grant', { 'auto-configure': 'true' }),
      executor('reject-ropc-grant', { 'auto-configure': 'true' }),
    ],
  },
  {
    name: 'fapi-2-dpop-security-profile',
    description:
      "Client profile, which enforce clients to conform 'FAPI 2.0 Security Profile Final' using DPoP specification.",
    executors: [
      executor('confidential-client'),
      executor('secure-client-authenticator', {
        'allowed-client-authenticators': ['client-jwt', 'client-x509'],
        'default-client-authenticator': 'client-jwt',
      }),
      executor('secure-client-uris'),
      executor('secure-signature-algorithm', { 'default-algorithm': 'PS256' }),
      executor('secure-signature-algorithm-signed-jwt', { 'require-client-assertion': false }),
      executor('consent-required', { 'auto-configure': true }),
      executor('full-scope-disabled', { 'auto-configure': true }),
      executor('reject-implicit-grant', { 'auto-configure': 'true' }),
      executor('pkce-enforcer', { 'auto-configure': 'true' }),
      executor('secure-client-authentication-assertion'),
      executor('secure-par-content'),
      executor('dpop-bind-enforcer', {
        'auto-configure': 'true',
        'enforce-authorization-code-binding-to-dpop': 'false',
        'allow-only-refresh-token-binding': 'false',
      }),
    ],
  },
  {
    name: 'fapi-2-dpop-message-signing',
    description:
      "Client profile, which enforce clients to conform 'FAPI 2.0 Message Signing Final' with DPoP specification.",
    executors: [
      executor('confidential-client'),
      executor('secure-client-authenticator', {
        'allowed-client-authenticators': ['client-jwt', 'client-x509'],
        'default-client-authenticator': 'client-jwt',
      }),
      executor('secure-client-uris'),
      executor('secure-signature-algorithm', { 'default-algorithm': 'PS256' }),
      executor('secure-signature-algorithm-signed-jwt', { 'require-client-assertion': false }),
      executor('consent-required', { 'auto-configure': true }),
      executor('full-scope-disabled', { 'auto-configure': true }),
      executor('reject-implicit-grant', { 'auto-configure': 'true' }),
      executor('pkce-enforcer', { 'auto-configure': 'true' }),
      executor('secure-par-content'),
      executor('secure-request-object', {
        'verify-nbf': true,
        'available-period': '3600',
        'encryption-required': false,
      }),
      executor('dpop-bind-enforcer', {
        'auto-configure': 'true',
        'enforce-authorization-code-binding-to-dpop': 'false',
        'allow-only-refresh-token-binding': 'false',
      }),
      executor('secure-client-authentication-assertion'),
    ],
  },
  {
    name: 'saml-security-profile',
    description: 'Client profile that enforces SAML clients to be secure.',
    executors: [
      executor('saml-secure-client-uris'),
      executor('saml-signature-enforcer'),
      executor('saml-avoid-redirect'),
    ],
  },
];
