import { dockerAlias } from './integrations/docker-config.js';
import { levels } from './authentication/assurance.js';
import { realmDescriptorSettings, type DescriptorSettings } from './saml/saml-descriptor-settings.js';
import { timestamp } from './clients/client-nodes.js';
import { policySettings, type ClientPolicySettings } from './clients/client-policies.js';
import type { ProfileConfig } from './account/user-profile.js';
import { validateRealmTimeouts } from './sessions/session-policy.js';
import { cibaSettings, type cibaDefaults } from './oidc/ciba-config.js';
import { smtpSettings } from './mail/mail.js';
import { parsePasswordPolicy } from './account/password-policy.js';
import { brokerFlowAlias } from './browser/broker-flow-settings.js';
import { webAuthnSettings, type WebAuthnSettings } from './authentication/webauthn-policy.js';
import { eventSettings, type EventSettings } from './observability/event-settings.js';
import { localeName } from './browser/locale-name.js';
import { signatureAlgorithms, type RealmKeys } from './realm/realm-keys.js';
import { fail, object, strings } from './http.js';

export interface Realm extends EventSettings, WebAuthnSettings, ClientPolicySettings {
  attributes?: DescriptorSettings &
    Partial<typeof cibaDefaults> & {
      'client-types'?: string;
      'dpop.nonce.required'?: 'true' | 'false';
      parRequestUriLifespan?: string;
      'acr.loa.map'?: string;
      'acr.uri.map'?: string;
    };
  id: string;
  realm: string;
  enabled: boolean;
  adminPermissionsEnabled: boolean;
  adminPermissionsClient?: { id: string; clientId: string };
  displayName?: string;
  revokeRefreshToken: boolean;
  refreshTokenMaxReuse: number;
  accessTokenLifespan: number;
  accessTokenLifespanForImplicitFlow: number;
  rememberMe: boolean;
  ssoSessionIdleTimeoutRememberMe: number;
  ssoSessionMaxLifespanRememberMe: number;
  ssoSessionIdleTimeout: number;
  ssoSessionMaxLifespan: number;
  clientSessionIdleTimeout: number;
  clientSessionMaxLifespan: number;
  offlineSessionIdleTimeout: number;
  offlineSessionMaxLifespanEnabled: boolean;
  offlineSessionMaxLifespan: number;
  clientOfflineSessionIdleTimeout: number;
  clientOfflineSessionMaxLifespan: number;
  accessCodeLifespan: number;
  accessCodeLifespanUserAction: number;
  oauth2DeviceCodeLifespan: number;
  oauth2DevicePollingInterval: number;
  loginWithEmailAllowed: boolean;
  internationalizationEnabled: boolean;
  supportedLocales: string[];
  defaultLocale?: string;
  userManagedAccessAllowed: boolean;
  organizationsEnabled: boolean;
  verifiableCredentialsEnabled: boolean;
  browserFlow: string;
  directGrantFlow: string;
  registrationFlow: string;
  resetCredentialsFlow: string;
  clientAuthenticationFlow: string;
  firstBrokerLoginFlow: string;
  dockerAuthenticationFlow: string;
  profile: ProfileConfig;
  editUsernameAllowed: boolean;
  registrationEmailAsUsername: boolean;
  registrationAllowed: boolean;
  verifyEmail: boolean;
  smtpServer: Record<string, string>;
  actionTokenGeneratedByAdminLifespan: number;
  actionTokenGeneratedByUserLifespan: number;
  resetPasswordAllowed: boolean;
  passwordPolicy: string;
  otpPolicyType: string;
  otpPolicyInitialCounter: number;
  otpPolicyCodeReusable: boolean;
  otpPolicyDigits: number;
  otpPolicyPeriod: number;
  otpPolicyAlgorithm: string;
  otpPolicyLookAheadWindow: number;
  bruteForceProtected: boolean;
  failureFactor: number;
  waitIncrementSeconds: number;
  maxFailureWaitSeconds: number;
  maxDeltaTimeSeconds: number;
  signing: RealmKeys;
  defaultSignatureAlgorithm: string;
  notBefore: number;
  defaultRole?: Role;
}

export interface Role {
  attributes?: Record<string, string[]>;
  id: string;
  name: string;
  description?: string;
  containerId: string;
  clientRole: boolean;
  composite: boolean;
}

export type Data = Record<string, unknown>;

export function pick(body: Data, ...keys: string[]) {
  return Object.fromEntries(keys.filter((k) => Object.hasOwn(body, k)).map((k) => [k, body[k]]));
}

export function flags(body: Data, ...keys: string[]) {
  const result = pick(body, ...keys);
  if (Object.values(result).some((v) => typeof v !== 'boolean')) fail(400, 'Expected boolean option');
  return result;
}

export function texts(body: Data, ...keys: string[]) {
  const result = pick(body, ...keys);
  if (Object.values(result).some((v) => typeof v !== 'string')) fail(400, 'Expected string option');
  return result;
}

export function realmSettings(body: Data, previous?: Realm) {
  const par =
    object(body.attributes ?? {}).parRequestUriLifespan ??
    previous?.attributes?.parRequestUriLifespan ??
    '60';
  if (
    (typeof par !== 'string' && typeof par !== 'number') ||
    !/^\d+$/.test(String(par)) ||
    !Number.isSafeInteger(Number(par)) ||
    Number(par) < 1 ||
    Number(par) > 31536000
  )
    fail(400, 'Invalid parRequestUriLifespan');
  const realmAttributes = { ...previous?.attributes };
  if (body.attributes != null) {
    const nonce = object(body.attributes)['dpop.nonce.required'];
    if (nonce === null || nonce === '') delete realmAttributes['dpop.nonce.required'];
    else if (nonce !== undefined) {
      if (nonce !== 'true' && nonce !== 'false') fail(400, 'Invalid dpop.nonce.required');
      realmAttributes['dpop.nonce.required'] = nonce;
    }
    delete realmAttributes['saml.signature.algorithm'];
    delete realmAttributes['saml.descriptor.cache.seconds'];
    Object.assign(realmAttributes, realmDescriptorSettings(object(body.attributes)));
  }
  const settings = {
    enabled: false,
    adminPermissionsEnabled: false,
    notBefore: 0,
    revokeRefreshToken: false,
    defaultSignatureAlgorithm: 'RS256',
    refreshTokenMaxReuse: 0,
    otpPolicyType: 'totp',
    otpPolicyInitialCounter: 0,
    otpPolicyCodeReusable: false,
    otpPolicyDigits: 6,
    otpPolicyPeriod: 30,
    otpPolicyAlgorithm: 'HmacSHA1',
    otpPolicyLookAheadWindow: 1,
    bruteForceProtected: false,
    failureFactor: 30,
    waitIncrementSeconds: 60,
    maxFailureWaitSeconds: 900,
    maxDeltaTimeSeconds: 43200,
    accessTokenLifespan: 300,
    accessTokenLifespanForImplicitFlow: 900,
    rememberMe: false,
    ssoSessionIdleTimeoutRememberMe: 0,
    ssoSessionMaxLifespanRememberMe: 0,
    ssoSessionIdleTimeout: 1800,
    ssoSessionMaxLifespan: 36000,
    clientSessionIdleTimeout: 0,
    clientSessionMaxLifespan: 0,
    offlineSessionIdleTimeout: 2592000,
    offlineSessionMaxLifespanEnabled: false,
    offlineSessionMaxLifespan: 5184000,
    clientOfflineSessionIdleTimeout: 0,
    clientOfflineSessionMaxLifespan: 0,
    accessCodeLifespan: 60,
    accessCodeLifespanUserAction: 300,
    oauth2DeviceCodeLifespan: 600,
    oauth2DevicePollingInterval: 5,
    loginWithEmailAllowed: true,
    internationalizationEnabled: false,
    supportedLocales: [] as string[],
    userManagedAccessAllowed: false,
    organizationsEnabled: false,
    verifiableCredentialsEnabled: false,
    browserFlow: 'browser',
    directGrantFlow: 'direct grant',
    registrationFlow: 'registration',
    resetCredentialsFlow: 'reset credentials',
    clientAuthenticationFlow: 'clients',
    firstBrokerLoginFlow: brokerFlowAlias,
    dockerAuthenticationFlow: dockerAlias,
    registrationEmailAsUsername: false,
    registrationAllowed: false,
    editUsernameAllowed: false,
    verifyEmail: false,
    actionTokenGeneratedByAdminLifespan: 43200,
    actionTokenGeneratedByUserLifespan: 300,
    resetPasswordAllowed: false,
    passwordPolicy: '',
    ...previous,
    attributes: {
      ...realmAttributes,
      ...cibaSettings(object(body.attributes ?? {}), previous),
      ...texts(object(body.attributes ?? {}), 'acr.loa.map', 'acr.uri.map'),
      parRequestUriLifespan: String(Number(par)),
    },
    ...policySettings(body, previous),
    smtpServer: smtpSettings(body.smtpServer, previous?.smtpServer),
    ...eventSettings(body, previous),
    ...webAuthnSettings(body, previous),
    ...flags(
      body,
      'enabled',
      'adminPermissionsEnabled',
      'bruteForceProtected',
      'otpPolicyCodeReusable',
      'revokeRefreshToken',
      'rememberMe',
      'offlineSessionMaxLifespanEnabled',
      'loginWithEmailAllowed',
      'internationalizationEnabled',
      'userManagedAccessAllowed',
      'organizationsEnabled',
      'verifiableCredentialsEnabled',
      'registrationAllowed',
      'editUsernameAllowed',
      'registrationEmailAsUsername',
      'verifyEmail',
      'resetPasswordAllowed',
    ),
    ...texts(
      body,
      'browserFlow',
      'directGrantFlow',
      'registrationFlow',
      'resetCredentialsFlow',
      'clientAuthenticationFlow',
      'firstBrokerLoginFlow',
      'dockerAuthenticationFlow',
      'displayName',
      'otpPolicyType',
      'otpPolicyAlgorithm',
      'defaultSignatureAlgorithm',
    ),
  };
  if (body.notBefore != null) settings.notBefore = timestamp(body.notBefore, 'notBefore');
  for (const key of [
    'accessTokenLifespan',
    'accessTokenLifespanForImplicitFlow',
    'ssoSessionMaxLifespan',
    'ssoSessionIdleTimeout',
    'ssoSessionIdleTimeoutRememberMe',
    'ssoSessionMaxLifespanRememberMe',
    'clientSessionIdleTimeout',
    'clientSessionMaxLifespan',
    'offlineSessionIdleTimeout',
    'offlineSessionMaxLifespan',
    'clientOfflineSessionIdleTimeout',
    'clientOfflineSessionMaxLifespan',
    'accessCodeLifespan',
    'accessCodeLifespanUserAction',
    'actionTokenGeneratedByAdminLifespan',
    'actionTokenGeneratedByUserLifespan',
    'oauth2DeviceCodeLifespan',
    'oauth2DevicePollingInterval',
    'failureFactor',
    'waitIncrementSeconds',
    'maxFailureWaitSeconds',
    'maxDeltaTimeSeconds',
  ] as const) {
    if (key in body) {
      const value = body[key];
      const minimum = key.startsWith('client') || key.endsWith('RememberMe') ? 0 : 1;
      if (typeof value !== 'number' || !Number.isInteger(value) || value < minimum || value > 31536000)
        fail(400, 'Invalid ' + key);
      settings[key] = value;
    }
  }
  levels(settings.attributes['acr.loa.map']);
  validateRealmTimeouts(settings);
  if (
    !['totp', 'hotp'].includes(settings.otpPolicyType) ||
    !['HmacSHA1', 'HmacSHA256', 'HmacSHA512'].includes(settings.otpPolicyAlgorithm)
  )
    fail(400, 'Unsupported OTP policy');
  for (const key of [
    'otpPolicyDigits',
    'otpPolicyPeriod',
    'otpPolicyLookAheadWindow',
    'otpPolicyInitialCounter',
  ] as const) {
    const value = body[key];
    if (value !== undefined) {
      if (typeof value !== 'number' || !Number.isInteger(value)) fail(400, 'Invalid OTP policy');
      settings[key] = value;
    }
  }
  if (
    ![6, 7, 8].includes(settings.otpPolicyDigits) ||
    settings.otpPolicyInitialCounter < 0 ||
    settings.otpPolicyInitialCounter > 2147483647 ||
    settings.otpPolicyPeriod < 1 ||
    settings.otpPolicyPeriod > 300 ||
    settings.otpPolicyLookAheadWindow < 0 ||
    settings.otpPolicyLookAheadWindow > 10
  )
    fail(400, 'Invalid OTP policy');
  if (!signatureAlgorithms.includes(settings.defaultSignatureAlgorithm))
    fail(400, 'Unsupported realm signature algorithm');
  if (body.passwordPolicy !== undefined) settings.passwordPolicy = parsePasswordPolicy(body.passwordPolicy);
  if (body.refreshTokenMaxReuse !== undefined) {
    const limit = body.refreshTokenMaxReuse;
    if (typeof limit !== 'number' || !Number.isSafeInteger(limit) || limit < 0 || limit > 2147483647)
      fail(400, 'Invalid refreshTokenMaxReuse');
    settings.refreshTokenMaxReuse = limit;
  }
  if (body.eventsExpiration === 0 || body.eventsExpiration === null) delete settings.eventsExpiration;
  if (body.supportedLocales !== undefined)
    settings.supportedLocales = [...new Set(strings(body.supportedLocales).map(localeName))];
  if (body.defaultLocale !== undefined) {
    if (body.defaultLocale === null || body.defaultLocale === '') delete settings.defaultLocale;
    else settings.defaultLocale = localeName(body.defaultLocale);
  }
  return settings;
}
