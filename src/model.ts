import { vcEnabled, naturalPersonScopes } from './oidc/vc-config.js';
import { adminStore, detachAdminResources } from './admin/admin-v2.js';
import { seedAdminClients } from './admin/admin-client.js';
import { dockerSettings, dockerProtocol, dockerBuiltin, dockerAlias } from './integrations/docker-config.js';
import { federation, federated, saveMapping } from './broker/federated-config.js';
import { validatedUser } from './ldap/ldap-validation.js';
import { liveMemberships, type DirectoryGrants } from './ldap/ldap-membership.js';
import { directoryLogin, forLocalStorage } from './ldap/ldap.js';
import type { LdapAccess } from './ldap/ldap-config.js';
import type { SourceHost } from './providers/trusted-hosts.js';
import { levels, validateClientLevels } from './authentication/assurance.js';
import { realmDescriptorSettings, type DescriptorSettings } from './saml/saml-descriptor-settings.js';
import { samlSource } from './saml/saml-source.js';
import { type LogoutBatch, removeSessions } from './sessions/backchannel-logout.js';
import type { SessionLimit } from './sessions/session-count.js';
import { importedTypes, typedInput } from './clients/client-types.js';
import { signal } from './workflows/state.js';
import { nodeSettings, timestamp } from './clients/client-nodes.js';
import {
  policySettings,
  applyClientPolicies,
  loadPolicyRoles,
  type ClientPolicySettings,
  type UpdateSource,
} from './clients/client-policies.js';
import { clientCredential } from './clients/client-secrets.js';
import { seedRegistrationPolicies } from './authentication/registration-policy.js';
import { restoreAuthentication } from './realm/realm-flows.js';
import { defaultProfile, type ProfileConfig } from './account/user-profile.js';
import {
  adjustClientSessions,
  timeoutKeys,
  validateRealmTimeouts,
  validateTimeouts,
} from './sessions/session-policy.js';
import { cibaSettings, validateCiba, type cibaDefaults } from './oidc/ciba-config.js';
import { validateClientKeys } from './clients/client-keys.js';
import { configure, removeOwnedResources } from './authz/store.js';
import { smtpSettings, publicSmtp } from './mail/mail.js';
import { validatePasswordLists, parsePasswordPolicy, passwordHashPolicy } from './account/password-policy.js';
import {
  seedAuthentication,
  brokerFlowAlias,
  defaultActions,
  authentication,
  validateBindings,
  validateOverrides,
  updateOverrides,
  type FlowOverrides,
  type Authentication,
} from './browser/flows.js';
import { webAuthnSettings, type WebAuthnSettings } from './authentication/webauthn-policy.js';
import { eventSettings, type EventSettings } from './observability/events.js';
import { localeName } from './browser/localization.js';
import { verifyOtp } from './authentication/otp.js';
import { requestMetrics } from './observability/metrics.js';
import {
  refreshPassword,
  adminPassword,
  storePassword,
  userPassword,
  type PasswordReplacement,
} from './authentication/credentials.js';
import { defaults } from './defaults.js';
import {
  applyScopeNames,
  builtIns,
  builtinScope,
  createScope,
  seedOrganizationScope,
  seedOfflineScope,
  seedApplicationScopes,
  seedSamlScope,
  parseMappers,
  type ClientScope,
  type Mapper,
} from './claims/scopes.js';
import { randomUUID } from 'node:crypto';
import { passwordParameters, passwordHash, verifyPassword } from './account/password-hash.js';
import { realmKeys, renewCertificates, signatureAlgorithms, type RealmKeys } from './realm/realm-keys.js';
import type { DB } from './database.js';
import { fail, found, GrantError, now, object, string, strings } from './http.js';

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
export interface User {
  federationLink?: string;
  id: string;
  username: string;
  firstName?: string;
  lastName?: string;
  email?: string;
  emailVerified: boolean;
  enabled: boolean;
  createdTimestamp: number;
  requiredActions: string[];
  attributes: Record<string, string[]>;
  serviceAccountClientId?: string;
}
export interface Client {
  authenticationFlowBindingOverrides?: FlowOverrides;
  type?: string;
  frontchannelLogout?: boolean;
  implicitFlowEnabled?: boolean;
  id: string;
  clientId: string;
  enabled: boolean;
  name?: string;
  protocol: 'openid-connect' | 'saml' | typeof dockerProtocol;
  adminUrl?: string;
  notBefore?: number;
  registeredNodes?: Record<string, number>;
  nodeReRegistrationTimeout?: number;
  rootUrl?: string;
  baseUrl?: string;
  publicClient: boolean;
  clientAuthenticatorType?: string;
  bearerOnly: boolean;
  standardFlowEnabled: boolean;
  directAccessGrantsEnabled: boolean;
  serviceAccountsEnabled: boolean;
  authorizationServicesEnabled?: boolean;
  consentRequired?: boolean;
  alwaysDisplayInConsole?: boolean;
  description?: string;
  redirectUris: string[];
  webOrigins: string[];
  attributes: Record<string, string>;
  protocolMappers: Mapper[];
  defaultClientScopes: string[];
  optionalClientScopes: string[];
  fullScopeAllowed: boolean;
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
export interface Group {
  description?: string;
  id: string;
  name: string;
  path: string;
  parentId?: string;
  attributes: Record<string, string[]>;
}
export interface Types {
  scope: ClientScope;
  user: User;
  client: Client;
  role: Role;
  group: Group;
  organizationGroup: Group & { organizationId: string };
}
export type Kind = keyof Types;
export type Entity = Types[Kind];
export type Data = Record<string, unknown>;
export function pick(body: Data, ...keys: string[]) {
  return Object.fromEntries(keys.filter((k) => Object.hasOwn(body, k)).map((k) => [k, body[k]]));
}
function flags(body: Data, ...keys: string[]) {
  const result = pick(body, ...keys);
  if (Object.values(result).some((v) => typeof v !== 'boolean')) fail(400, 'Expected boolean option');
  return result;
}
function texts(body: Data, ...keys: string[]) {
  const result = pick(body, ...keys);
  if (Object.values(result).some((v) => typeof v !== 'string')) fail(400, 'Expected string option');
  return result;
}
export function attributes(body: Data) {
  return Object.fromEntries(Object.entries(object(body.attributes ?? {})).map(([k, v]) => [k, strings(v)]));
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
export function publicRealm(realm: Realm) {
  return { ...storedRealm(realm), smtpServer: publicSmtp(realm.smtpServer) };
}
export function storedRealm({ signing, profile, ...info }: Realm) {
  return info;
}
export async function realmByName(db: DB, name: string, lock = false): Promise<Realm | undefined> {
  const query = db('realms').where({ name });
  if (lock) query.forUpdate();
  const row = await query.first();
  if (row && row.name === name) {
    const realm: Realm = {
      ...realmSettings({}),
      ...JSON.parse(row.settings),
      id: row.id,
      realm: name,
      signing: JSON.parse(row.signing),
      profile: row.user_profile ? JSON.parse(row.user_profile) : defaultProfile(name === 'master'),
    };
    if (Array.isArray(realm.signing)) await renewCertificates(db, realm);
    return realm;
  }
}
export interface ClientUpdater {
  userId: string | undefined;
  host: SourceHost;
}
interface ClientWriteOptions {
  generatedId?: string | undefined;
  source?: UpdateSource;
  registration?: Data;
  preserveScopeAssignments?: boolean;
}
export class Directory {
  constructor(
    readonly db: DB,
    readonly realm: Realm,
    readonly logoutBatch?: LogoutBatch,
    readonly sectorOrigins: ReadonlySet<string> = new Set(),
    readonly updater?: ClientUpdater,
    readonly ldap: LdapAccess | undefined = db.userParams.ldap,
  ) {}
  table(kind: Kind) {
    return this.db('entities').where({ realm: this.realm.id, kind });
  }
  private async decode<K extends Kind>(kind: K, data: string): Promise<Types[K]> {
    const value = JSON.parse(data);
    if (kind === 'client') await loadPolicyRoles(this, value);
    return value;
  }
  async get<K extends Kind>(kind: K, id: string): Promise<Types[K]> {
    const row = found(await this.table(kind).where({ id }).first(), kind);
    return this.decode(kind, row.data);
  }
  async byName<K extends Kind>(
    kind: K,
    name: string,
    container = this.realm.id,
  ): Promise<Types[K] | undefined> {
    const row = await this.table(kind).where({ name, container }).first();
    if (row && row.name === name) return this.decode(kind, row.data);
  }
  async list<K extends Kind>(kind: K, container?: string): Promise<Types[K][]> {
    const query = this.table(kind).orderBy('name');
    if (container) query.where({ container });
    return (await query.select('data')).map((row) => JSON.parse(row.data));
  }
  async save(kind: Kind, data: Entity, name: string, container = this.realm.id, credential?: string) {
    const row = {
      name,
      container,
      data: JSON.stringify(data),
      email: 'username' in data ? (data.email?.toLowerCase() ?? null) : null,
      ...(credential === undefined ? {} : { credential }),
    };
    await this.db('entities').insert({ id: data.id, realm: this.realm.id, kind, ...row });
    return data;
  }
  async update(kind: Kind, data: Entity, name: string) {
    if (kind === 'user' && 'username' in data && data.federationLink) {
      data = await forLocalStorage(this, data);
      name = data.username;
    }
    await this.table(kind)
      .where({ id: data.id })
      .update({
        name,
        data: JSON.stringify(data),
        email: 'username' in data ? (data.email?.toLowerCase() ?? null) : null,
      });
  }
  async user(
    body: Data,
    existing?: User,
    serviceAccountClientId?: string,
    federationLink?: string,
    imported?: { id?: string; createdTimestamp?: number },
  ) {
    const username = string(body.username ?? existing?.username, 'username').toLowerCase();
    const user: User = {
      id: imported?.id ?? randomUUID(),
      createdTimestamp: imported?.createdTimestamp ?? Date.now(),
      enabled: false,
      emailVerified: false,
      requiredActions: [],
      attributes: {},
      ...existing,
      username,
      ...texts(body, 'firstName', 'lastName', 'email'),
      ...flags(body, 'enabled', 'emailVerified'),
      ...(serviceAccountClientId ? { serviceAccountClientId } : {}),
      ...(federationLink ? { federationLink } : {}),
    };
    if (body.attributes) user.attributes = attributes(body);
    if (body.requiredActions) user.requiredActions = strings(body.requiredActions);
    if (user.email === '') delete user.email;
    if (user.firstName === '') delete user.firstName;
    if (user.lastName === '') delete user.lastName;
    if (user.email !== existing?.email && body.emailVerified !== true) user.emailVerified = false;
    if (user.email) user.email = user.email.toLowerCase();
    if (existing && user.email !== existing.email) delete user.attributes['kc.email.pending'];
    let credential: PasswordReplacement | undefined;
    if (body.credentials !== undefined) {
      if (!Array.isArray(body.credentials)) fail(400, 'Invalid credentials');
      for (const c of body.credentials) {
        const info = object(c);
        if (user.serviceAccountClientId || (info.type != null && info.type !== 'password') || credential)
          fail(400, 'Invalid credential type');
        credential = await adminPassword(this.db, user, info.value, this.realm.passwordPolicy);
        if (info.temporary && !user.requiredActions.includes('UPDATE_PASSWORD'))
          user.requiredActions = [...user.requiredActions, 'UPDATE_PASSWORD'];
      }
    }
    if (existing) {
      await this.update('user', user, username);
      if (credential) await storePassword(this.db, user.id, credential);
      if (credential) await this.logout(user.id);
    } else {
      if (!serviceAccountClientId && (!imported || body.requiredActions == null))
        user.requiredActions = [...new Set([...user.requiredActions, ...(await defaultActions(this))])];
      await this.save('user', user, username);
      if (credential) await storePassword(this.db, user.id, credential);
      for (const group of await this.assigned('group', 'group')) await this.link(user.id, group.id);
      if (this.realm.defaultRole) await this.link(user.id, this.realm.defaultRole.id);
      if (!serviceAccountClientId && !imported) await signal(this, 'user-created', user.id);
    }
    return user;
  }
  async assigned<K extends 'scope' | 'group'>(kind: K, assignment: string): Promise<Types[K][]> {
    const rows = await this.table(kind)
      .whereIn('id', this.db('realm_assignments').where({ assignment }).select('target'))
      .orderBy('name');
    return rows.map((r) => JSON.parse(r.data));
  }
  async status(id: string) {
    const failure = await this.db('login_failures').where({ user_id: id }).first();
    return {
      numFailures: failure?.count ?? 0,
      disabled: !!failure && failure.until_time > now(),
      lastIPFailure: failure?.ip ?? 'n/a',
      lastFailure: (failure?.last_failure ?? 0) * 1000,
    };
  }
  async recordAttempt(userId: string, ip: string, success: boolean) {
    if (!this.realm.bruteForceProtected) return;

    if (success) await this.db('login_failures').where({ user_id: userId }).del();
    else
      await this.db.transaction(async (tx) => {
        const when = now(),
          where = { user_id: userId };
        await tx('login_failures')
          .insert({ ...where, count: 0, ip, last_failure: when, until_time: 0 })
          .onConflict('user_id')
          .ignore();
        const previous = await tx('login_failures').where(where).forUpdate().first();
        const count = when - previous.last_failure > this.realm.maxDeltaTimeSeconds ? 1 : previous.count + 1;
        const wait = Math.min(
          this.realm.maxFailureWaitSeconds,
          Math.floor(count / this.realm.failureFactor) * this.realm.waitIncrementSeconds,
        );
        await tx('login_failures')
          .where(where)
          .update({ count, ip, last_failure: when, until_time: when + wait });
      });
  }
  async authenticate(
    username: string,
    password: string,
    dummy: string,
    ip: string,
    direct?: { otp: string; client: Client; scope: string; state: Authentication; certificateId?: string },
    selectedId?: string,
    usernameOnly = false,
  ) {
    const name = username.toLowerCase();
    let row = await this.table('user')
      .andWhere((q) => {
        if (selectedId || direct?.certificateId) {
          q.where({ id: selectedId ?? direct?.certificateId, name });
          return;
        }
        q.where({ name });
        if (!usernameOnly && this.realm.loginWithEmailAllowed) q.orWhere({ email: name });
      })
      .first();
    if (selectedId && !row) fail(400, 'Account changed. Start sign-in again.');
    let passwordRow = row ? await userPassword(this.db, row.id) : undefined;
    const local: User | undefined = row ? JSON.parse(row.data) : undefined;
    if (this.realm.bruteForceProtected && passwordRow && (await this.status(row.id)).disabled) return;
    let directoryMatch = false;
    let refreshImport: ((credentialId: string) => Promise<User | undefined>) | undefined;
    if (
      (!local || (local.federationLink && passwordRow?.type === 'ldap-password')) &&
      this.ldap?.endpoints.size
    ) {
      const imported = await directoryLogin(this, name, password, local);
      if (imported === null) {
        // A confirmed removal also deleted the login-failure tracker and its parent user.
        row = undefined;
        passwordRow = undefined;
      } else if (imported) {
        row = await this.table('user').where({ id: imported.user.id }).first();
        passwordRow = row ? await userPassword(this.db, imported.user.id) : undefined;
        if (!row || JSON.parse(row.data).federationLink !== imported.user.federationLink) return;
        directoryMatch = imported.bound && passwordRow?.type === 'ldap-password';
        refreshImport = imported.refresh;
      }
    }
    const tracked = this.realm.bruteForceProtected && passwordRow;
    const limits: SessionLimit[] = [];
    const passwordMatches =
      directoryMatch ||
      (await verifyPassword(passwordRow?.type === 'password' ? passwordRow.secret : dummy, password));
    if (!row && direct) throw new GrantError('Invalid user credentials', 'user_not_found');
    const policy = passwordHashPolicy(this.realm.passwordPolicy);
    const parameters =
      passwordRow?.type === 'password' ? passwordParameters(passwordRow.secret, policy) : undefined;
    if (parameters)
      requestMetrics()?.password(
        this.realm.realm,
        passwordMatches,
        parameters.algorithm,
        parameters.strength,
      );
    const candidate: User | undefined =
      refreshImport && passwordMatches && passwordRow
        ? await refreshImport(passwordRow.id)
        : row && JSON.parse(row.data);
    // A local password replaces the LDAP bind, never the validation of the linked identity.
    const subject =
      candidate?.federationLink && passwordMatches ? await validatedUser(this, candidate) : candidate;
    if (row && !subject?.enabled) {
      if (passwordMatches && direct) throw new GrantError('Account disabled', 'user_disabled', row.id);
      return;
    }
    if (direct?.certificateId && subject?.id !== direct.certificateId) return;
    const match =
      passwordMatches &&
      !!subject &&
      (!direct ||
        (await verifyOtp(
          this,
          direct.client,
          subject,
          direct.otp,
          direct.scope,
          limits,
          direct.state,
          direct.certificateId ? 'certificate-password' : 'password',
        )));
    if (tracked) await this.recordAttempt(row.id, ip, !!match);
    if (!match || !passwordRow) return;
    if (parameters?.refresh) {
      const encoded = await passwordHash(password, policy, parameters.memory);
      await refreshPassword(this.db, this.realm, passwordRow, encoded);
    }
    const current = await this.table('user')
      .where({ id: row.id })
      .whereIn('id', this.db('credentials').select('user_id').where({ id: passwordRow.id }))
      .first();
    if (!current) return;
    if (directoryMatch && (await userPassword(this.db, row.id))?.id !== passwordRow.id) return;
    const user = await validatedUser(this, JSON.parse(current.data));
    if (user?.enabled && !user.serviceAccountClientId)
      return {
        user,
        limits,
        completed: typeof match === 'object' ? match.completed : undefined,
        assurance: typeof match === 'object' ? match.assurance : undefined,
        password: {
          id: passwordRow.id as string,
          created: directoryMatch
            ? Date.now()
            : passwordRow.created == null
              ? null
              : Number(passwordRow.created),
        },
      };
  }
  async client(body: Data, existing?: Client, options?: ClientWriteOptions) {
    return (await this.clientWithPolicies(body, existing, options)).client;
  }
  async clientWithPolicies(body: Data, existing?: Client, options: ClientWriteOptions = {}) {
    if (existing && adminStore(this, existing)) fail(403, 'Protected administrative client');
    if (options.registration && (existing?.type || body.type != null))
      fail(400, 'Manage typed clients through the administration API');
    body = typedInput(this.realm, body, existing);
    const clientId = string(body.clientId ?? existing?.clientId, 'clientId');
    const protocol = body.protocol ?? existing?.protocol ?? 'openid-connect';
    if (
      (protocol !== 'openid-connect' &&
        protocol !== 'saml' &&
        !(protocol === dockerProtocol && dockerSettings(this.db))) ||
      (existing && existing.protocol !== protocol)
    )
      fail(400, 'Unsupported protocol');
    const c: Client = {
      authenticationFlowBindingOverrides: {},
      id: options.generatedId ?? randomUUID(),
      enabled: true,
      protocol,
      notBefore: 0,
      nodeReRegistrationTimeout: -1,
      bearerOnly: false,
      publicClient: false,
      clientAuthenticatorType: 'client-secret',
      standardFlowEnabled: true,
      implicitFlowEnabled: false,
      directAccessGrantsEnabled: false,
      serviceAccountsEnabled: false,
      redirectUris: [],
      webOrigins: [],
      attributes: {},
      protocolMappers: [],
      defaultClientScopes: [...builtIns],
      optionalClientScopes: [],
      fullScopeAllowed: body.consentRequired !== true,
      consentRequired: false,
      alwaysDisplayInConsole: false,
      ...existing,
      clientId,
      ...(typeof body.type === 'string' ? { type: body.type } : {}),
      ...texts(body, 'name', 'description', 'rootUrl', 'baseUrl', 'adminUrl', 'clientAuthenticatorType'),
      ...flags(
        body,
        'enabled',
        'bearerOnly',
        'standardFlowEnabled',
        'publicClient',
        'directAccessGrantsEnabled',
        'serviceAccountsEnabled',
        'authorizationServicesEnabled',
        'consentRequired',
        'alwaysDisplayInConsole',
        'frontchannelLogout',
        'implicitFlowEnabled',
        'fullScopeAllowed',
      ),
    };
    await nodeSettings(this, c, body, existing, !!options.registration);
    if (!options.registration && body.authenticationFlowBindingOverrides != null) {
      const overrides = updateOverrides(
        existing?.authenticationFlowBindingOverrides,
        body.authenticationFlowBindingOverrides,
      );
      validateOverrides(await authentication(this.db, this.realm.id, true), overrides);
      c.authenticationFlowBindingOverrides = overrides;
    }
    if (
      c.authorizationServicesEnabled &&
      (protocol !== 'openid-connect' || !c.serviceAccountsEnabled || c.publicClient || c.bearerOnly)
    )
      fail(400, 'Authorization services require a confidential client with a service account');
    if (body.redirectUris) c.redirectUris = strings(body.redirectUris);
    if (body.webOrigins) c.webOrigins = strings(body.webOrigins);
    if (body.attributes) {
      const attributes = { ...c.attributes, ...object(body.attributes) };
      c.attributes = Object.fromEntries(
        Object.entries(attributes).filter(([name, value]) => {
          if (name === 'realm_client' || value === null || value === '') return false;
          if (typeof value !== 'string') fail(400, 'Expected a string client attribute');
          return true;
        }),
      ) as Record<string, string>;
    }
    if (
      c.attributes['acr.loa.map'] ||
      c.attributes['default.acr.values'] ||
      c.attributes['minimum.acr.value']
    )
      validateClientLevels(c, this.realm, await authentication(this.db, this.realm.id));
    validateTimeouts(this.realm, c);
    if (protocol === dockerProtocol) {
      if (
        c.serviceAccountsEnabled ||
        c.directAccessGrantsEnabled ||
        c.authorizationServicesEnabled ||
        c.implicitFlowEnabled ||
        c.bearerOnly ||
        c.consentRequired
      )
        fail(400, 'Incompatible registry client options');
      if (!existing && body.protocolMappers === undefined && dockerSettings(this.db)?.defaultAllowAll)
        c.protocolMappers = parseMappers([dockerBuiltin], protocol);
    }
    if (body.protocolMappers)
      c.protocolMappers = parseMappers(body.protocolMappers, protocol, existing?.protocolMappers);
    if (!existing && body.defaultClientScopes === undefined)
      c.defaultClientScopes = (await this.assigned('scope', 'default'))
        .filter((s) => s.protocol === protocol)
        .map((s) => s.name);
    if (!existing && body.optionalClientScopes === undefined)
      c.optionalClientScopes = (await this.assigned('scope', 'optional'))
        .filter((s) => s.protocol === protocol)
        .map((s) => s.name);
    if (protocol === 'openid-connect') validateClientKeys(c.attributes);
    if (protocol === 'saml') {
      if (
        c.serviceAccountsEnabled ||
        c.directAccessGrantsEnabled ||
        c.bearerOnly ||
        body.secret !== undefined
      )
        fail(400, 'Incompatible SAML client options');
      if (
        Object.entries(c.attributes).some(
          ([k, v]) => /private[._-]?key/i.test(k) || /-----BEGIN [^-]*PRIVATE KEY-----/.test(v),
        )
      )
        fail(400, 'Only public service provider certificates may be configured');
      c.attributes = {
        'saml.client.signature': 'true',
        'saml.server.signature': 'true',
        'saml.assertion.signature': 'false',
        'saml.force.post.binding': 'true',
        'saml.signature.algorithm': 'RSA_SHA256',
        'saml.authnstatement': 'true',
        saml_name_id_format: 'username',
        saml_force_name_id_format: 'false',
        ...c.attributes,
        'saml.artifact.binding.identifier': samlSource(clientId).toString('base64'),
      };
    }
    const rules = options.source
      ? await applyClientPolicies(this, c, options.source, body, existing, options.registration)
      : [];
    if (protocol === 'openid-connect') validateCiba(c, this.realm);
    const serviceChanged = c.serviceAccountsEnabled !== (existing?.serviceAccountsEnabled ?? false);
    await applyScopeNames(this, c, body, serviceChanged && !options.preserveScopeAssignments);
    if (
      !(federation(this.db).federated && c.clientAuthenticatorType === federated) &&
      !['client-secret', 'client-jwt', 'client-secret-jwt', 'client-x509'].includes(
        c.clientAuthenticatorType ?? '',
      )
    )
      fail(400, 'Unsupported client authenticator');
    if (
      c.clientAuthenticatorType !== 'client-secret' &&
      (protocol !== 'openid-connect' || c.publicClient || c.bearerOnly)
    )
      fail(400, 'This authenticator requires a confidential OpenID Connect client');

    if (c.type) typedInput(this.realm, { ...c }, c);
    const credential = await clientCredential(this, c, existing, body.secret, rules, !!options.registration);
    if (c.bearerOnly && (c.publicClient || c.serviceAccountsEnabled || c.directAccessGrantsEnabled))
      fail(400, 'Conflicting client authentication options');
    if (c.publicClient && c.serviceAccountsEnabled)
      fail(400, 'Service accounts require client authentication');
    if (existing) {
      if (clientId !== existing.clientId && existing.serviceAccountsEnabled)
        fail(400, 'Disable service account before renaming');
      await this.update('client', c, clientId);
      if (c.publicClient !== existing.publicClient)
        await this.db('sessions').where({ client_id: c.id }).delete();
      else if (timeoutKeys.some((key) => existing.attributes[key] !== c.attributes[key]))
        await adjustClientSessions(this.db, this.realm, c);
      if (protocol === 'openid-connect')
        await this.table('client')
          .where({ id: c.id })
          .update({ credential: credential ?? null });
      if (existing.serviceAccountsEnabled && !c.serviceAccountsEnabled) await this.deleteService(existing);
    } else await this.save('client', c, clientId, this.realm.id, credential);
    await saveMapping(this, c, existing);
    if (protocol === 'saml' && existing?.clientId !== clientId) {
      const source = samlSource(clientId).toString('hex');
      if (existing) await this.db('saml_sources').where({ client_id: c.id }).update({ source });
      else await this.db('saml_sources').insert({ realm: this.realm.id, client_id: c.id, source });
    }
    if (c.serviceAccountsEnabled && !existing?.serviceAccountsEnabled)
      await this.user({ username: 'service-account-' + clientId, enabled: true }, undefined, clientId);
    if (!!c.authorizationServicesEnabled !== !!existing?.authorizationServicesEnabled)
      await configure(this, c, !!c.authorizationServicesEnabled);
    if (!existing && options.source) await signal(this, 'client-created', c.id);
    return { client: c, rules };
  }
  async deleteUsers(ids: string[]) {
    if (!ids.length) return;
    await detachAdminResources(this, ids);
    await removeOwnedResources(this, new Set(ids));
    for (let start = 0; start < ids.length; start += 500)
      await this.table('user')
        .whereIn('id', ids.slice(start, start + 500))
        .del();
  }
  async deleteService(c: Client) {
    const user = await this.byName('user', 'service-account-' + c.clientId.toLowerCase());
    if (user?.serviceAccountClientId === c.clientId) await this.deleteUsers([user.id]);
  }
  async secret(c: Client): Promise<string | null> {
    return (await this.table('client').where({ id: c.id }).first())?.credential ?? null;
  }
  async role(body: Data, client?: Client, existing?: Role) {
    const role: Role = {
      id: randomUUID(),
      containerId: client?.id ?? this.realm.id,
      clientRole: !!client,
      composite: false,
      ...existing,
      name: string(body.name ?? existing?.name, 'name'),
      ...texts(body, 'description'),
    };
    if (body.attributes) role.attributes = attributes(body);
    if (existing) await this.update('role', role, role.name);
    else await this.save('role', role, role.name, role.containerId);
    return role;
  }
  async group(body: Data, parent?: Group, existing?: Group) {
    const name = string(body.name ?? existing?.name, 'name');
    if (name.includes('/')) fail(400, 'Invalid group name');
    if (existing && parent && (parent.id === existing.id || parent.path.startsWith(existing.path + '/')))
      fail(400, 'A group cannot be its own ancestor');
    const group: Group = {
      id: randomUUID(),
      attributes: {},
      ...existing,
      name,
      path: (parent?.path ?? '') + '/' + name,
      ...(parent ? { parentId: parent.id } : {}),
    };
    if (!parent) delete group.parentId;
    if (body.description === null) delete group.description;
    else if (body.description !== undefined) Object.assign(group, texts(body, 'description'));
    if (body.attributes != null) group.attributes = attributes(body);
    if (existing) {
      await this.table('group')
        .where({ id: group.id })
        .update({
          name,
          container: parent?.id ?? this.realm.id,
          data: JSON.stringify(group),
        });
      if (existing.path !== group.path)
        for (const child of await this.list('group', group.id)) await this.group({}, group, child);
    } else await this.save('group', group, name, parent?.id);
    return group;
  }
  // Each request uses the same LDAP view for role expansion, group checks
  // and protocol mappers. Later requests resolve fresh grants.
  private readonly membershipLookups = new Map<string, Promise<DirectoryGrants>>();
  async directoryGrants(id: string): Promise<DirectoryGrants> {
    if (!this.ldap?.endpoints.size) return { groups: [], roles: [] };
    let grants = this.membershipLookups.get(id);
    if (!grants) {
      grants = liveMemberships(this, id);
      this.membershipLookups.set(id, grants);
    }
    return grants;
  }
  async targets<K extends Kind>(source: string, kind: K): Promise<Types[K][]> {
    const directory =
      kind === 'group'
        ? (await this.directoryGrants(source)).groups
        : kind === 'role'
          ? (await this.directoryGrants(source)).roles.map((r) => r.id)
          : [];
    const links = this.db('links').select('target').where({ source });
    const rows = await this.table(kind)
      .where((query) => {
        query.whereIn('id', links);
        if (directory.length) query.orWhereIn('id', directory);
      })
      .orderBy('name');
    return rows.map((row) => JSON.parse(row.data));
  }
  async roles(source: string | string[]): Promise<Role[]> {
    const roles = new Map<string, Role>(),
      visited = new Set<string>();
    const roots = Array.isArray(source) ? source : [source];
    let pending = [...roots];
    if (this.ldap?.endpoints.size) {
      // Role-scope expansion may start with many client, scope and role IDs.
      // Only linked users need a directory lookup.
      const users = Array.isArray(source)
        ? await this.db('ldap_links').whereIn('user_id', roots).pluck('user_id')
        : roots;
      for (const id of users) {
        const grants = await this.directoryGrants(id);
        pending.push(...grants.groups);
        for (const role of grants.roles) {
          roles.set(role.id, role);
          pending.push(role.id);
        }
      }
    }
    while (pending.length) {
      const next = new Set<string>();
      for (let start = 0; start < pending.length; start += 300) {
        const batch = pending.slice(start, start + 300);
        for (const id of batch) visited.add(id);
        const parents = await this.table('group').whereIn('id', batch).select('container');
        for (const { container } of parents) if (container !== this.realm.id) next.add(container);
        const targets = this.db('links').select('target').whereIn('source', batch);
        const rows = await this.db('entities')
          .where({ realm: this.realm.id })
          .whereIn('id', targets)
          .select('id', 'kind', 'data');
        for (const row of rows) {
          if (row.kind === 'role') roles.set(row.id, JSON.parse(row.data));
          next.add(row.id);
        }
      }
      pending = [...next].filter((id) => !visited.has(id));
    }
    return [...roles.values()];
  }
  async link(source: string, target: string, remove = false) {
    const query = this.db('links');
    if (remove) await query.where({ source, target }).del();
    else await query.insert({ source, target }).onConflict(['source', 'target']).ignore();
  }
  async logout(id: string, notifyProvider = false) {
    await removeSessions(this.db, this.db('sessions').where({ realm: this.realm.id, user_id: id }), this, {
      notifyProvider,
    });
  }
}
export async function createRealm(
  db: DB,
  body: Data,
  initial?: RealmKeys,
  typesEnabled = false,
  sectorOrigins?: ReadonlySet<string>,
  updater?: ClientUpdater,
) {
  const name = string(body.realm, 'realm');
  if (!/^[\w.-]+$/.test(name) || ['.', '..'].includes(name)) fail(400, 'Invalid realm name');
  const id = randomUUID(),
    settings = realmSettings(body);
  if (!vcEnabled(db)) settings.verifiableCredentialsEnabled = false;
  await validatePasswordLists(db, settings.passwordPolicy);
  Object.assign(settings.attributes, importedTypes(body, typesEnabled).attributes);
  const key = initial ?? (await realmKeys(name));
  await db('realms').insert({ id, name, settings: JSON.stringify(settings), signing: JSON.stringify(key) });
  await seedRegistrationPolicies(db, id);
  await seedAuthentication(db, id, federation(db).federated);
  const state = await authentication(db, id);
  if (restoreAuthentication(state, body, settings)) {
    await db('realms')
      .where({ id })
      .update({ settings: JSON.stringify(settings) });
    await db('realm_authentication')
      .where({ realm: id })
      .update({ data: JSON.stringify(state) });
  }
  validateBindings(state, settings);
  const dir = new Directory(
    db,
    {
      ...settings,
      id,
      realm: name,
      signing: key,
      profile: defaultProfile(name === 'master'),
    },
    undefined,
    sectorOrigins,
    updater,
  );
  for (const name of builtIns) await createScope(dir, builtinScope(name));
  for (const scope of await dir.list('scope')) {
    await db('realm_assignments').insert({ target: scope.id, assignment: 'default' });
  }
  for (const name of ['phone', 'address']) {
    const scope = await createScope(dir, builtinScope(name));
    await db('realm_assignments').insert({ target: scope.id, assignment: 'optional' });
  }
  await seedOrganizationScope(dir);
  await seedOfflineScope(dir);
  await seedApplicationScopes(dir);
  await seedSamlScope(dir);
  if (vcEnabled(db)) for (const scope of naturalPersonScopes()) await createScope(dir, scope);
  await dir.client({
    clientId: 'admin-cli',
    name: '${client_admin-cli}',
    publicClient: true,
    directAccessGrantsEnabled: true,
    standardFlowEnabled: false,
  });
  await defaults(dir);
  await seedAdminClients(dir);
  if (name === 'master') await dir.role({ name: 'admin' });
  return dir;
}
