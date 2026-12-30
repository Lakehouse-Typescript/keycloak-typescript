import { RE2JS } from 're2js';
import { isDeepStrictEqual } from 'node:util';
import type { Mapper } from '../claims/scopes.js';
import { equalNames, requiresCertificate, validName } from '../certificates/mtls.js';
import {
  clientUriFields,
  conditionTypes,
  executorTypes,
  globalProfiles,
  type ClientProfile,
  type Executor,
} from './client-policy-catalog.js';
import { fail, object, scopeNames, string, strings } from '../http.js';
import { lookupRole } from '../admin/role-reference.js';
import type { Client, Data, Realm, Directory } from '../model.js';

export interface Condition {
  condition: string;
  configuration: Data;
}
export interface Policy {
  name: string;
  description?: string;
  enabled: boolean;
  mode?: 'DEFAULT' | 'STRICT';
  conditions: Condition[];
  profiles: string[];
}
export interface ClientPolicySettings {
  clientProfiles: { profiles: ClientProfile[] };
  clientPolicies: { policies: Policy[] };
}
export type UpdateSource = 'ByAuthenticatedUser' | 'ByInitialAccessToken' | 'ByRegistrationAccessToken';
const supportedConditions = new Set([
  'identity-provider-alias',
  'acr-condition',
  'any-client',
  'client-access-type',
  'client-type',
  'grant-type',
  'client-updater-context',
  'client-updater-source-groups',
  'client-updater-source-host',
  'client-updater-source-roles',
  'client-roles',
  'client-attributes',
  'client-scopes',
]);
const supportedExecutors = new Set([
  'auth-flow-enforcer',
  'jwt-claim-enforcer',
  'downscope-assertion-grant-enforcer',
  'intent-client-bind-checker',
  'secure-client-node-hostname',
  'secret-rotation',
  'dpop-bind-enforcer',
  'holder-of-key-enforcer',
  'use-lightweight-access-token',
  'tls-client-auth-ca-subject-dn',
  'pkce-enforcer',
  'reject-implicit-grant',
  'reject-ropc-grant',
  'reject-request',
  'consent-required',
  'full-scope-disabled',
  'secure-client-uris',
  'secure-client-uris-pattern',
  'secure-session',
  'secure-ciba-session',
  'secure-ciba-req-sig-algorithm',
  'secure-ciba-signed-authn-req',
  'suppress-refresh-token-rotation',
  'secure-logout',
  'secure-par-content',
  'secure-request-object',
  'secure-response-type',
  'secure-redirect-uris-enforcer',
  'allowed-protocol-mappers',
  'registration-access-token-rotation-disabled',
  'confidential-client',
  'secure-client-authenticator',
  'secure-client-authentication-assertion',
  'secure-signature-algorithm',
  'secure-signature-algorithm-signed-jwt',
  'saml-secure-client-uris',
  'saml-avoid-redirect',
  'saml-signature-enforcer',
]);
function metadata(providers: typeof conditionTypes, supported: Set<string>) {
  return providers
    .filter((p) => supported.has(p.id))
    .map((p) => ({
      ...p,
      helpText: p.id.replaceAll('-', ' '),
      metadata: {},
      properties: p.properties.map((item) => ({
        ...item,
        label: item.name,
        required: p.id === 'auth-flow-enforcer' && item.name === 'auth-flow-alias',
        readOnly: false,
        secret: false,
      })),
    }));
}
export const policyComponents = {
  'org.keycloak.services.clientpolicy.condition.ClientPolicyConditionProvider': metadata(
    conditionTypes,
    supportedConditions,
  ),
  'org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider': metadata(
    executorTypes,
    supportedExecutors,
  ),
};
export function policyView(realm: Realm, type: string, include: boolean) {
  if (type === 'profiles') return { ...realm.clientProfiles, ...(include ? { globalProfiles } : {}) };
  if (type === 'policies') return { ...realm.clientPolicies, ...(include ? { globalPolicies: [] } : {}) };
  fail(404, 'Unknown client policy resource');
}
function entries(raw: unknown) {
  if (raw == null) return [];
  if (!Array.isArray(raw)) fail(400, 'Expected a list');
  return raw.map(object);
}
function named(row: Data, names: Set<string>) {
  const name = string(row.name, 'name');
  if (names.has(name)) fail(400, 'Duplicate client policy or profile name: ' + name);
  names.add(name);
  if (row.description != null && typeof row.description !== 'string') fail(400, 'Invalid description');
  return { name, ...(typeof row.description === 'string' ? { description: row.description } : {}) };
}
function truth(value: unknown) {
  return value === true || value === 'true';
}
function list(value: unknown) {
  return typeof value === 'string' ? [value] : strings(value ?? []);
}
function attributePairs(value: unknown) {
  if (typeof value === 'string') {
    let decoded: unknown;
    try {
      decoded = JSON.parse(value);
    } catch {
      fail(400, 'Invalid client attributes');
    }
    if (!Array.isArray(decoded)) fail(400, 'Expected client attribute pairs');
    return decoded.map((row) => {
      const { key, value } = object(row);
      if (typeof key !== 'string' || typeof value !== 'string') fail(400, 'Invalid client attribute pair');
      return { key, value };
    });
  }
  return Object.entries(object(value)).map(([key, value]) => {
    if (typeof value !== 'string') fail(400, 'Invalid client attribute value');
    return { key, value };
  });
}
function configuration(row: Data, kind: 'executor' | 'condition', id: string) {
  const provider = (kind === 'executor' ? executorTypes : conditionTypes).find((p) => p.id === id);
  if (!provider) fail(400, 'Unknown client policy ' + kind + ': ' + id);
  const config = object(row.configuration ?? {});
  for (const property of provider.properties) {
    const value = config[property.name];
    if (value === undefined) continue;
    if (property.type === 'boolean' && ![true, false, 'true', 'false'].includes(value as boolean | string))
      fail(400, 'Invalid boolean setting: ' + property.name);
    if (property.type.startsWith('Multivalued')) list(value);
    if (property.type === 'IdentityProviderMultiList') strings(value);
    if (
      property.type === 'List' &&
      property.options &&
      !property.options.includes(string(value, property.name))
    )
      fail(400, 'Invalid setting: ' + property.name);
  }
  if (
    id === 'tls-client-auth-ca-subject-dn' &&
    !validName(string(config['ca-subject-dn'], 'ca-subject-dn', 4096))
  )
    fail(400, 'Invalid CA subject DN');
  if (id === 'acr-condition') string(config['acr-property'], 'acr-property', 4000);
  if (id === 'auth-flow-enforcer') {
    string(config['auth-flow-alias'], 'auth-flow-alias');
    const level = config['auth-flow-loa'];
    if (
      level != null &&
      ((typeof level !== 'number' && typeof level !== 'string') ||
        !/^\d+$/.test(String(level)) ||
        Number(level) > 2147483647)
    )
      fail(400, 'Invalid authentication flow level');
  }
  if (id === 'secure-request-object' || id === 'secure-ciba-signed-authn-req') {
    for (const key of ['allowed-clock-skew', 'available-period']) {
      const v = config[key];
      if (
        v !== undefined &&
        ((typeof v !== 'string' && typeof v !== 'number') ||
          !/^\d+$/.test(String(v)) ||
          Number(v) > 2147483647)
      )
        fail(400, 'Invalid request object interval: ' + key);
    }
  }
  if (id === 'secret-rotation') {
    const values = ['expiration-period', 'rotated-expiration-period', 'remaining-rotation-period'].map(
      (key) => {
        const v = config[key];
        if (
          (typeof v !== 'number' && typeof v !== 'string') ||
          !/^\d+$/.test(String(v)) ||
          Number(v) > 2147483647
        )
          fail(400, 'Invalid rotation interval: ' + key);
        return Number(v);
      },
    );
    if (!values[0] || values[1]! > values[0] || values[2]! > values[0])
      fail(400, 'Invalid client secret lifetime');
  }
  if (id === 'client-attributes') {
    if (!attributePairs(config.attributes).length) fail(400, 'Invalid client attributes');
  }
  return config;
}
function profilesFrom(input: unknown): ClientProfile[] {
  const names = new Set(globalProfiles.map((p) => p.name));
  return entries(object(input).profiles).map((row) => {
    const name = named(row, names);
    if (row.executors == null) return name;
    return {
      ...name,
      executors: entries(row.executors).map((item) => {
        const executor = string(item.executor, 'executor');
        return { executor, configuration: configuration(item, 'executor', executor) };
      }),
    };
  });
}
function policiesFrom(input: unknown): Policy[] {
  const names = new Set<string>();
  return entries(object(input).policies).map((row) => {
    const mode = row.mode ?? undefined;
    if (mode !== undefined && mode !== 'DEFAULT' && mode !== 'STRICT')
      fail(400, 'Invalid client policy mode');
    if (row.enabled !== undefined && typeof row.enabled !== 'boolean') fail(400, 'Invalid enabled flag');
    return {
      ...named(row, names),
      enabled: row.enabled === true,
      ...(mode === undefined ? {} : { mode }),
      profiles: strings(row.profiles ?? []),
      conditions: entries(row.conditions).map((item) => {
        const condition = string(item.condition, 'condition');
        return { condition, configuration: configuration(item, 'condition', condition) };
      }),
    };
  });
}
export function policySettings(body: Data, previous?: ClientPolicySettings): ClientPolicySettings {
  const profiles =
    body.clientProfiles === undefined
      ? (previous?.clientProfiles.profiles ?? [])
      : profilesFrom(body.clientProfiles);
  const policies =
    body.clientPolicies === undefined
      ? (previous?.clientPolicies.policies ?? [])
      : policiesFrom(body.clientPolicies);
  for (const policy of policies) {
    if (policy.enabled)
      for (const { condition } of policy.conditions)
        if (!supportedConditions.has(condition))
          fail(400, 'Unsupported client policy condition: ' + condition);
    for (const name of policy.profiles) {
      const profile = profiles.find((p) => p.name === name) ?? globalProfiles.find((p) => p.name === name);
      if (!profile) fail(400, 'Policy ' + policy.name + ' contains invalid profile ' + name);
      if (policy.enabled)
        for (const { executor } of profile.executors ?? [])
          if (!supportedExecutors.has(executor)) fail(400, 'Unsupported client policy executor: ' + executor);
    }
  }
  return { clientProfiles: { profiles }, clientPolicies: { policies } };
}

// Role definitions belong to the database, never to a submitted client representation.
const clientRoles = new WeakMap<Client, Set<string>>();
export async function loadPolicyRoles(dir: Directory, client: Client) {
  if (
    !dir.realm.clientPolicies.policies.some(
      (p) => p.enabled && p.conditions.some((c) => c.condition === 'client-roles'),
    )
  )
    return;
  const roles = await dir.table('role').where({ container: client.id }).select('name');
  clientRoles.set(client, new Set(roles.map((r) => r.name)));
}

async function updaterFacts(dir: Directory) {
  const groups = new Set<string>(),
    roles = new Set<string>();
  const hosts = new Set<Data>();
  const facts = { groups, roles, hosts };
  if (!dir.updater) return facts;
  const { userId, host } = dir.updater;
  const conditions = dir.realm.clientPolicies.policies.flatMap((p) => (p.enabled ? p.conditions : []));
  for (const { condition, configuration } of conditions) {
    if (
      condition === 'client-updater-source-host' &&
      (await host.matches(list(configuration['trusted-hosts'])))
    )
      hosts.add(configuration);
  }
  if (!userId) return facts;
  const checkGroups = conditions.some((c) => c.condition === 'client-updater-source-groups');
  const names = new Set(
    conditions.flatMap((c) =>
      c.condition === 'client-updater-source-roles' ? list(c.configuration.roles) : [],
    ),
  );
  if ((checkGroups || names.size) && (await dir.table('user').where({ id: userId }).first('id'))) {
    if (checkGroups) for (const group of await dir.targets(userId, 'group')) groups.add(group.path);
    if (names.size) {
      const effective = new Set((await dir.roles(userId)).map((r) => r.id));
      for (const name of names) {
        const role = await lookupRole(dir, name);
        if (role && effective.has(role.id)) roles.add(name);
      }
    }
  }
  return facts;
}

interface Context {
  identityProvider?: string;
  newNodeClient?: boolean;
  previous?: Client | undefined;
  creating?: boolean;
  updater?: Awaited<ReturnType<typeof updaterFacts>>;
  acr?: string[] | undefined;
  grant?: string;
  source?: UpdateSource;
  scope?: string;
}
function matches({ condition, configuration: c }: Condition, client: Client, ctx: Context) {
  // During initial node registration Java has a node list and no saved client model yet.
  if (
    ctx.newNodeClient &&
    ['client-type', 'client-access-type', 'client-roles', 'client-attributes'].includes(condition)
  )
    return truth(c['is-negative-logic']);
  let match: boolean;
  switch (condition) {
    case 'identity-provider-alias':
      if (ctx.identityProvider === undefined) return undefined;
      match = list(c.identity_provider_aliases).includes(ctx.identityProvider);
      break;
    case 'acr-condition':
      if (!ctx.acr) return undefined;
      match = ctx.acr.includes(String(c['acr-property']));
      break;
    case 'any-client':
      match = true;
      break;
    case 'client-type':
      match = c.protocol === client.protocol;
      break;
    case 'client-access-type':
      match = [client, ctx.previous].some(
        (target) =>
          target &&
          list(c.type).includes(
            target.bearerOnly ? 'bearer-only' : target.publicClient ? 'public' : 'confidential',
          ),
      );
      break;
    case 'grant-type':
      if (!ctx.grant) return undefined;
      match = list(c.grant_types).includes(ctx.grant);
      break;
    case 'client-updater-context':
      if (!ctx.source) return undefined;
      match = list(c['update-client-source']).includes(ctx.source);
      break;
    case 'client-updater-source-host':
      if (!ctx.source) return undefined;
      match = ctx.updater?.hosts.has(c) ?? false;
      break;
    case 'client-updater-source-roles':
      if (!ctx.source) return undefined;
      match = list(c.roles).some((role) => ctx.updater?.roles.has(role));
      break;
    case 'client-updater-source-groups':
      if (!ctx.source) return undefined;
      match = list(c.groups).some((group) =>
        ctx.updater?.groups.has(group.includes('/') ? group : '/' + group),
      );
      break;
    case 'client-roles':
      if (ctx.creating) return undefined;
      match = list(c.roles).some((role) => clientRoles.get(client)?.has(role));
      break;
    case 'client-attributes': {
      if (ctx.creating) return undefined;
      const pairs = attributePairs(c.attributes);
      const attributes = (ctx.previous ?? client).attributes;
      match =
        new Set(pairs.map((p) => p.key)).size === pairs.length &&
        pairs.every(({ key, value }) => Object.hasOwn(attributes, key) && attributes[key] === value);
      break;
    }
    case 'client-scopes': {
      if (ctx.scope === undefined) return undefined;
      const optional = ctx.scope.split(' ').filter((s) => client.optionalClientScopes.includes(s));
      const scopes =
        c.type === 'Default'
          ? client.defaultClientScopes
          : c.type === 'Any'
            ? [...client.defaultClientScopes, ...optional]
            : optional;
      match = list(c.scopes).some((s) => scopes.includes(s));
      break;
    }
    default:
      return false;
  }
  return truth(c['is-negative-logic']) ? !match : match;
}
export function executors(realm: Realm, client: Client, ctx: Context) {
  const active: Executor[] = [];
  for (const rule of realm.clientPolicies.policies) {
    if (!rule.enabled) continue;
    const votes = rule.conditions.map((c) => matches(c, client, ctx));
    if (
      !votes.includes(true) ||
      votes.includes(false) ||
      (rule.mode === 'STRICT' && votes.includes(undefined))
    )
      continue;
    for (const name of rule.profiles) {
      const profile =
        realm.clientProfiles.profiles.find((p) => p.name === name) ??
        globalProfiles.find((p) => p.name === name);
      if (!profile) fail(400, 'Client profile missing', 'invalid_request');
      active.push(...(profile.executors ?? []));
    }
  }
  return active;
}
export interface BrowserPolicy {
  originalLevel: number;
  grant: string;
  scope: string;
  acr: string[];
  selection?: { alias: string; level?: number } | undefined;
}
export function selectedFlow(rules: Executor[]): BrowserPolicy['selection'] {
  // An executor replaces the entire selection, including any previous level.
  const rule = rules.filter((r) => r.executor === 'auth-flow-enforcer').at(-1);
  if (!rule) return;
  const alias = string(rule.configuration['auth-flow-alias'], 'auth-flow-alias');
  const level = rule.configuration['auth-flow-loa'];
  return level == null ? { alias } : { alias, level: Number(level) };
}

function reject(message: string): never {
  fail(400, message, 'invalid_client_metadata');
}
function checkUri(uri: string, c: Data, strict: boolean) {
  const url = URL.parse(uri);
  if (!url || url.username || url.password || /[#\\\s]/.test(uri)) reject('Invalid client URI');
  const host = url.hostname;
  const loopback =
    (host === '127.0.0.1' && truth(c['allow-ipv4-loopback-address'])) ||
    (host === '[::1]' && truth(c['allow-ipv6-loopback-address']));
  const privateScheme =
    truth(c['allow-private-use-uri-scheme']) && /^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+:$/.test(url.protocol);
  if (
    url.protocol !== 'https:' &&
    !(url.protocol === 'http:' && (loopback || truth(c['allow-http-scheme']))) &&
    !privateScheme
  )
    reject('Insecure client URI');
  if (
    strict &&
    uri.includes('*') &&
    !(truth(c['allow-wildcard-context-path']) && uri.endsWith('/*') && uri.indexOf('*') === uri.length - 1)
  )
    reject('Invalid redirect wildcard');
  const domains = list(c['allow-permitted-domains']);
  if (domains.length && !domains.some((d) => host === d || host.endsWith('.' + d)))
    reject('Unapproved redirect domain');
}
function checkFrontChannel(rule: Executor) {
  if (rule.executor === 'secure-logout' && !truth(rule.configuration['allow-front-channel-logout']))
    fail(400, 'Front-channel logout is not allowed for this client', 'invalid_registration');
}
export function checkLogoutPolicies(realm: Realm, client: Client, method: string) {
  for (const rule of executors(realm, client, {})) {
    if (method === 'GET') checkFrontChannel(rule);
    if (rule.executor === 'reject-request') fail(400, 'Request not allowed', 'invalid_request');
  }
}
async function mutationExecutors(
  dir: Directory,
  client: Client,
  source: UpdateSource,
  previous: Client | undefined,
) {
  if (previous && !clientRoles.has(client)) await loadPolicyRoles(dir, client);
  return executors(dir.realm, client, {
    source,
    previous,
    creating: !previous,
    updater: await updaterFacts(dir),
  });
}
function policyPatterns(values: string[]) {
  return values.flatMap((pattern) => {
    try {
      return [RE2JS.compile(pattern)];
    } catch {
      return [];
    }
  });
}
export async function checkNodePolicies(dir: Directory, client: Client, names: string[], creating = false) {
  if (!names.length) return;
  if (!creating && !clientRoles.has(client)) await loadPolicyRoles(dir, client);
  for (const { executor, configuration } of executors(dir.realm, client, { newNodeClient: creating })) {
    if (executor === 'reject-request') fail(400, 'Request not allowed', 'invalid_request');
    if (executor !== 'secure-client-node-hostname') continue;
    const patterns = policyPatterns(
      list(configuration['hostname-allowed-patterns']).filter((p) => p.length <= 300),
    );
    if (!patterns.length)
      fail(
        400,
        'No valid hostname patterns configured in the executor. Node registration is blocked by policy.',
        'invalid_request',
      );
    for (const name of names) {
      const canonical = (name.startsWith('[') ? name.slice(1, -1) : name).toLowerCase();
      if (!patterns.some((p) => p.matches(canonical)))
        fail(400, 'Client cluster node hostname is not permitted by policy.', 'invalid_request');
    }
  }
}
function allowedMappers(c: Data, proposed: Mapper[], previous: Mapper[]) {
  const allowed = new Set(list(c['allowed-protocol-mapper-types']));
  for (const m of proposed) {
    if (allowed.has(m.protocolMapper)) continue;
    const old = previous.find((p) => p.id === m.id);
    if (old?.protocolMapper === m.protocolMapper && isDeepStrictEqual(old.config, m.config)) continue;
    fail(
      400,
      "Protocol mapper type '" + m.protocolMapper + "' is not allowed by client policy",
      'invalid_request',
    );
  }
}
export async function checkMapperPolicies(dir: Directory, client: Client, proposed: Mapper[]) {
  for (const { executor, configuration } of await mutationExecutors(
    dir,
    client,
    'ByAuthenticatedUser',
    client,
  )) {
    if (executor === 'reject-request') fail(400, 'Request not allowed', 'invalid_request');
    if (executor === 'allowed-protocol-mappers')
      allowedMappers(configuration, proposed, client.protocolMappers);
  }
}
const uriAttributes = new Map([
  ['jwksUri', 'jwks.url'],
  ['requestUris', 'request.uris'],
  ['backchannelLogoutUrl', 'backchannel.logout.url'],
  ['frontChannelLogoutUrl', 'frontchannel.logout.url'],
  ['postLogoutRedirectUris', 'post.logout.redirect.uris'],
  ['cibaClientNotificationEndpoint', 'ciba.backchannel.client.notification.endpoint'],
]);
function uriValues(field: string, input: Data) {
  if (field === 'redirectUris' || field === 'webOrigins') return strings(input[field] ?? []).filter(Boolean);
  const direct = field === 'rootUrl' || field === 'baseUrl' || field === 'adminUrl';
  const value = direct ? input[field] : object(input.attributes ?? {})[uriAttributes.get(field) ?? field];
  if (value == null || value === '') return [];
  if (typeof value !== 'string') fail(400, 'Invalid ' + field, 'invalid_client_metadata');
  return field === 'requestUris' || field === 'postLogoutRedirectUris'
    ? value.split('##').filter(Boolean)
    : [value];
}

function checkUriPatterns(config: Data, input: Data, dynamic: boolean) {
  const selected = list(config['client-uri-fields']);
  const fields = selected.length
    ? selected.filter((field) => clientUriFields.includes(field))
    : clientUriFields;
  const patterns = policyPatterns(list(config['allowed-patterns']));
  for (const field of fields) {
    for (const value of uriValues(field, input)) {
      if (patterns.some((p) => p.matches(value))) continue;
      if (dynamic) fail(403, 'invalid_client_metadata', 'insufficient_scope');
      reject('Invalid ' + field + (patterns.length ? '' : ': No valid allowed patterns configured'));
    }
  }
}
export async function applyClientPolicies(
  dir: Directory,
  client: Client,
  source: UpdateSource,
  proposed: Data,
  previous: Client | undefined,
  registration?: Data,
) {
  const dynamic = !!registration;
  const creating = !previous;
  const rules = await mutationExecutors(dir, client, source, previous);
  for (const { executor, configuration: c } of rules) {
    const auto = truth(c['auto-configure']);
    if (executor === 'secure-client-uris-pattern') checkUriPatterns(c, registration ?? proposed, dynamic);
    // An unrelated partial update may suspend a client configured before this policy.
    if (
      proposed.frontchannelLogout === true ||
      (proposed.attributes &&
        Object.hasOwn(object(proposed.attributes), 'frontchannel.logout.url') &&
        client.attributes['frontchannel.logout.url']?.trim())
    )
      checkFrontChannel({ executor, configuration: c });
    if (executor === 'reject-request') fail(400, 'Request not allowed', 'invalid_request');
    if (executor === 'allowed-protocol-mappers' && proposed.protocolMappers)
      allowedMappers(c, client.protocolMappers, previous?.protocolMappers ?? []);
    if (executor === 'consent-required' && !client.consentRequired) {
      if (!auto) reject('Consent required');
      client.consentRequired = true;
    }
    if (executor === 'full-scope-disabled' && client.fullScopeAllowed) {
      if (!auto) reject('Full scope must be disabled');
      client.fullScopeAllowed = false;
    }
    if (client.protocol === 'saml') {
      if (executor === 'saml-avoid-redirect' && client.attributes['saml.force.post.binding'] !== 'true')
        reject('SAML POST binding required');
      if (
        executor === 'saml-signature-enforcer' &&
        ['saml.client.signature', 'saml.server.signature'].some((k) => client.attributes[k] !== 'true')
      )
        reject('SAML signatures required');
      if (executor === 'saml-secure-client-uris') {
        for (const uri of [
          ...client.redirectUris,
          client.adminUrl,
          ...Object.entries(client.attributes)
            .filter(([key]) => key.includes('_url_'))
            .map(([, value]) => value),
        ])
          if (uri) checkUri(uri, c, !truth(c['allow-wildcard-redirects']));
      }
      continue;
    }
    switch (executor) {
      case 'secure-response-type':
        if (auto) client.attributes['id.token.as.detached.signature'] = 'true';
        if (client.attributes['id.token.as.detached.signature']?.toLowerCase() !== 'true')
          reject('Invalid client metadata: ID Token as detached signature in disabled');
        break;
      case 'pkce-enforcer':
        if (auto) client.attributes['pkce.code.challenge.method'] = 'S256';
        if (client.attributes['pkce.code.challenge.method'] !== 'S256') reject('PKCE S256 required');
        break;
      case 'reject-implicit-grant':
        if (auto) client.implicitFlowEnabled = false;
        if (client.implicitFlowEnabled) reject('Implicit grant prohibited');
        break;
      case 'reject-ropc-grant':
        if (auto) client.directAccessGrantsEnabled = false;
        if (client.directAccessGrantsEnabled) reject('Password grant prohibited');
        break;
      case 'holder-of-key-enforcer':
        if (auto) client.attributes['tls.client.certificate.bound.access.tokens'] = 'true';
        if (!requiresCertificate(client)) reject('Invalid client metadata: MTLS token in disabled');
        break;
      case 'tls-client-auth-ca-subject-dn': {
        if (client.clientAuthenticatorType !== 'client-x509') break;
        const ca = string(c['ca-subject-dn'], 'ca-subject-dn', 4096),
          supplied = client.attributes['x509.casubjectdn'];
        if (supplied === undefined) client.attributes['x509.casubjectdn'] = ca;
        else if (truth(c.enforced) && !equalNames(ca, supplied))
          fail(400, 'Certificate Authority subject DN must be ' + ca, 'invalid_request');
        break;
      }
      case 'dpop-bind-enforcer':
        if (auto) client.attributes['dpop.bound.access.tokens'] = 'true';
        if (
          !(client.publicClient && truth(c['allow-only-refresh-token-binding'])) &&
          client.attributes['dpop.bound.access.tokens']?.toLowerCase() !== 'true'
        )
          reject('Invalid client metadata: DPoP token is disabled');
        break;
      case 'secure-ciba-req-sig-algorithm': {
        const alg = (client.attributes['ciba.backchannel.auth.request.signing.alg'] ??= String(
          c['default-algorithm'] ?? 'PS256',
        ));
        if (!secureAlgorithms.has(alg)) fail(400, 'not allowed signature algorithm.', 'invalid_request');
        break;
      }
      case 'secure-signature-algorithm': {
        const attributes = [
          'user.info.response.signature.alg',
          'request.object.signature.alg',
          'id.token.signed.response.alg',
          'token.endpoint.auth.signing.alg',
        ];
        if (!dynamic) attributes.push('access.token.signed.response.alg');
        for (const key of attributes) {
          const alg = (client.attributes[key] ??= String(c['default-algorithm'] ?? 'PS256'));
          if (!secureAlgorithms.has(alg)) fail(400, 'not allowed signature algorithm.', 'invalid_request');
        }
        break;
      }
      case 'secure-client-authenticator':
        if (
          creating &&
          !client.publicClient &&
          !client.bearerOnly &&
          proposed.clientAuthenticatorType === undefined &&
          typeof c['default-client-authenticator'] === 'string'
        )
          client.clientAuthenticatorType = c['default-client-authenticator'];
        if (
          !client.publicClient &&
          !client.bearerOnly &&
          !list(c['allowed-client-authenticators']).includes(
            client.clientAuthenticatorType ?? 'client-secret',
          )
        )
          reject('Client authenticator not allowed');
        break;
      case 'secure-client-uris':
        for (const uri of [
          ...client.redirectUris,
          client.adminUrl,
          client.rootUrl,
          client.baseUrl,
          ...(client.attributes['request.uris']?.split('##') ?? []),
        ])
          if (uri) checkUri(uri, c, false);
        break;
      case 'secure-redirect-uris-enforcer':
        for (const uri of client.redirectUris) checkUri(uri, c, true);
        break;
    }
  }
  return rules;
}
const secureAlgorithms = new Set(['PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512']);

export function assertionPolicies(
  rules: Executor[],
  event: string | undefined,
  issuer: string,
  evidence?: { audience: string; algorithm: string },
) {
  if (event === 'OAUTH2_DEVICE_AUTH') return;
  for (const { executor, configuration } of rules) {
    if (
      executor === 'secure-client-authentication-assertion' &&
      event !== 'LOGOUT' &&
      event !== 'CLIENT_LOGIN' &&
      evidence &&
      evidence.audience !== issuer
    )
      fail(400, 'invalid audience in client assertion', 'invalid_request');
    if (executor === 'secure-signature-algorithm-signed-jwt' && event) {
      if (!evidence && truth(configuration['require-client-assertion']))
        fail(400, 'client assertion is required.', 'invalid_request');
      if (evidence && !secureAlgorithms.has(evidence.algorithm))
        fail(400, 'not allowed signature algorithm.', 'invalid_request');
    }
  }
}
export function checkSubjectPolicies(rules: Executor[], claims: Data, requested?: string) {
  let restricted: Set<string> | undefined;
  for (const { executor, configuration } of rules) {
    if (executor === 'downscope-assertion-grant-enforcer') {
      const issued = scopeNames(typeof claims.scope === 'string' ? claims.scope : undefined);
      const missing = [...scopeNames(requested)].filter((name) => !issued.has(name));
      if (missing.length)
        fail(
          400,
          `Scopes [${missing.join(', ')}] not present in the initial access token [${[...issued].join(', ')}]`,
          'invalid_scope',
        );
      restricted = issued;
      continue;
    }
    if (executor !== 'jwt-claim-enforcer') continue;
    const name = configuration['claim-name'];
    const pattern = configuration['allowed-value'];
    if (typeof name !== 'string' || (pattern != null && typeof pattern !== 'string'))
      fail(400, 'Invalid configuration', 'invalid_request');
    if (!Object.hasOwn(claims, name) || claims[name] == null)
      fail(400, `Required claim '${name}' is missing from the token`, 'invalid_request');
    if (!pattern?.trim()) continue;
    const value = claims[name];
    if (typeof value !== 'string' && typeof value !== 'number')
      fail(400, `Value type for claim '${name}' not allowed`, 'invalid_request');
    const [allowed] = policyPatterns([pattern]);
    if (!allowed) fail(400, 'Invalid configuration', 'invalid_request');
    if (!allowed.matches(String(value)))
      fail(400, `Value for claim '${name}' not allowed`, 'invalid_request');
  }
  return restricted;
}

export function requestPolicies(realm: Realm, client: Client, ctx: Context) {
  const rules = executors(realm, client, ctx);
  for (const { executor, configuration: c } of rules) {
    if (executor === 'reject-request') fail(400, 'Request not allowed', 'invalid_request');
    if (executor === 'reject-ropc-grant' && ctx.grant === 'password')
      fail(400, 'resource owner password credentials grant is prohibited.', 'invalid_grant');
    if (executor === 'confidential-client' && client.publicClient)
      fail(400, 'Confidential client required', 'invalid_client');
    if (
      executor === 'secure-client-authenticator' &&
      !client.publicClient &&
      !list(c['allowed-client-authenticators']).includes(client.clientAuthenticatorType ?? 'client-secret')
    )
      fail(401, 'Client authenticator not allowed', 'invalid_client');
  }
  return rules;
}
