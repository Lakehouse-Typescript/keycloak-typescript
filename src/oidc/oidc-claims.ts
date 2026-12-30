import { adminAudience } from '../admin/admin-client.js';
import { acrClaim } from '../authentication/assurance.js';
import { transformRoles } from '../admin/role-transform.js';
import { methodReferences } from '../authentication/auth-methods.js';
import { applyRequestedClaims } from '../claims/requested-claims.js';
import { randomUUID } from 'node:crypto';
import { downscopedToken, lightweightClient, lightweightToken, tokenPrefix } from './token-context.js';
import { claimPath, writeClaim, includeClaim } from '../claims/claim-mapping.js';
import type { Tokens } from './tokens.js';
import { pairwiseSubject } from './pairwise.js';
import { sessionNotes, noteClaims, type SessionNotes } from '../sessions/session-notes.js';
import type { JWTPayload } from 'jose';
import type { Directory, Client, User, Role } from '../model.js';
import { fail, now, scopeNames } from '../http.js';
import { attributeSources, effective, mappedClaims, roleScope, type Mapper } from '../claims/scopes.js';
import { offlineScope, sessionLimits, accessDeadline } from '../sessions/session-policy.js';

type Effective = Awaited<ReturnType<typeof effective>>;
type Context = {
  iss: string;
  sid: string;
  iat: number;
  exp: number;
  auth_time?: number;
};

function origins(client: Client, issuer: string) {
  const result = new Set(client.webOrigins);
  if (result.delete('+')) {
    for (const uri of client.redirectUris) {
      const value = URL.parse(uri, issuer);
      if (value && ['http:', 'https:'].includes(value.protocol)) result.add(value.origin);
    }
  }
  return [...result];
}

function audience(
  mappers: Mapper[],
  target: 'lightweight' | 'access' | 'id' | 'introspection',
  names: Set<string>,
  issuer: string,
) {
  for (const { protocolMapper, config, parameters } of mappers) {
    if (!includeClaim(config, target)) continue;
    if (protocolMapper === 'oidc-parameterized-scope-audience-mapper') {
      for (const p of parameters ?? []) names.add(p.value);
      continue;
    }
    if (protocolMapper === 'oidc-admin-api-audience-mapper' && target !== 'id') {
      names.add(adminAudience(issuer));
      continue;
    }
    if (protocolMapper !== 'oidc-audience-mapper') continue;
    const name = config['included.client.audience'] || config['included.custom.audience'];
    if (name) names.add(name);
  }
}

const realmRole = 'oidc-usermodel-realm-role-mapper';
const clientRole = 'oidc-usermodel-client-role-mapper';
function mapsRoles(m: Mapper) {
  return m.protocolMapper === realmRole || m.protocolMapper === clientRole;
}
async function scopedRoles(
  dir: Directory,
  client: Client,
  user: User,
  scopes: Effective,
  offline = false,
  live?: Role[],
) {
  const allowed = await roleScope(dir, client, scopes.active);
  const assigned = (live ?? (await dir.roles(user.id))).filter((r) => !allowed || allowed.has(r.id));
  if (offline && !assigned.some((r) => !r.clientRole && r.name === offlineScope))
    fail(400, 'Offline tokens not allowed for the user or client', 'not_allowed');
  const realm: string[] = [];
  const clients = new Map<string, string[]>();
  const byId = new Map<string, string[]>();
  for (const role of assigned) {
    if (!role.clientRole) realm.push(role.name);
    else {
      let names = byId.get(role.containerId);
      if (!names) {
        names = [];
        byId.set(role.containerId, names);
        clients.set((await dir.get('client', role.containerId)).clientId, names);
      }
      names.push(role.name);
    }
  }
  await transformRoles(dir, scopes.mappers, realm, clients);
  return { realm, clients };
}
type RoleSet = Awaited<ReturnType<typeof scopedRoles>>;
function roleClaims(
  mappers: Mapper[],
  target: 'lightweight' | 'access' | 'id' | 'userinfo' | 'introspection',
  roles: RoleSet | undefined,
  result: Record<string, unknown>,
) {
  if (!roles) return result;
  const resources: Record<string, { roles: string[] }> = Object.create(null);
  const realm: string[] = [];
  const custom = new Map<string, Set<string>>();
  for (const m of mappers) {
    const c = m.config,
      claim = c['claim.name'];
    if (!mapsRoles(m) || !claim || !includeClaim(c, target)) continue;
    const add = (key: string, values: string[]) => {
      if (!values.length) return;
      const set = custom.get(key) ?? new Set<string>();
      for (const value of values) set.add(value);
      custom.set(key, set);
      writeClaim(
        result,
        claimPath(key),
        c.multivalued === 'true' ? [...set] : values[0],
        c['jsonType.label'],
      );
    };
    if (m.protocolMapper === realmRole) {
      const names = roles.realm.map((r) => (c['usermodel.realmRoleMapping.rolePrefix'] ?? '') + r);
      if (claim === 'realm_access.roles') realm.push(...names);
      else add(claim, names);
    } else {
      const only = c['usermodel.clientRoleMapping.clientId'];
      for (const [client, names] of roles.clients) {
        if (only && only !== client) continue;
        const expand = (text: string) => text.replaceAll('${client_id}', () => client);
        const prefix = expand(c['usermodel.clientRoleMapping.rolePrefix'] ?? '');
        const values = names.map((r) => prefix + r);
        if (claim === 'resource_access.${client_id}.roles')
          (resources[client] ??= { roles: [] }).roles.push(...values);
        else add(expand(claim), values);
      }
    }
  }
  if (realm.length) result.realm_access = { roles: [...new Set(realm)] };
  if (Object.keys(resources).length) result.resource_access = resources;
  return result;
}
type Verified = NonNullable<Awaited<ReturnType<Tokens['inspect']>>>;
export async function issuedScopes(dir: Directory, { client, user, payload, session }: Verified) {
  const issued = scopeNames(typeof payload.scope === 'string' ? payload.scope : undefined);
  const names = new Set([...client.defaultClientScopes, ...issued]);
  return effective(
    dir,
    client,
    [...names].join(' '),
    user,
    session.organization_id,
    undefined,
    downscopedToken(payload.jti) ? issued : undefined,
    session.scope_bindings ? JSON.parse(session.scope_bindings) : {},
  );
}

// Full tokens carry the scope decision made at issuance. Rebuild the missing
// mappings for lightweight tokens, intersecting both forms with current grants.
export async function authorizedRoles(
  dir: Directory,
  verified: Verified,
  resource?: string,
  resolved?: JWTPayload,
) {
  const { client, user, payload } = verified;
  const live = await dir.roles(user.id);
  let claims = resolved ?? payload;
  if (!resolved && lightweightToken(payload.jti)) {
    const scopes = await issuedScopes(dir, verified);
    const mapped = await scopedRoles(dir, client, user, scopes, false, live);
    if (downscopedToken(payload.jti)) {
      const audience = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
      for (const name of mapped.clients.keys()) if (!audience.includes(name)) mapped.clients.delete(name);
    }
    claims = roleClaims(scopes.mappers, 'access', mapped, {});
  }
  const access = claims.resource_access as Record<string, { roles?: unknown }> | undefined;
  const realm = (claims.realm_access as { roles?: unknown } | undefined)?.roles;
  const ids = [...new Set(live.filter((r) => r.clientRole).map((r) => r.containerId))];
  const names = new Map<string, string>();
  for (let i = 0; i < ids.length; i += 500) {
    for (const row of await dir
      .table('client')
      .whereIn('id', ids.slice(i, i + 500))
      .select('name', 'id'))
      names.set(row.id, row.name);
  }
  return live.filter((role) => {
    const name = names.get(role.containerId);
    if (resource && name !== resource) return false;
    const roles = role.clientRole ? name && access?.[name]?.roles : realm;
    return Array.isArray(roles) && roles.includes(role.name);
  });
}

export async function userInfoClaims(
  dir: Directory,
  client: Client,
  user: User,
  scopes: Effective,
  verified?: Verified,
) {
  const session = verified?.session;
  const subject = verified
    ? (verified.payload.sub ?? user.id)
    : (pairwiseSubject(client, scopes.mappers, user.id) ?? user.id);
  const result = {
    sub: subject,
    ...(await profileClaims(dir, client, user, scopes, sessionNotes(session), 'userinfo')),
    ...(scopes.mappers.some(
      (m) => m.protocolMapper === 'oidc-session-state-mapper' && includeClaim(m.config, 'userinfo'),
    )
      ? { session_state: session?.sign_in ?? session?.id ?? randomUUID() }
      : {}),
  };
  if (session?.client_id === client.id)
    applyRequestedClaims(result, user, scopes.mappers, 'userinfo', session.requested_claims);
  return result;
}

async function profileClaims(
  dir: Directory,
  client: Client,
  user: User,
  scopes: Effective,
  notes: SessionNotes,
  target: 'userinfo' | 'introspection',
  resolved?: RoleSet,
) {
  const { mappers, organizations } = scopes;
  const include = mappers.some((m) => mapsRoles(m) && includeClaim(m.config, target));
  const roles = resolved ?? (include ? await scopedRoles(dir, client, user, scopes) : undefined);
  return roleClaims(
    mappers,
    target,
    roles,
    noteClaims(mappers, notes, target, await mappedClaims(dir, user, mappers, target, organizations)),
  );
}

const tokenFields = [
  'jti',
  'typ',
  'sub',
  'iat',
  'exp',
  'nbf',
  'azp',
  'iss',
  'nonce',
  'scope',
  'sid',
  'aud',
  'cnf',
  'act',
  'authorization',
  'resource_server',
  'resource_audience',
  'reuse_id',
  'aud_x',
];
export async function introspectionClaims(dir: Directory, verified: Verified) {
  const { user, client, payload, session } = verified;
  const scopes = await issuedScopes(dir, verified);
  // Rebuild optional claims from current mappers so removing a mapper also affects older tokens.
  const core = Object.fromEntries(
    tokenFields.filter((key) => Object.hasOwn(payload, key)).map((key) => [key, payload[key]]),
  );
  const selected = scopes.mappers.filter((m) => includeClaim(m.config, 'introspection'));
  const has = (type: string) => selected.some((m) => m.protocolMapper === type);
  const roles =
    has('oidc-audience-resolve-mapper') || selected.some(mapsRoles)
      ? await scopedRoles(dir, client, user, scopes)
      : undefined;
  const audiences = new Set<string>(
    Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [],
  );
  // Exchanges can narrow the client set. Re-evaluating an audience mapper must
  // not restore a client excluded by the requested audience.
  const exchange =
    typeof payload.jti === 'string' && /^(?:on|of|tr)(?:lt|rt)te:/.test(payload.jti) && audiences.size > 0;
  if (exchange) {
    if (roles) for (const name of roles.clients.keys()) if (!audiences.has(name)) roles.clients.delete(name);
  } else {
    audience(selected, 'introspection', audiences, String(payload.iss));
    if (roles && has('oidc-audience-resolve-mapper'))
      for (const name of roles.clients.keys()) if (name !== client.clientId) audiences.add(name);
  }
  if (audiences.size) core.aud = audiences.size === 1 ? [...audiences][0] : [...audiences];
  if (has('oidc-sub-mapper')) core.sub = payload.sub ?? user.id;
  if (has('oidc-acr-mapper'))
    core.acr = acrClaim(client, dir.realm, session.assurance, session.client_id === client.id);
  if (has('oidc-session-state-mapper')) core.session_state = session.sign_in ?? session.id;
  if (has('oidc-allowed-origins-mapper')) {
    const web = origins(client, String(payload.iss));
    if (web.length) core['allowed-origins'] = web;
  }
  if (
    session.auth_time !== null &&
    selected.some(
      (m) =>
        m.protocolMapper === 'oidc-usersessionmodel-note-mapper' &&
        m.config['user.session.note'] === 'AUTH_TIME' &&
        m.config['claim.name'] === 'auth_time',
    )
  )
    core.auth_time = session.auth_time;
  const claims: JWTPayload = {
    ...(await profileClaims(dir, client, user, scopes, sessionNotes(session), 'introspection', roles)),
    ...core,
  };
  if (claims.scope === '') delete claims.scope;
  // Response metadata is separate from the optional signed representation.
  for (const key of ['jwt', 'active', 'client_id', 'token_type']) delete claims[key];
  return claims;
}

// Signing, encryption and session persistence stay outside claim evaluation.
export async function tokenClaims(
  dir: Directory,
  client: Client,
  user: User,
  scopes: Effective,
  context: Context,
  options: {
    lightweight?: boolean;
    transient?: boolean;
    notes?: SessionNotes;
    requestedClaims?: string | null;
    completed?: string | null;
    acr?: string;
    offline?: boolean;
    audiences?: string[] | undefined;
    preview?: boolean;
    identity: boolean;
  },
) {
  const { mappers, visible, organizations } = scopes;
  const { auth_time, ...base } = context;
  const sources = attributeSources(dir, user);
  const pairwise = pairwiseSubject(client, mappers, user.id);
  const accessTarget = (options.lightweight ?? lightweightClient(client)) ? 'lightweight' : 'access';
  const methods = mappers.some(
    (m) =>
      m.protocolMapper === 'oidc-amr-mapper' &&
      (includeClaim(m.config, accessTarget) || (options.identity && includeClaim(m.config, 'id'))),
  )
    ? await methodReferences(dir, options.completed)
    : [];
  const common = async (target: 'lightweight' | 'access' | 'id') => {
    const enabled = (name: string) =>
      mappers.some((m) => m.protocolMapper === name && includeClaim(m.config, target));
    const authTime = mappers.some(
      (m) =>
        m.protocolMapper === 'oidc-usersessionmodel-note-mapper' &&
        m.config['user.session.note'] === 'AUTH_TIME' &&
        m.config['claim.name'] === 'auth_time' &&
        includeClaim(m.config, target),
    );
    return {
      ...base,
      ...(pairwise || target !== 'lightweight' || options.transient || enabled('oidc-sub-mapper')
        ? { sub: pairwise ?? user.id }
        : {}),
      azp: client.clientId,
      ...(authTime && auth_time !== undefined ? { auth_time } : {}),
      ...(enabled('oidc-amr-mapper') ? { amr: methods } : {}),
      ...(enabled('oidc-session-state-mapper') ? { session_state: context.sid } : {}),
      ...(enabled('oidc-acr-mapper') ? { acr: options.acr ?? acrClaim(client, dir.realm) } : {}),
      ...roleClaims(
        mappers,
        target,
        roles,
        noteClaims(
          mappers,
          options.notes ?? {},
          target,
          await mappedClaims(dir, user, mappers, target, organizations, sources),
        ),
      ),
    };
  };
  const accessMappers = mappers.filter((m) => includeClaim(m.config, accessTarget));
  const has = (type: string) => accessMappers.some((m) => m.protocolMapper === type);
  const resolve = has('oidc-audience-resolve-mapper');
  const audiences = new Set<string>();
  const roles =
    resolve || mappers.some(mapsRoles) || options.offline
      ? await scopedRoles(dir, client, user, scopes, options.offline)
      : undefined;
  if (roles && resolve)
    for (const name of roles.clients.keys()) if (name !== client.clientId) audiences.add(name);
  audience(mappers, accessTarget, audiences, context.iss);
  const requested = options.audiences;
  if (requested?.length) {
    const missing = requested.filter((a) => !audiences.has(a));
    if (missing.length)
      fail(
        options.preview ? 404 : 400,
        'Requested audience not available: ' + missing.join(', '),
        options.preview ? undefined : 'invalid_request',
      );
    for (const name of audiences) if (!requested.includes(name)) audiences.delete(name);
    if (roles)
      for (const name of roles.clients.keys()) if (!requested.includes(name)) roles.clients.delete(name);
  }
  const web = has('oidc-allowed-origins-mapper') ? origins(client, context.iss) : [];
  const access: JWTPayload = {
    ...(await common(accessTarget)),
    typ: 'Bearer',
    scope: visible,
    ...(web.length ? { 'allowed-origins': web } : {}),
    ...(audiences.size ? { aud: audiences.size === 1 ? [...audiences][0]! : [...audiences] } : {}),
  };
  if (options.transient) delete access.sid;
  let identity: JWTPayload | undefined;
  if (options.identity) {
    const recipients = new Set([client.clientId]);
    audience(mappers, 'id', recipients, context.iss);
    identity = {
      ...(await common('id')),
      typ: 'ID',
      aud: recipients.size === 1 ? client.clientId : [...recipients],
    };
    if (options.transient) delete identity.sid;
    applyRequestedClaims(identity, user, mappers, 'id', options.requestedClaims);
  }
  return { access, identity };
}

export async function exampleToken(
  dir: Directory,
  client: Client,
  user: User,
  issuer: string,
  scopes: Effective,
  identity = false,
  audiences: string[] = [],
) {
  const iat = now();
  const { accessLimit } = sessionLimits(dir.realm, client, iat, iat, iat, false);
  const result = await tokenClaims(
    dir,
    client,
    user,
    scopes,
    { iss: issuer, iat, exp: accessDeadline(dir.realm, client, iat, iat, accessLimit), sid: randomUUID() },
    { identity, audiences, preview: true },
  );
  return {
    ...(result.identity ?? result.access),
    jti: (result.identity ? '' : tokenPrefix(lightweightClient(client))) + randomUUID(),
  };
}
