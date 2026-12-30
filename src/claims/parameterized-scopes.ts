import { principalPermissions } from '../admin/admin-v2-evaluation.js';
import { RE2JS } from 're2js';
import type { DB } from '../database.js';
import type { Client, Directory, User } from '../model.js';
import type { ClientScope, Mapper } from './scopes.js';
import { validatedUser } from '../ldap/ldap-validation.js';
import { fail } from '../http.js';

const enabled = new WeakSet<object>();
export function enableParameters(db: DB) {
  enabled.add(db.client.config);
}
export const parametersEnabled = (db: DB) => enabled.has(db.client.config);
export const parameterTypes = [
  'boolean',
  'user-delegation',
  'string',
  'custom',
  'client-delegation',
  'integer',
  'username',
].map((name) => ({ name, repeatable: !['boolean', 'user-delegation', 'client-delegation'].includes(name) }));
export const parameterized = (s: ClientScope) =>
  s.attributes['is.parameterized.scope']?.toLowerCase() === 'true';
const kind = (s: ClientScope) => s.attributes['parameterized.scope.type'];
const regexp = (s: ClientScope) => s.attributes['parameterized.scope.regexp'];
const repeatable = (s: ClientScope) =>
  s.attributes['parameterized.scope.repeatable']?.toLowerCase() === 'true' ||
  (s.attributes['parameterized.scope.repeatable'] === undefined &&
    parameterTypes.some((t) => t.name === kind(s) && t.repeatable));
export function checkDefault(s: ClientScope) {
  if (parameterized(s)) fail(400, 'A parameterized client scope must be optional');
}
export async function validateParameters(dir: Directory, s: ClientScope, previous?: ClientScope) {
  if (!parameterized(s)) return;
  if (!parametersEnabled(dir.db) || s.protocol !== 'openid-connect')
    fail(400, 'Enable parameterized scopes for OpenID Connect');
  if (!parameterTypes.some((t) => t.name === kind(s))) fail(400, 'Invalid parameter type');
  const pattern = regexp(s);
  if (kind(s) === 'custom' && !pattern) fail(400, 'Custom parameterized scope type requires a regex pattern');
  if (pattern) {
    if (pattern.length > 512) fail(400, 'Scope pattern too long');
    try {
      RE2JS.compile(pattern);
    } catch {
      fail(400, 'Invalid parameterized scope pattern');
    }
  }
  if (previous && !parameterized(previous)) {
    if (
      (await dir.assigned('scope', 'default')).some((e) => e.id === s.id) ||
      (await dir.list('client')).some((c) => c.defaultClientScopes.includes(previous.name))
    )
      fail(400, 'Remove default assignments before making a scope parameterized');
  }
}
function valid(s: ClientScope, value: string) {
  if (!value || value.length > 255) return false;
  switch (kind(s)) {
    case 'string':
    case 'username':
    case 'user-delegation':
    case 'client-delegation':
      return true;
    case 'integer': {
      if (!/^[+-]?\d+$/.test(value)) return false;
      const parsed = BigInt(value);
      return BigInt.asIntN(64, parsed) === parsed;
    }
    case 'boolean':
      return /^(?:true|false)$/i.test(value);
    case 'custom': {
      const pattern = regexp(s);
      if (!pattern) return false;
      try {
        return RE2JS.compile(pattern).matcher(value).matches();
      } catch {
        return false;
      }
    }
    default:
      return false;
  }
}
export interface Parameter {
  value: string;
  userId?: string;
}
export interface ParameterRequest {
  scope: ClientScope;
  value: string;
}
export function parameterRequests(
  dir: Directory,
  client: Client,
  catalog: ClientScope[],
  names: Iterable<string>,
  strict = false,
) {
  const requests = new Map<string, ParameterRequest>();
  if (!parametersEnabled(dir.db) || client.protocol !== 'openid-connect') return requests;
  const options = catalog
    .filter((s) => s.protocol === client.protocol && client.optionalClientScopes.includes(s.name))
    .sort((a, b) => b.name.length - a.name.length);
  const seen = new Set<string>();
  for (const name of names) {
    const scope = options.find((s) => s.name === name || (parameterized(s) && name.startsWith(s.name + ':')));
    if (!scope || !parameterized(scope)) continue;
    const value = name.slice(scope.name.length + 1);
    if (!valid(scope, value) || (seen.has(scope.id) && !repeatable(scope))) {
      if (strict) fail(400, 'Invalid scopes: ' + name, 'invalid_scope');
      continue;
    }
    seen.add(scope.id);
    requests.set(name, { scope, value });
  }
  return requests;
}
export type ScopeBindings = Record<string, { id: string; target?: string }>;
async function lookup(dir: Directory, value: string) {
  const name = value.toLowerCase();
  let u = await dir.byName('user', name);
  if (!u && name.includes('@') && dir.realm.loginWithEmailAllowed) {
    const row = await dir.table('user').where({ email: name }).first('data');
    if (row) u = JSON.parse(row.data);
  }
  return u?.enabled ? validatedUser(dir, u) : undefined;
}
export async function resolveParameters(
  dir: Directory,
  user: User,
  requests: Map<string, ParameterRequest>,
  bound?: ScopeBindings,
) {
  const bindings: ScopeBindings = Object.create(null);
  const groups = new Map<string, Parameter[]>();
  for (const [name, { scope, value }] of requests) {
    if (bound && bound[name]?.id !== scope.id) continue;
    const type = kind(scope);
    let target: User | undefined;
    if (type === 'username' || type === 'user-delegation' || type === 'client-delegation') {
      const client = type === 'client-delegation' ? await dir.byName('client', value) : undefined;
      if (type === 'client-delegation' && (!client?.enabled || !client.serviceAccountsEnabled)) continue;
      target = await lookup(dir, client ? 'service-account-' + client.clientId : value);
      if (!target?.enabled || target.id === user.id) continue;
      if (type !== 'username') {
        if (target.serviceAccountClientId !== client?.clientId) continue;
        const grants = await principalPermissions(dir, target, client);
        if (!grants || !(await grants.user(user.id)).delegate) continue;
      }
    }
    if (bound && bound[name]?.target !== target?.id) continue;
    bindings[name] = { id: scope.id, ...(target ? { target: target.id } : {}) };
    const values = groups.get(scope.id) ?? [];
    values.push({ value, ...(target ? { userId: target.id } : {}) });
    groups.set(scope.id, values);
  }
  return { bindings, groups };
}
export function evaluatedScope(s: ClientScope, parameters: Parameter[]): ClientScope {
  return {
    ...s,
    parameters,
    protocolMappers: s.protocolMappers.map((m) =>
      m.protocolMapper.startsWith('oidc-parameterized-scope-')
        ? {
            ...m,
            parameters,
            repeatable: repeatable(s),
            allowUserData:
              kind(s) === 'user-delegation' || s.attributes['parameterized.scope.allow.user.data'] === 'true',
          }
        : m,
    ),
  };
}
export async function parameterClaim(dir: Directory, user: User, mapper: Mapper) {
  const { parameters, config, protocolMapper } = mapper;
  if (!parameters?.length) return;
  const values: string[] = [];
  if (protocolMapper === 'oidc-parameterized-scope-mapper') values.push(...parameters.map((p) => p.value));
  if (protocolMapper === 'oidc-parameterized-scope-client-sub-mapper') {
    for (const p of parameters) {
      const service = await dir.byName('user', 'service-account-' + p.value.toLowerCase());
      if (service?.serviceAccountClientId === p.value) values.push(service.id);
    }
  }
  if (protocolMapper === 'oidc-parameterized-scope-user-property-mapper') {
    const attr = config['user.attribute'];
    if (!attr) return;
    let grants;
    if (!mapper.allowUserData) {
      const management = await dir.byName('client', 'realm-management');
      if (
        !management ||
        !(await dir.roles(user.id)).some(
          (r) => r.containerId === management.id && ['view-users', 'manage-users'].includes(r.name),
        )
      ) {
        grants = await principalPermissions(dir, user);
        if (!grants) return;
      }
    }
    for (const p of parameters) {
      if (!p.userId || (grants && !(await grants.user(p.userId)).view)) continue;
      const target = await dir.get('user', p.userId);
      if (!target.enabled) continue;
      if (Object.hasOwn(target.attributes, attr) && target.attributes[attr]?.length)
        values.push(...target.attributes[attr]!);
      else if (['username', 'id', 'firstName', 'lastName', 'email', 'emailVerified'].includes(attr)) {
        const value = target[attr as keyof User];
        if (value != null) values.push(String(value));
      }
    }
  }
  if (values.length) return mapper.repeatable ? values : values[0];
}
