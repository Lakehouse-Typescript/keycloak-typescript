import { adminStore, bindAdminPermission } from '../admin/admin-v2.js';
import { matches } from '../admin/admin-helpers.js';
import { randomUUID } from 'node:crypto';
import { Resources } from './resources.js';
import { RE2JS } from 're2js';
import type { Client, Data, Directory } from '../model.js';
import { fail, object, string } from '../http.js';
import {
  array,
  choice,
  permission,
  resolve,
  saveResource,
  saveScope,
  settings,
  strategy,
  textFields,
  viewResource,
  type Policy,
  type Server,
} from './store.js';

export const providers = [
  ['regex', 'Regex'],
  ['role', 'Role'],
  ['resource', 'Resource-Based', 'Permission'],
  ['scope', 'Scope-Based', 'Permission'],
  ['client', 'Client'],
  ['time', 'Time', 'Time Based'],
  ['user', 'User'],
  ['client-scope', 'Client Scope'],
  ['group', 'Group'],
  ['aggregate', 'Aggregated', 'Others'],
].map(([type, name, group]) => ({ type, name, group: group ?? 'Identity Based' }));
export const timeUnits = {
  year: [1, 9999],
  month: [1, 12],
  dayMonth: [1, 31],
  hour: [0, 23],
  minute: [0, 59],
} as const;
export function timeValue(value: string) {
  const match = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?(?:Z)?$/.exec(value);
  if (!match) fail(400, 'Invalid UTC policy timestamp');
  const time = Date.parse(value.replace(' ', 'T').replace(/Z$/, '') + 'Z');
  if (!Number.isFinite(time)) fail(400, 'Invalid UTC policy timestamp');
  return time;
}
export function parseList(value: unknown) {
  if (typeof value !== 'string') return array(value);
  try {
    return array(JSON.parse(value));
  } catch {
    return fail(400, 'Invalid policy list');
  }
}
const fields: Record<string, string> = {
  role: 'roles',
  user: 'users',
  group: 'groups',
  client: 'clients',
  'client-scope': 'clientScopes',
};
export interface Ref {
  id: string;
  required?: boolean;
  extendChildren?: boolean;
}
export function references(policy: Policy): Ref[] {
  const key = fields[policy.type];
  return key
    ? parseList(policy.config[key]).map((v) => (typeof v === 'string' ? { id: v } : (v as Ref)))
    : [];
}
export function detachPrincipals(server: Server, ids: Set<string>) {
  const dropped = new Set<string>();
  for (const policy of server.policies) {
    const field = fields[policy.type];
    if (!field) continue;
    const refs = references(policy);
    const retained = refs.filter((ref) => !ids.has(ref.id));
    if (refs.length === retained.length) continue;
    if (!retained.length || refs.some((ref) => ref.required && ids.has(ref.id))) dropped.add(policy.id);
    else
      policy.config[field] = JSON.stringify(
        retained.map((ref) => (policy.type === 'user' || policy.type === 'client' ? ref.id : ref)),
      );
  }
  // Retiring a condition must not turn a conjunction into a less restrictive grant.
  if (!dropped.size) return;
  let previous = 0;
  while (previous !== dropped.size) {
    previous = dropped.size;
    for (const policy of server.policies)
      if (policy.policies.some((id) => dropped.has(id))) dropped.add(policy.id);
  }
  server.policies = server.policies.filter((p) => !dropped.has(p.id));
}
export async function identityEntries(dir: Directory, type: string) {
  if (type === 'role') {
    const clients = new Map((await dir.list('client')).map((c) => [c.id, c.clientId]));
    return (await dir.list('role')).map((r) => ({
      id: r.id,
      name: r.clientRole ? clients.get(r.containerId) + '/' + r.name : r.name,
    }));
  }
  if (type === 'group') return (await dir.list('group')).map((g) => ({ id: g.id, name: g.path }));
  if (type === 'client') return (await dir.list('client')).map((c) => ({ id: c.id, name: c.clientId }));
  if (type === 'client-scope') return (await dir.list('scope')).map((s) => ({ id: s.id, name: s.name }));
  return (await dir.list('user')).map((u) => ({ id: u.id, name: u.username }));
}
function boolean(value: unknown) {
  if (value === true || value === 'true') return true;
  if (value === undefined || value === false || value === 'false') return false;
  return fail(400, 'Invalid policy boolean');
}
function validateGraph(server: Server, root: Policy) {
  const stack = new Set<string>(),
    visited = new Set<string>();
  function visit(p: Policy) {
    if (stack.has(p.id) || stack.size >= 32) fail(400, 'Invalid policy dependency');
    if (visited.has(p.id)) return;
    stack.add(p.id);
    for (const id of p.policies) {
      const policy = resolve(server.policies, id);
      if (permission(policy)) fail(400, 'Expected a policy');
      visit(policy);
    }
    stack.delete(p.id);
    visited.add(p.id);
  }
  visit(root);
}
function validateScopeBindings(server: Server, client: Client, policy: Policy) {
  if (!policy.resources.length || !policy.scopes.length || policy.config.defaultResourceType) return;
  const catalog = new Resources(server, client.id);
  const available = new Set(policy.resources.flatMap((id) => catalog.scopes(catalog.byId.get(id)!)));
  for (const scope of policy.scopes)
    if (!available.has(scope))
      fail(
        400,
        'Scope [' +
          catalog.scopeNames.get(scope) +
          '] is not associated with any of the resources set to the permission',
        'invalid_request',
      );
}

export async function savePolicy(
  dir: Directory,
  client: Client,
  server: Server,
  body: Data,
  pathType?: string,
  current?: Policy,
) {
  const name = string(body.name ?? current?.name, 'name'),
    type = string(body.type ?? pathType ?? current?.type, 'policy type');
  if (
    !providers.some((p) => p.type === type) ||
    (pathType && type !== pathType) ||
    (current && type !== current.type)
  )
    fail(400, 'Invalid policy type');
  if (
    server.policies.some((p) => p !== current && p.name === name) ||
    server.ownerPolicies?.some((p) => p.name === name)
  )
    fail(409, 'Policy already exists');
  const raw = object(body.config ?? {}),
    cfg: Record<string, string> = {};
  const list = (field: string, alias = field) => parseList(body[field] ?? raw[alias]);
  const policy: Policy = {
    id: current?.id ?? randomUUID(),
    ...(current?.management ? { management: true } : {}),
    name,
    type,
    ...textFields(body, 'description'),
    logic: choice(body.logic, ['POSITIVE', 'NEGATIVE'] as const, current?.logic ?? 'POSITIVE'),
    decisionStrategy: strategy(body.decisionStrategy, current?.decisionStrategy),
    config: cfg,
    resources: [],
    policies: [],
    scopes: [],
  };
  const field = fields[type];
  if (field) {
    const identities = await identityEntries(dir, type);
    const refs = list(field).map((v) => {
      const value = typeof v === 'string' ? { id: v } : object(v);
      const { id } = resolve(identities, value.id ?? value.path);
      if (type === 'role' || type === 'client-scope') return { id, required: boolean(value.required) };
      if (type === 'group') return { id, extendChildren: boolean(value.extendChildren) };
      return id;
    });
    if (!refs.length) fail(400, 'At least one identity is required');
    cfg[field] = JSON.stringify(refs);
  } else if (type === 'regex') {
    cfg.targetClaim = string(body.targetClaim ?? raw.targetClaim, 'targetClaim');
    cfg.pattern = string(body.pattern ?? raw.pattern, 'pattern', 2048);
    cfg.targetContextAttributes = String(
      boolean(body.targetContextAttributes ?? raw.targetContextAttributes),
    );
    try {
      RE2JS.compile(cfg.pattern);
    } catch {
      fail(400, 'Unsupported regular expression');
    }
  } else if (type === 'time') {
    for (const k of ['notBefore', 'notOnOrAfter']) {
      const v = body[k] ?? raw[k];
      if (!v) continue;
      const val = string(v, k);
      timeValue(val);
      cfg[k] = val;
    }
    for (const [key, [min, max]] of Object.entries(timeUnits)) {
      for (const k of [key, key + 'End']) {
        const v = body[k] ?? raw[k];
        if (v === undefined || v === '') continue;
        const n = Number(v);
        if (!Number.isInteger(n) || n < min || n > max) fail(400, 'Invalid time range');
        cfg[k] = String(n);
      }
      if (cfg[key + 'End'] && (!cfg[key] || Number(cfg[key + 'End']) < Number(cfg[key])))
        fail(400, 'Invalid time range');
    }
    if (!Object.keys(cfg).length) fail(400, 'Time condition required');
  } else {
    policy.policies = [
      ...new Set(list('policies', 'applyPolicies').map((v) => resolve(server.policies, v).id)),
    ];
    if (!policy.policies.length && !current?.management) fail(400, 'A policy is required');
    if (permission(policy)) {
      const targets =
        current && body.resources === undefined && raw.resources === undefined
          ? current.resources
          : list('resources');
      policy.scopes =
        current && body.scopes === undefined && raw.scopes === undefined
          ? current.scopes
          : [...new Set(list('scopes').map((v) => resolve(server.scopes, v).id))];
      const resourceType = body.resourceType ?? raw.defaultResourceType;
      if (resourceType) cfg.defaultResourceType = string(resourceType, 'resourceType');
      policy.resources = adminStore(dir, client)
        ? await bindAdminPermission(dir, client, server, policy, targets)
        : [...new Set(targets.map((v) => resolve(server.resources, v)._id))];
      if (type === 'resource' && !policy.resources.length && !resourceType)
        fail(400, 'Expected resources or resource type');
      if (pathType === 'scope') validateScopeBindings(server, client, policy);
    }
  }
  if (current) server.policies[server.policies.indexOf(current)] = policy;
  else server.policies.push(policy);
  validateGraph(server, policy);
  return policy;
}
export function policyView(policy: Policy, typed = false, linked = false) {
  const { resources, scopes, policies, config, management, ...base } = policy;
  const value: Data = { ...base };
  if (!typed) value.config = config;
  else {
    for (const [key, v] of Object.entries(config)) {
      if (key === fields[policy.type]) value[key] = parseList(v);
      else if (key === 'targetContextAttributes') value[key] = v === 'true';
      else value[key === 'defaultResourceType' ? 'resourceType' : key] = v;
    }
  }
  if (linked) {
    if (resources.length) value.resources = resources;
    if (scopes.length) value.scopes = scopes;
    if (policies.length) value.policies = policies;
  }
  return value;
}
export function listedPolicy(server: Server, policy: Policy, typed: boolean, expand: boolean) {
  const value = policyView(policy, typed);
  if (expand) {
    value.resources = policy.resources;
    value.scopes = policy.scopes;
    if (policy.resources.length)
      value.resourcesData = policy.resources.map((id) => viewResource(server, resolve(server.resources, id)));
    if (policy.scopes.length) value.scopesData = policy.scopes.map((id) => resolve(server.scopes, id));
  }
  return value;
}
export function policyTargets({ resources, scopes }: Server, q: Record<string, string>) {
  const byName = (a: { name: string }, b: { name: string }) => a.name.localeCompare(b.name);
  const resource = q.resource?.trim();
  const scope = q.scope?.trim();
  const resourceId = resource
    ? (
        resources.find((r) => r._id === resource) ??
        resources
          .filter((r) => (!q.owner || r.owner.id === q.owner) && matches(r.name, resource))
          .sort(byName)[0]
      )?._id
    : undefined;
  const scopeId = scope
    ? (scopes.find((s) => s.id === scope) ?? scopes.filter((s) => matches(s.name, scope)).sort(byName)[0])?.id
    : undefined;
  if ((resource && !resourceId) || (scope && !scopeId)) return;
  return { resourceId, scopeId };
}
export async function exportSettings(dir: Directory, server: Server) {
  const { resources, policies, scopes, ownerPolicies, ...base } = server;
  const result: Data[] = [];
  for (const policy of policies) {
    const { id, resources: rs, policies: ps, scopes: ss, config: raw, management, ...rest } = policy;
    const config = { ...raw },
      key = fields[policy.type];
    if (key) {
      const entries = await identityEntries(dir, policy.type);
      config[key] = JSON.stringify(
        references(policy).map((ref) => {
          const name = resolve(entries, ref.id).name;
          if (policy.type === 'group') return { path: name, extendChildren: ref.extendChildren };
          if (policy.type === 'role' || policy.type === 'client-scope')
            return { id: name, required: ref.required };
          return name;
        }),
      );
    }
    if (rs.length) config.resources = JSON.stringify(rs.map((r) => resolve(resources, r).name));
    if (ss.length) config.scopes = JSON.stringify(ss.map((s) => resolve(scopes, s).name));
    if (ps.length) config.applyPolicies = JSON.stringify(ps.map((p) => resolve(policies, p).name));
    result.push({ ...rest, config });
  }
  return {
    ...base,
    scopes: scopes.map(({ id, ...s }) => s),
    resources: resources.map(({ _id, owner, scopes: ss, ...r }) => ({
      ...r,
      ...(ss.length ? { scopes: ss.map((id) => ({ name: resolve(scopes, id).name })) } : {}),
    })),
    policies: result,
  };
}
export async function importSettings(dir: Directory, client: Client, server: Server, data: Data) {
  settings(server, data);
  for (const item of array(data.scopes).map(object))
    saveScope(
      server,
      item,
      server.scopes.find((s) => s.name === item.name),
    );
  for (const item of array(data.resources).map(object))
    await saveResource(
      dir,
      client,
      server,
      item,
      server.resources.find((r) => r.name === item.name && r.owner.id === client.id),
    );
  const pending = array(data.policies).map(object);
  while (pending.length) {
    const i = pending.findIndex((p) =>
      parseList(p.policies ?? object(p.config ?? {}).applyPolicies).every((k) =>
        server.policies.some((s) => s.id === k || s.name === k),
      ),
    );
    if (i < 0) fail(400, 'Unresolved policy references');
    const item = pending.splice(i, 1)[0]!;
    await savePolicy(
      dir,
      client,
      server,
      item,
      undefined,
      server.policies.find((p) => p.name === item.name),
    );
  }
}
