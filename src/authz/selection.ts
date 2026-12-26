import { fail } from '../http.js';
import type { Grant, Selection } from './evaluate.js';
import type { Resource } from './store.js';
import type { Resources } from './resources.js';
import type { PermissionTicket } from './uma.js';
import { uriResources } from './paths.js';

interface RequestedPermission {
  id: string | null;
  candidates?: (string | undefined)[];
  scopes: string[];
}

// Compare each original selector to the evaluated grants before returning an
// incremental RPT. A partial grant needs at least one requested scope.
export function satisfies(requests: RequestedPermission[], grants: Grant[], resources: Resources) {
  const allowed = new Map<string | undefined, Set<string>>();
  for (const grant of grants) {
    const ids = allowed.get(grant.rsid) ?? new Set<string>();
    for (const name of grant.scopes ?? []) ids.add(resources.scopeIds.get(name)!);
    allowed.set(grant.rsid, ids);
  }
  return requests.every(({ id, scopes, candidates }) =>
    (candidates ?? [id ?? undefined]).some((key) => {
      const granted = allowed.get(key);
      return granted && (!scopes.length ? !granted.size : scopes.some((scope) => granted.has(scope)));
    }),
  );
}
const selectionKey = (s: Selection) => s.resource?._id ?? 'scope:' + s.scopes[0];
export function permissionLimit(raw: string | undefined) {
  if (raw === undefined) return Infinity;
  const limit = Number(raw);
  if (!/^[+-]?\d+$/.test(raw) || limit < -2147483648 || limit > 2147483647)
    fail(400, 'Invalid permission limit', 'invalid_request');
  return Math.max(0, limit);
}

// Java applies the limit while selecting resources, before policy evaluation.
// An entire type expansion counts toward the next selector's limit.
export class PermissionPlan {
  private readonly entries = new Map<string, Selection>();
  readonly required: RequestedPermission[] = [];
  readonly explicit: Selection[] = [];
  skipped = false;
  constructor(readonly limit: number) {}
  get full() {
    return this.entries.size >= this.limit;
  }
  get items() {
    return [...this.entries.values()];
  }
  add(item: Selection, merge = false) {
    const key = selectionKey(item),
      existing = this.entries.get(key);
    if (!existing) this.entries.set(key, { ...item });
    else if (merge) {
      existing.scopes = [...new Set([...existing.scopes, ...item.scopes])];
      if (existing.claims && item.claims) {
        // The same request context is shared by every new selection. Only
        // this resource inherits values for keys present in both grants.
        const combined = { ...existing.claims };
        for (const [name, values] of Object.entries(item.claims)) {
          if (Object.hasOwn(combined, name)) combined[name] = [...new Set([...combined[name]!, ...values])];
        }
        existing.claims = combined;
      }
    }
  }
  include(items: Selection[]) {
    for (const item of items) {
      if (this.full) break;
      this.add(item, true);
    }
  }
}
function byScope(resources: Resources, ids: string[]): Selection[] {
  const result: Selection[] = [];
  for (const resource of resources.server.resources) {
    if (!resource.scopes.some((id) => ids.includes(id))) continue;
    result.push({ resource, scopes: resources.scopes(resource).filter((id) => ids.includes(id)) });
  }
  // A scope permission can exist independently of a registered resource.
  return result.length ? result : ids.map((id) => ({ scopes: [id] }));
}
function scopeIds(resources: Resources, names: string[]) {
  const ids = names.map((name) => resources.scopeIds.get(name)).filter((id) => id !== undefined);
  if (names.length && !ids.length) fail(400, 'Unknown authorization scope', 'invalid_scope');
  return [...new Set(ids)];
}
const additional = (data: Record<string, string>) => data.scope?.split(' ').filter(Boolean) ?? [];

// Repeated selectors share their scopes before any limit is consumed. URI
// resolution happens first, so aliases for one resource also share an entry.
function selectors(resources: Resources, requests: string[], data: Record<string, string>) {
  const uri = data.permission_resource_format === 'uri';
  if (data.permission_resource_format && !uri && data.permission_resource_format !== 'id')
    fail(400, 'Unknown resource format', 'invalid_request');
  const matching = data.permission_resource_matching_uri?.toLowerCase() === 'true';
  const groups: { key: string; names: Set<string> }[] = [];
  const known = new Map<string, Set<string>>();
  function append(key: string, values?: string) {
    let names = known.get(key);
    if (!names) {
      names = new Set();
      if (key) known.set(key, names);
      groups.push({ key, names });
    }
    if (values) for (const name of values.split(',')) names.add(name);
  }
  for (const request of requests) {
    const [key, values, extra] = request.split('#');
    if (extra !== undefined || (!key && !values)) fail(400, 'Invalid permission request', 'invalid_request');
    if (uri && key) {
      const targets = uriResources(resources.server.resources, resources.client, key, matching);
      if (!targets.length) fail(400, 'Unknown resource', 'invalid_resource');
      for (const target of targets) append(target._id, values);
    } else append(key ?? '', values);
  }
  return groups;
}

export function select(
  resources: Resources,
  requests: string[],
  data: Record<string, string>,
  owner: string,
  shares: Map<string, Set<string>>,
  limit: number,
) {
  const plan = new PermissionPlan(limit);
  const { client, server } = resources;
  const add = (resource: Resource, ids: string[]) => {
    const available = resources.scopes(resource);
    const scopes = ids.length ? ids.filter((id) => available.includes(id)) : available;
    if (ids.length && !scopes.length) return false;
    plan.add({ resource, scopes });
    return true;
  };
  if (!requests.length && !data.rpt) {
    for (const id of new Set([client, owner])) {
      for (const r of server.resources) {
        if (plan.full) return plan;
        if (r.owner.id === id) add(r, r.scopes);
      }
    }
    for (const [id, shared] of shares) {
      if (plan.full) break;
      const resource = resources.byId.get(id);
      if (resource) add(resource, [...shared].filter(Boolean));
    }
    return plan;
  }
  const extra = additional(data);
  for (const { key, names } of selectors(resources, requests, data)) {
    if (plan.full) {
      plan.skipped = true;
      break;
    }
    const ids = scopeIds(resources, [...names, ...extra]);
    if (!key) {
      plan.required.push({ id: null, scopes: ids });
      plan.include(byScope(resources, ids));
      continue;
    }
    const exact = resources.byId.get(key);
    if (exact) {
      plan.required.push({ id: key, scopes: ids });
      add(exact, ids);
      continue;
    }
    const typed = /^resource-type(?:-(any|instance|owner))?:(.*)$/.exec(key);
    if (typed) {
      plan.required.push({ id: key, scopes: ids });
      const [, kind, type] = typed;
      for (const r of server.resources) {
        if (r.type !== type) continue;
        if (
          kind === 'any' ||
          (kind === 'instance' ? r.owner.id !== client : r.owner.id === (kind === 'owner' ? owner : client))
        )
          add(r, ids);
      }
      continue;
    }
    const named = server.resources.filter((r) => r.name === key);
    const mine = named.find((r) => r.owner.id === owner);
    const hosted = named.find((r) => r.owner.id === client);
    const before = plan.required.length;
    const candidate = (r: Resource, scopes: string[]) => {
      if (add(r, scopes)) plan.required.push({ id: r._id, scopes: ids });
    };
    if (mine) candidate(mine, ids);
    for (const r of named) {
      if (plan.full) break;
      if (r === mine || r === hosted) continue;
      const allowed = shares.get(r._id);
      if (!allowed) continue;
      const shared = ids.length ? ids.filter((id) => allowed.has(id)) : [...allowed].filter(Boolean);
      if (shared.length || (!ids.length && allowed.has(''))) candidate(r, shared);
    }
    if (hosted && hosted !== mine) candidate(hosted, ids);
    if (plan.required.length === before) {
      if (!before) fail(400, 'Unknown resource', 'invalid_resource');
      plan.required.push({ id: key, scopes: ids });
    }
  }
  return plan;
}

export function fromTicket(
  resources: Resources,
  ticket: PermissionTicket,
  data: Record<string, string>,
  limit: number,
) {
  const plan = new PermissionPlan(limit);
  const stale = (): never => fail(400, 'Permission ticket is no longer valid', 'invalid_ticket');
  const extra = additional(data).flatMap((name) => resources.scopeIds.get(name) ?? []);
  for (const request of ticket.requests) {
    if (plan.full) {
      plan.skipped = true;
      break;
    }
    const ids = [...new Set([...request.scopes, ...extra])];
    if (request.id === null) {
      if (!request.scopes.length || request.scopes.some((id) => !resources.scopeNames.has(id))) stale();
      const items = byScope(resources, ids);
      plan.include(items);
      plan.required.push({ id: null, candidates: items.map((s) => s.resource?._id), scopes: ids });
      continue;
    }
    const resource = resources.byId.get(request.id) ?? stale();
    const available = resources.scopes(resource);
    if (
      resource.owner.id !== request.owner ||
      resource.ownerManagedAccess !== request.managed ||
      (!request.scopes.length && available.length) ||
      request.scopes.some((s) => !available.includes(s))
    )
      stale();
    const item = { resource, scopes: ids.filter((s) => available.includes(s)) };
    plan.add(item);
    plan.explicit.push(item);
    plan.required.push({ id: resource._id, scopes: item.scopes });
  }
  return plan;
}
export function prior(resources: Resources, permissions: Grant[]) {
  const selections: Selection[] = [];
  for (const permission of permissions) {
    const context = permission.claims ? { claims: permission.claims } : {};
    const ids = permission.scopes?.flatMap((name) => resources.scopeIds.get(name) ?? []) ?? [];
    if (!permission.rsid) {
      for (const id of ids)
        if (!resources.server.resources.some((r) => r.scopes.includes(id)))
          selections.push({ scopes: [id], ...context });
      continue;
    }
    const resource = resources.byId.get(permission.rsid);
    if (!resource) continue;
    const available = resources.scopes(resource);
    const scopes = ids.filter((id) => available.includes(id));
    if (!scopes.length && (available.length || permission.scopes?.length)) continue;
    selections.push({ resource, scopes, ...context });
  }
  return selections;
}
