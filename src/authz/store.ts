import { validateUri } from './paths.js';
import { randomUUID } from 'node:crypto';
import { fail, found, object, string, strings } from '../http.js';
import { Directory, type Client, type Data } from '../model.js';

export type Strategy = 'UNANIMOUS' | 'AFFIRMATIVE' | 'CONSENSUS';
export interface Scope {
  id: string;
  name: string;
  displayName?: string;
  iconUri?: string;
}
export interface Resource {
  _id: string;
  name: string;
  owner: { id: string; name: string };
  ownerManagedAccess: boolean;
  type?: string;
  displayName?: string;
  icon_uri?: string;
  uris: string[];
  attributes: Record<string, string[]>;
  scopes: string[];
}
export interface Policy {
  management?: boolean;
  id: string;
  name: string;
  description?: string;
  type: string;
  logic: 'POSITIVE' | 'NEGATIVE';
  decisionStrategy: Strategy;
  config: Record<string, string>;
  resources: string[];
  scopes: string[];
  policies: string[];
}
export interface OwnerPolicy {
  id: string;
  name: string;
  description?: string;
  owner: string;
  resource: string;
  scopes: string[];
  logic: Policy['logic'];
  decisionStrategy: Strategy;
  conditions: Policy[];
}
export interface Server {
  ownerPolicies?: OwnerPolicy[];
  allowRemoteResourceManagement: boolean;
  policyEnforcementMode: 'ENFORCING' | 'PERMISSIVE' | 'DISABLED';
  decisionStrategy: Strategy;
  resources: Resource[];
  scopes: Scope[];
  policies: Policy[];
}
export function choice<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  if (value === undefined) return fallback;
  if (!allowed.includes(value as T)) fail(400, 'Invalid authorization setting');
  return value as T;
}
export function strategy(value: unknown, fallback: Strategy = 'UNANIMOUS') {
  return choice(value, ['UNANIMOUS', 'AFFIRMATIVE', 'CONSENSUS'] as const, fallback);
}
export function settings(server: Server, data: Data) {
  server.decisionStrategy = strategy(data.decisionStrategy, server.decisionStrategy);
  server.policyEnforcementMode = choice(
    data.policyEnforcementMode,
    ['ENFORCING', 'PERMISSIVE', 'DISABLED'] as const,
    server.policyEnforcementMode,
  );
  if (data.allowRemoteResourceManagement !== undefined) {
    if (typeof data.allowRemoteResourceManagement !== 'boolean')
      fail(400, 'Invalid remote management setting');
    server.allowRemoteResourceManagement = data.allowRemoteResourceManagement;
  }
}
export async function configure(dir: Directory, client: Client, enabled: boolean) {
  const where = { realm: dir.realm.id, client_id: client.id };
  if (!enabled) {
    await dir.db('resource_servers').where(where).del();
    return;
  }
  const state: Server = {
    allowRemoteResourceManagement: true,
    policyEnforcementMode: 'ENFORCING',
    decisionStrategy: 'UNANIMOUS',
    resources: [],
    scopes: [],
    policies: [],
  };
  await dir.db('resource_servers').insert({ ...where, data: JSON.stringify(state) });
  const role =
    (await dir.byName('role', 'uma_protection', client.id)) ??
    (await dir.role({ name: 'uma_protection' }, client));
  const service = found(
    await dir.byName('user', 'service-account-' + client.clientId.toLowerCase()),
    'Service account',
  );
  if (service.serviceAccountClientId !== client.clientId) fail(400, 'Invalid service account');
  await dir.link(service.id, role.id);
}
export async function readServer(dir: Directory, client: Client, lock = false): Promise<Server> {
  if (!client.authorizationServicesEnabled) fail(404, 'Authorization services disabled');
  const q = dir.db('resource_servers').where({ realm: dir.realm.id, client_id: client.id });
  const row = found(await (lock ? q.forUpdate() : q).first(), 'Resource server');
  return JSON.parse(row.data);
}
export async function withServerLock<T>(
  dir: Directory,
  client: Client,
  change: (tx: Directory, server: Server) => Promise<T>,
) {
  return dir.db.transaction(async (tx) => {
    const current = new Directory(tx, dir.realm);
    if (tx.client.config.client === 'better-sqlite3')
      await tx('resource_servers')
        .where({ realm: dir.realm.id, client_id: client.id })
        .update({ data: tx.ref('data') });
    const server = await readServer(current, client, true);
    return change(current, server);
  });
}
export async function editServer<T>(
  dir: Directory,
  client: Client,
  change: (tx: Directory, server: Server) => Promise<T>,
) {
  return withServerLock(dir, client, async (current, server) => {
    const tx = current.db;
    const managed = server.resources.filter((r) => r.ownerManagedAccess);
    const result = await change(current, server);
    // Keep removal and ownership changes atomic with revocation, even if a scope is added back later.
    if (managed.length) {
      const updated = new Map(server.resources.map((r) => [r._id, r]));
      const original = new Map(managed.map((r) => [r._id, r]));
      if (server.ownerPolicies)
        server.ownerPolicies = server.ownerPolicies.filter((p) => {
          const resource = updated.get(p.resource);
          if (!resource?.ownerManagedAccess || resource.owner.id !== p.owner) return false;
          // A removed scope must never turn a scoped permission into a resource-wide grant.
          if (!p.scopes.length)
            return Boolean(resource.scopes.length) === Boolean(original.get(p.resource)?.scopes.length);
          p.scopes = p.scopes.filter((id) => resource.scopes.includes(id));
          return p.scopes.length > 0;
        });
      for (const old of managed) {
        const next = updated.get(old._id);
        if (next === old) continue;
        const shares = tx('uma_permissions').where({ client_id: client.id, resource_id: old._id });
        if (!next?.ownerManagedAccess || next.owner.id !== old.owner.id) await shares.del();
        else await shares.whereNotIn('scope_id', next.scopes.length ? next.scopes : ['']).del();
      }
    }
    await tx('resource_servers')
      .where({ realm: dir.realm.id, client_id: client.id })
      .update({ data: JSON.stringify(server) });
    return result;
  });
}
// Called in the same transaction as account deletion. Resource IDs live in
// the server snapshot, while tickets cascade from the deleted user rows.
export async function removeOwnedResources(dir: Directory, owners: Set<string>) {
  const rows = await dir
    .db('resource_servers')
    .where({ realm: dir.realm.id })
    .orderBy('client_id')
    .forUpdate()
    .select('client_id', 'data');
  for (const row of rows) {
    const server: Server = JSON.parse(row.data);
    const owned = server.resources.filter((r) => owners.has(r.owner.id));
    if (!owned.length) continue;
    for (const resource of owned) remove(server, 'resources', resource._id);
    if (server.ownerPolicies) server.ownerPolicies = server.ownerPolicies.filter((p) => !owners.has(p.owner));
    await dir
      .db('resource_servers')
      .where({ realm: dir.realm.id, client_id: row.client_id })
      .update({ data: JSON.stringify(server) });
  }
}
export function array(value: unknown): unknown[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) fail(400, 'Expected a list');
  return value;
}
export function textFields(body: Data, ...keys: string[]) {
  const result: Record<string, string> = {};
  for (const key of keys)
    if (body[key] != null && body[key] !== '') result[key] = string(body[key], key, 4096);
  return result;
}
export function resolve<T extends { name: string }>(items: T[], value: unknown): T {
  const raw = typeof value === 'string' ? value : object(value);
  const key = string(
    typeof raw === 'string' ? raw : (raw.id ?? raw._id ?? raw.name),
    'authorization reference',
  );
  const match =
    items.find((i) => ('id' in i ? i.id : '_id' in i ? i._id : null) === key) ??
    items.find((i) => i.name === key);
  return match ?? fail(400, 'Unknown authorization reference');
}
export function saveScope(server: Server, body: Data, current?: Scope) {
  const name = string(body.name ?? current?.name, 'name');
  if (server.scopes.some((s) => s !== current && s.name === name)) fail(409, 'Scope already exists');
  const scope: Scope = {
    id: current?.id ?? randomUUID(),
    name,
    ...textFields(body, 'displayName', 'iconUri'),
  };
  if (current) server.scopes[server.scopes.indexOf(current)] = scope;
  else server.scopes.push(scope);
  return scope;
}
export function viewResource(server: Server, resource: Resource) {
  const { scopes, ...value } = resource;
  return {
    ...value,
    ...(scopes.length
      ? {
          scopes: scopes.map((id) => {
            const { name, iconUri } = resolve(server.scopes, id);
            return { id, name, iconUri };
          }),
        }
      : {}),
  };
}
export async function saveResource(
  dir: Directory,
  client: Client,
  server: Server,
  body: Data,
  current?: Resource,
) {
  const name = string(body.name ?? current?.name, 'name');
  const ownerInput =
    typeof body.owner === 'string' ? body.owner : body.owner ? object(body.owner).id : undefined;
  const ownerId = ownerInput ?? current?.owner.id ?? client.id;
  let owner = { id: client.id, name: client.clientId };
  if (ownerId !== client.id && ownerId !== client.clientId) {
    const user = await dir.get('user', string(ownerId, 'owner'));
    owner = { id: user.id, name: user.username };
  }
  if (server.resources.some((r) => r !== current && r.owner.id === owner.id && r.name === name))
    fail(409, 'Resource already exists', 'invalid_request');
  const attributes = Object.fromEntries(
    Object.entries(object(body.attributes ?? {})).map(([k, v]) => [k, strings(v)]),
  );
  const scopes = array(body.resource_scopes ?? body.scopes).map((item) => {
    const scope = typeof item === 'string' ? { name: item } : object(item);
    if (!scope.id && scope.name && !server.scopes.some((s) => s.name === scope.name))
      return saveScope(server, scope).id;
    return resolve(server.scopes, item).id;
  });
  if (body.ownerManagedAccess !== undefined && typeof body.ownerManagedAccess !== 'boolean')
    fail(400, 'Invalid owner management setting');
  const resource: Resource = {
    _id: current?._id ?? randomUUID(),
    name,
    owner,
    attributes,
    ownerManagedAccess: body.ownerManagedAccess === true,
    ...textFields(body, 'displayName', 'type', 'icon_uri'),
    uris: [...new Set(strings(body.uris ?? []))],
    scopes: [...new Set(scopes)],
  };
  for (const uri of resource.uris) validateUri(uri);
  if (current) server.resources[server.resources.indexOf(current)] = resource;
  else server.resources.push(resource);
  return resource;
}
export const permission = (p: Policy) => p.type === 'resource' || p.type === 'scope';
export function remove(server: Server, kind: 'resources' | 'scopes' | 'policies', id: string) {
  if (kind === 'scopes' && server.resources.some((r) => r.scopes.includes(id)))
    fail(400, 'Scope is associated with resources');
  if (kind === 'resources') server.resources = server.resources.filter((r) => r._id !== id);
  if (kind === 'scopes') server.scopes = server.scopes.filter((s) => s.id !== id);
  if (kind === 'policies') server.policies = server.policies.filter((p) => p.id !== id);
  for (const policy of [...server.policies]) {
    if (!policy[kind].includes(id)) continue;
    policy[kind] = policy[kind].filter((i) => i !== id);
    if (!policy[kind].length) remove(server, 'policies', policy.id);
  }
}
