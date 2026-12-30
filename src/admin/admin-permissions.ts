import { detachAdminResources } from './admin-v2.js';
import { importSettings, parseList } from '../authz/policies.js';
import { randomUUID } from 'node:crypto';
import { fail, found, object, string } from '../http.js';
import type { Client, Directory, Role, Data } from '../model.js';
import { providerByAlias } from '../providers/providers.js';
import {
  array,
  editServer,
  remove,
  saveResource,
  saveScope,
  type Server,
  type Resource,
  type Policy,
} from '../authz/store.js';

const scopes = {
  users: ['view', 'manage', 'map-roles', 'manage-group-membership', 'impersonate', 'user-impersonated'],
  client: [
    'view',
    'manage',
    'configure',
    'map-roles',
    'map-roles-client-scope',
    'map-roles-composite',
    'token-exchange',
  ],
  group: ['view', 'manage', 'view-members', 'manage-members', 'manage-membership'],
  role: ['map-role', 'map-role-client-scope', 'map-role-composite'],
  idp: ['token-exchange'],
};
export type Target = { kind: keyof typeof scopes; id: string };
const types = { client: 'Client', group: 'Group', role: 'Role', idp: 'IdentityProvider' };
export const resourceName = ({ kind, id }: Target) => (kind === 'users' ? 'Users' : kind + '.resource.' + id);
function policyName({ kind, id }: Target, scope: string) {
  if (kind === 'users')
    return (scope === 'impersonate' ? 'admin-impersonating' : scope) + '.permission.users';
  if (kind === 'role') return scope + '.permission.' + id;
  return (kind === 'group' ? scope.replaceAll('-', '.') : scope) + '.permission.' + kind + '.' + id;
}
export function managementPath(parts: string[]) {
  const [, resource, id, op] = parts;
  if (resource === 'users-management-permissions' && parts.length === 2) return true;
  if (parts.at(-2) !== 'management' || parts.at(-1) !== 'permissions') return false;
  if (parts.length === 5) return ['roles', 'roles-by-id', 'clients', 'groups'].includes(resource ?? '');
  return (
    (parts.length === 6 && resource === 'identity-provider' && id === 'instances') ||
    (parts.length === 7 && resource === 'clients' && op === 'roles')
  );
}
export async function managementTarget(
  dir: Directory,
  parts: string[],
): Promise<Target & { domain: string; container?: string }> {
  const [, resource, id, op, child] = parts;
  if (resource === 'users-management-permissions')
    return { kind: 'users', domain: 'realm', id: dir.realm.id };
  if (resource === 'identity-provider') {
    const provider = found(await providerByAlias(dir, op!, true), 'Identity provider');
    return { kind: 'idp', domain: 'identity-providers', id: provider.internalId };
  }
  if (resource === 'groups') return { kind: 'group', domain: 'users', id: (await dir.get('group', id!)).id };
  if (resource === 'clients' && op !== 'roles')
    return { kind: 'client', domain: 'clients', id: (await dir.get('client', id!)).id };
  let role: Role;
  if (resource === 'roles-by-id') role = await dir.get('role', id!);
  else if (resource === 'clients')
    role = found(await dir.byName('role', child!, (await dir.get('client', id!)).id), 'Role');
  else role = found(await dir.byName('role', id!), 'Role');
  return {
    kind: 'role',
    domain: role.clientRole ? 'clients' : 'realm',
    id: role.id,
    ...(role.clientRole ? { container: role.containerId } : {}),
  };
}

function match(server: Server, client: Client, target: Target) {
  return server.resources.find((r) => r.name === resourceName(target) && r.owner.id === client.id);
}
export function linkedPermission(server: Server, resource: Resource, target: Target, scope: string) {
  const sid = server.scopes.find((s) => s.name === scope)?.id;
  if (!sid || !resource.scopes.includes(sid)) return;
  return server.policies.find(
    (p) =>
      p.name === policyName(target, scope) &&
      p.type === 'scope' &&
      p.resources.includes(resource._id) &&
      p.scopes.includes(sid),
  );
}
async function install(dir: Directory, client: Client, server: Server, target: Target) {
  const names = scopes[target.kind];
  const scopeIds = names.map(
    (name) => (server.scopes.find((s) => s.name === name) ?? saveScope(server, { name })).id,
  );
  let resource = match(server, client, target);
  if (!resource)
    resource = await saveResource(dir, client, server, {
      name: resourceName(target),
      ...(target.kind === 'users' ? {} : { type: types[target.kind] }),
      scopes: scopeIds.map((id) => ({ id })),
    });
  else resource.scopes = [...new Set([...resource.scopes, ...scopeIds])];
  for (const [i, scope] of names.entries()) {
    if (linkedPermission(server, resource, target, scope)) continue;
    const name = policyName(target, scope);
    if (server.policies.some((p) => p.name === name)) fail(409, 'Permission name already in use');
    const permission: Policy = {
      id: randomUUID(),
      type: 'scope',
      management: true,
      name,
      logic: 'POSITIVE',
      decisionStrategy: target.kind === 'role' ? 'AFFIRMATIVE' : 'UNANIMOUS',
      config: {},
      resources: [resource._id],
      scopes: [scopeIds[i]!],
      policies: [],
    };
    server.policies.push(permission);
  }
  return resource;
}
function reference(server: Server, resource: Resource, target: Target) {
  const scopePermissions: Record<string, string> = {};
  for (const scope of scopes[target.kind]) {
    const policy = linkedPermission(server, resource, target, scope);
    if (policy) scopePermissions[scope] = policy.id;
  }
  return { enabled: true, resource: resource._id, scopePermissions };
}
function emptyServer(): Server {
  return {
    allowRemoteResourceManagement: false,
    policyEnforcementMode: 'ENFORCING',
    decisionStrategy: 'UNANIMOUS',
    resources: [],
    scopes: [],
    policies: [],
  };
}
export async function managementPermissions(dir: Directory, parts: string[], method: string, body: unknown) {
  if (method !== 'GET' && method !== 'PUT') fail(405, 'Method not allowed');
  const change = method === 'PUT';
  const enabled = change ? object(body).enabled : undefined;
  if (change && typeof enabled !== 'boolean') fail(400, 'Expected boolean enabled');
  const target = await managementTarget(dir, parts);
  const query = dir.table('client').where({ name: 'realm-management', container: dir.realm.id });
  const owner = found<{ data: string }>(
    await (change ? query.forUpdate() : query).first('data'),
    'Realm management client',
  );
  const client: Client = JSON.parse(owner.data);
  const key = { realm: dir.realm.id, client_id: client.id };
  const table = dir.db('resource_servers').where(key);
  const row = await (change ? table.forUpdate() : table).first('data');
  if (!row && !enabled) return { enabled: false };
  const server: Server = row ? JSON.parse(row.data) : emptyServer();
  let resource = match(server, client, target);
  if (change) {
    if (enabled) resource = await install(dir, client, server, target);
    else if (resource) {
      remove(server, 'resources', resource._id);
      resource = undefined;
    }
    const data = JSON.stringify(server);
    if (row) await dir.db('resource_servers').where(key).update({ data });
    else {
      await dir.db('resource_servers').insert({ ...key, data });
      await dir.update('client', { ...client, authorizationServicesEnabled: true }, client.clientId);
    }
  }
  return resource ? reference(server, resource, target) : { enabled: false };
}
export async function detachPermissions(dir: Directory, targets: Target[]) {
  if (!targets.length) return;
  await detachAdminResources(
    dir,
    targets.map((t) => t.id),
  );
  const management = await dir.byName('client', 'realm-management');
  if (!management?.authorizationServicesEnabled) return;
  const key = { realm: dir.realm.id, client_id: management.id };
  const row = await dir.db('resource_servers').where(key).forUpdate().first('data');
  if (!row) return;
  const server: Server = JSON.parse(row.data);
  const ids = new Set(targets.map(resourceName));
  let changed = false;
  for (const r of server.resources)
    if (r.owner.id === management.id && ids.has(r.name)) {
      remove(server, 'resources', r._id);
      changed = true;
    }
  if (changed)
    await dir
      .db('resource_servers')
      .where(key)
      .update({ data: JSON.stringify(server) });
}

// Partial exports name management resources and their policies using the source realm's IDs.
// Rebind only exact generated names. User-authored policy names and conditions are opaque.
export class ManagementImport {
  private adminIds = new Map<string, string>();
  bindId(source: unknown, id: string) {
    if (typeof source !== 'string' || !source) return;
    if (this.adminIds.has(source) && this.adminIds.get(source) !== id)
      fail(400, 'Ambiguous admin permission target');
    this.adminIds.set(source, id);
  }
  clientId(source: string) {
    return this.targets.get(resourceName({ kind: 'client', id: source }))?.target.id;
  }
  async restoreAdmin(dir: Directory, client: Client, data: Data) {
    // The schema is provisioned locally. Only policy definitions and their bindings migrate.
    const policies = array(data.policies).map((value) => {
      const policy = object(value);
      if (policy.type !== 'scope') return policy;
      const config = object(policy.config ?? {});
      const type = policy.resourceType ?? config.defaultResourceType;
      const resources = parseList(policy.resources ?? config.resources).map((ref) => {
        const key = string(ref, 'resource name');
        if (key === type) return key;
        return this.adminIds.get(key) ?? fail(400, 'Missing target for admin permission');
      });
      return { ...policy, resources };
    });
    await editServer(dir, client, (tx, server) => importSettings(tx, client, server, { policies }));
  }
  private targets = new Map<string, { source: Target; target: Target }>();
  add(kind: Target['kind'], source: unknown, id: string) {
    if (typeof source !== 'string' || !source) return;
    this.bindId(source, id);
    const name = resourceName({ kind, id: source });
    if (this.targets.has(name) && this.targets.get(name)?.target.id !== id)
      fail(400, 'Ambiguous management resource');
    this.targets.set(name, { source: { kind, id: source }, target: { kind, id } });
  }
  async restore(dir: Directory, client: Client, data: Data) {
    const server = emptyServer();
    const replacements = new Map<string, string>();
    this.add('users', 'users', dir.realm.id);
    const resources = array(data.resources).map(object);
    for (const resource of resources) {
      const name = string(resource.name, 'resource name');
      const binding = this.targets.get(name);
      if (!binding) {
        if (/^(client|role|group|idp)\.resource\./.test(name))
          fail(400, 'Missing target for management permission');
        continue;
      }
      const { source, target } = binding;
      replacements.set(name, resourceName(target));
      for (const scope of scopes[target.kind])
        replacements.set(policyName(source, scope), policyName(target, scope));
      await install(dir, client, server, target);
    }
    const translated = (value: unknown) =>
      typeof value === 'string' ? (replacements.get(value) ?? value) : value;
    const policies = array(data.policies)
      .map(object)
      .map((p) => {
        const config = { ...object(p.config ?? {}) };
        for (const key of ['resources', 'applyPolicies']) {
          if (typeof config[key] !== 'string') continue;
          let refs: unknown;
          try {
            refs = JSON.parse(config[key]);
          } catch {
            fail(400, 'Invalid management policy references');
          }
          config[key] = JSON.stringify(array(refs).map(translated));
        }
        return {
          ...p,
          name: translated(p.name),
          config,
          ...(p.resources ? { resources: array(p.resources).map(translated) } : {}),
          ...(p.policies ? { policies: array(p.policies).map(translated) } : {}),
        };
      });
    await importSettings(dir, client, server, {
      ...data,
      resources: resources.map((r) => ({ ...r, name: translated(r.name) })),
      policies,
    });
    await dir
      .db('resource_servers')
      .insert({ realm: dir.realm.id, client_id: client.id, data: JSON.stringify(server) });
    await dir.update('client', { ...client, authorizationServicesEnabled: true }, client.clientId);
  }
}
