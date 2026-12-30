import { detachPrincipals } from '../authz/policies.js';
import type { DB } from '../database.js';
import type { Directory, Client } from '../model.js';
import { fail, object, string } from '../http.js';
import { editServer, saveResource, remove, type Policy, type Server } from '../authz/store.js';

const enabled = new WeakSet<object>();
export function enableAdminV2(db: DB) {
  enabled.add(db.client.config);
}
export const adminV2Enabled = (db: DB) => enabled.has(db.client.config);
export const activeV2 = (dir: Directory) =>
  dir.realm.adminPermissionsEnabled && adminV2Enabled(dir.db) && !!dir.realm.adminPermissionsClient;
export const adminStore = (dir: Directory, client: Client) =>
  dir.realm.adminPermissionsClient?.id === client.id;

const aliases: Record<string, string[]> = {
  view: ['view-members'],
  manage: ['manage-members'],
  impersonate: ['impersonate-members'],
  'manage-group-membership': ['manage-membership-of-members'],
  delegate: ['delegate-members'],
};
const kinds = {
  Users: 'user',
  Groups: 'group',
  Roles: 'role',
  Clients: 'client',
  Organizations: 'organization',
} as const;
type Kind = keyof typeof kinds;
const scopes: Record<Kind, string[]> = {
  Users: [
    'manage',
    'impersonate',
    'manage-group-membership',
    'reset-password',
    'view',
    'map-roles',
    'delegate',
  ],
  Groups: [
    'manage-membership',
    'manage-members',
    'manage-membership-of-members',
    'view-members',
    'delegate-members',
    'manage',
    'view',
    'impersonate-members',
  ],
  Roles: ['map-role-client-scope', 'map-role-composite', 'map-role'],
  Clients: ['map-roles-composite', 'manage', 'map-roles', 'map-roles-client-scope', 'view'],
  Organizations: ['view', 'manage'],
};
export const authorizationSchema = {
  resourceTypes: Object.fromEntries(
    Object.entries(scopes).map(([type, scopes]) => [
      type,
      {
        type,
        scopes,
        scopeAliases: type === 'Users' ? aliases : {},
        ...(type === 'Users' ? { groupType: 'Groups' } : {}),
      },
    ]),
  ),
};

export async function provisionAdmin(dir: Directory) {
  if (!adminV2Enabled(dir.db)) fail(400, 'Fine-grained admin permissions V2 are disabled');
  const prior = dir.realm.adminPermissionsClient;
  if (prior) return prior;
  const clientId = 'admin-permissions';
  if (await dir.byName('client', clientId)) fail(409, 'Client ID already in use');
  const client = await dir.client(
    {
      clientId,
      serviceAccountsEnabled: true,
      authorizationServicesEnabled: true,
      attributes: { realm_client: 'false' },
    },
    undefined,
    { preserveScopeAssignments: true },
  );
  await editServer(dir, client, async (tx, server) => {
    for (const [type, names] of Object.entries(scopes))
      await saveResource(tx, client, server, { type, name: type, scopes: names });
  });
  return { id: client.id, clientId };
}

export async function bindAdminPermission(
  dir: Directory,
  client: Client,
  server: Server,
  policy: Policy,
  refs: unknown[],
) {
  const type = policy.config.defaultResourceType;
  if (policy.type !== 'scope' || !type || !Object.hasOwn(kinds, type))
    fail(400, 'Expected a scope permission with a valid resource type', 'invalid_request');
  if (policy.decisionStrategy !== 'UNANIMOUS')
    fail(400, 'Only UNANIMOUS decision strategy is supported for admin permissions.', 'invalid_request');
  const root = server.resources.find((r) => r.type === type);
  if (!root || !policy.scopes.length || !policy.scopes.every((id) => root.scopes.includes(id)))
    fail(400, 'Invalid scopes for resource type', 'invalid_request');
  if (!refs.length) return [root._id];
  const kind = kinds[type as Kind];
  const ids = new Set<string>();
  for (const ref of refs) {
    const value = typeof ref === 'string' ? ref : object(ref);
    const key = string(typeof value === 'string' ? value : (value._id ?? value.id ?? value.name), 'resource');
    if (key === root._id || key === type) {
      ids.add(root._id);
      continue;
    }
    const id = server.resources.find((r) => r._id === key)?.name ?? key;
    const entity =
      kind === 'organization'
        ? await dir.db('organizations').where({ realm: dir.realm.id, id }).first('name')
        : await dir.table(kind).where({ id }).first('name');
    if (!entity) fail(400, 'Unknown resource for type ' + type, 'invalid_request');
    const saved =
      server.resources.find((r) => r.name === id) ??
      (await saveResource(dir, client, server, {
        name: id,
        displayName: entity.name,
        scopes: root.scopes.map((id) => ({ id })),
      }));
    ids.add(saved._id);
  }
  return [...ids];
}

export function pruneAdminResources(server: Server) {
  const used = new Set(server.policies.flatMap((p) => p.resources));
  server.resources = server.resources.filter((r) => r.type || used.has(r._id));
}
export async function detachAdminResources(dir: Directory, ids: string[]) {
  const owner = dir.realm.adminPermissionsClient;
  if (!owner || !ids.length) return;
  const targets = new Set(ids);
  await editServer(dir, await dir.get('client', owner.id), async (_, server) => {
    for (const r of server.resources) if (!r.type && targets.has(r.name)) remove(server, 'resources', r._id);
    detachPrincipals(server, targets);
    pruneAdminResources(server);
  });
}
