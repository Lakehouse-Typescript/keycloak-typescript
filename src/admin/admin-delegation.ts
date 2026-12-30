import { type AdminV2 } from './admin-v2-evaluation.js';
import type { GroupRights } from './group-views.js';
import type { FastifyRequest } from 'fastify';
import type { Client, Directory, Role } from '../model.js';
import { decisions, previewUser, type Identity } from '../authz/evaluate.js';
import { readServer } from '../authz/store.js';
import {
  linkedPermission,
  managementPath,
  managementTarget,
  resourceName,
  type Target,
} from './admin-permissions.js';
import { object, string } from '../http.js';

type Has = (name: string) => boolean;
const internal = new Set([
  'admin-cli',
  'account',
  'account-console',
  'realm-management',
  'security-admin-console',
  'broker',
]);
export function isPolicyPreview(req: FastifyRequest, parts: string[]) {
  return (
    req.method === 'POST' &&
    parts.length === 7 &&
    parts[1] === 'clients' &&
    parts[3] === 'authz' &&
    parts[4] === 'resource-server' &&
    (parts[5] === 'policy' || parts[5] === 'permission') &&
    parts[6] === 'evaluate'
  );
}

// Previews return the selected application's mapped user attributes.
export async function canPreview(
  dir: Directory,
  req: FastifyRequest,
  serverId: string,
  has: Has,
  scoped?: {
    user: (id: string) => Promise<boolean>;
    client: (id: string) => boolean;
  },
) {
  if (!has('view-authorization') && !has('manage-authorization')) return false;
  const body = object(req.body);
  if (
    body.clientId != null &&
    body.clientId !== serverId &&
    !has('view-clients') &&
    !has('manage-clients') &&
    !scoped?.client(string(body.clientId, 'clientId'))
  )
    return false;
  if (has('view-users') || has('manage-users')) return true;
  if (!scoped) return false;
  const user = await previewUser(dir, string(body.userId, 'userId'));
  if (!user || !(await scoped.user(user.id))) return false;
  // Bind a username lookup to the exact account whose visibility was checked.
  body.userId = user.id;
  return true;
}
function administrative(dir: Directory, management: Client, role: Role) {
  return (
    role.containerId === management.id ||
    (!role.clientRole && role.name === 'admin' && dir.realm.realm === 'master')
  );
}
export async function ordinaryRole(dir: Directory, management: Client, role: Role) {
  return (
    !administrative(dir, management, role) &&
    (!role.composite || !(await dir.roles(role.id)).some((r) => administrative(dir, management, r)))
  );
}
export async function allowGroupMove(dir: Directory, management: Client, parent: string) {
  // The destination's inherited roles also apply to every member of the moved subtree.
  return !(await dir.roles(parent)).some((r) => administrative(dir, management, r));
}

export async function delegated(
  dir: Directory,
  management: Client,
  identity: Identity,
  has: Has,
  req: FastifyRequest,
  parts: string[],
  rights: GroupRights,
  v2?: AdminV2,
) {
  const [, area, id, op, key, extra] = parts;
  const get = req.method === 'GET',
    put = req.method === 'PUT',
    del = req.method === 'DELETE',
    post = req.method === 'POST';
  const settings = managementPath(parts);
  if (
    !settings &&
    !['clients', 'users', 'groups', 'roles', 'roles-by-id', 'client-scopes', 'client-templates'].includes(
      area ?? '',
    )
  )
    return false;
  if (settings && v2) return false;
  if (!settings && !v2 && !management.authorizationServicesEnabled) return false;
  const target = settings ? await managementTarget(dir, parts) : undefined;
  if (target && (has('manage-' + target.domain) || (get && has('view-' + target.domain)))) return true;
  const allows = v2
    ? (kind: Target['kind'], id: string, ...scopes: string[]) => {
        const type = { users: 'Users', group: 'Groups', client: 'Clients', role: 'Roles', idp: '' }[kind];
        return v2.allowed(type, id, ...scopes);
      }
    : await legacyGrants(dir, management, identity);
  if (!allows) return false;
  const users = (...scopes: string[]) => allows('users', dir.realm.id, ...scopes);
  const viewClient = (cid: string) =>
    v2 ? v2.allowed('Clients', cid, 'view') : allows('client', cid, 'view', 'configure', 'manage');
  const viewGroup = (gid: string) =>
    v2 ? v2.allowed('Groups', gid, 'view') : allows('group', gid, 'view', 'manage');
  if (target) {
    if (target.kind === 'group')
      return get ? viewGroup(target.id) : put && allows('group', target.id, 'manage');
    const clientId = target.kind === 'client' ? target.id : target.container;
    return !!clientId && (get ? viewClient(clientId) : put && allows('client', clientId, 'manage'));
  }
  const accessUser = async (userId: string, write: boolean) => {
    if (v2)
      return (
        has('manage-users') ||
        (!write && has('view-users')) ||
        (await v2.user(userId))[write ? 'manage' : 'view']
      );
    if (has('manage-users') || users('manage')) return true;
    if (!write && (has('view-users') || users('view'))) return true;
    const visited = new Set<string>();
    for (let group of await dir.targets(userId, 'group')) {
      while (!visited.has(group.id)) {
        visited.add(group.id);
        if (
          allows('group', group.id, 'manage-members') ||
          (!write && allows('group', group.id, 'view-members'))
        )
          return true;
        if (!group.parentId) break;
        group = await dir.get('group', group.parentId);
      }
    }
    return false;
  };
  if (id && isPolicyPreview(req, parts))
    return canPreview(dir, req, id, has, { user: (userId) => accessUser(userId, false), client: viewClient });
  const canMap = async (role: Role, action: 'map-role' | 'map-role-composite' | 'map-role-client-scope') => {
    if (!(await ordinaryRole(dir, management, role))) return false;
    if (action === 'map-role' && has('manage-users')) return true;
    if (allows('role', role.id, action)) return true;
    return role.clientRole && allows('client', role.containerId, action.replace('map-role', 'map-roles'));
  };
  if (get) {
    rights.mayMap = async (role) =>
      (role.clientRole && viewClient(role.containerId)) || canMap(role, 'map-role');
    if (area === 'groups' && id && !op) {
      const a = rights.access;
      a.manage ||= allows('group', id, 'manage');
      a.manageMembership ||= a.manage || allows('group', id, 'manage-membership');
      a.manageMembers ||= users('manage') || allows('group', id, 'manage-members');
      a.viewMembers ||= a.manageMembers || users('view') || allows('group', id, 'view-members');
    }
  }
  async function mappings(action: Parameters<typeof canMap>[1]) {
    if (!Array.isArray(req.body) || !req.body.length) return false;
    for (const item of req.body) {
      const role = await dir.get('role', string(object(item).id, 'role ID'));
      if (!(await canMap(role, action))) return false;
    }
    return true;
  }
  if (area === 'users') {
    if (v2 && (!id || id === 'count')) return !id && post && users('manage');
    if (!id || id === 'count') return get ? users('view', 'manage') : post && !id && users('manage');
    if (id === 'profile' || id === 'group-by-path') return false;
    if (v2 && op === 'reset-password' && put) return has('manage-users') || (await v2.user(id)).resetPassword;
    if (op === 'vc') return accessUser(id, !get);
    if (!op && get) return accessUser(id, false);
    if (!op && (put || del)) return accessUser(id, true);
    if (op === 'groups' && key && !extra && (put || del))
      return (
        (v2
          ? has('manage-users') || (await v2.user(id)).manageGroupMembership
          : users('manage-group-membership') || (await accessUser(id, true))) &&
        (has('manage-users') ||
          (v2
            ? allows('group', key, 'manage-membership')
            : allows('group', key, 'manage', 'manage-membership')))
      );
    if (op === 'role-mappings' && (post || del))
      return (
        (v2
          ? has('manage-users') || (await v2.user(id)).mapRoles
          : users('map-roles') || (await accessUser(id, true))) && (await mappings('map-role'))
      );
    if (
      get &&
      [
        'groups',
        'role-mappings',
        'credentials',
        'consents',
        'federated-identity',
        'sessions',
        'offline-sessions',
      ].includes(op ?? '')
    )
      return accessUser(id, false);
    if ((op === 'logout' && post) || (op === 'reset-password' && put) || (op === 'send-verify-email' && put))
      return accessUser(id, true);
  }
  if (area === 'groups' && id && id !== 'count') {
    if (!op) return get ? viewGroup(id) : (put || del) && allows('group', id, 'manage');
    if (op === 'members' && get)
      return v2
        ? allows('group', id, 'view-members')
        : users('view', 'manage') || allows('group', id, 'view-members', 'manage-members');
    if (op === 'children' && post) {
      if (!allows('group', id, 'manage')) return false;
      const source = object(req.body).id;
      return (
        source == null ||
        (allows('group', string(source, 'id'), 'manage') && (await allowGroupMove(dir, management, id)))
      );
    }
    if (op === 'role-mappings' && get) return viewGroup(id);
    if (op === 'role-mappings' && (post || del))
      return allows('group', id, 'manage') && (await mappings('map-role'));
  }
  if (area === 'clients' && id) {
    if (get && (!op || (op === 'roles' && !extra) || op === 'scope-mappings')) return viewClient(id);
    const canManage = allows('client', id, 'manage');
    if (!op && (put || del)) {
      if (!canManage && !(put && allows('client', id, 'configure'))) return false;
      const client = await dir.get('client', id);
      if (internal.has(client.clientId)) return false;
      if (put) {
        const data = object(req.body);
        if (
          data.authorizationSettings ||
          data.protocolMappers ||
          data.secret != null ||
          (data.serviceAccountsEnabled !== undefined &&
            data.serviceAccountsEnabled !== client.serviceAccountsEnabled)
        )
          return false;
        if (!canManage && data.clientId !== undefined && data.clientId !== client.clientId) return false;
      }
      return true;
    }
    if (op === 'scope-mappings' && (post || del))
      return (has('manage-clients') || canManage) && (await mappings('map-role-client-scope'));
    if (op === 'roles' && extra === 'composites' && (post || del))
      return (has('manage-clients') || canManage) && (await mappings('map-role-composite'));
  }
  if (
    (area === 'client-scopes' || area === 'client-templates') &&
    op === 'scope-mappings' &&
    (post || del) &&
    has('manage-clients')
  )
    return mappings('map-role-client-scope');
  if ((area === 'roles' || area === 'roles-by-id') && op === 'composites' && (post || del) && id) {
    const role = area === 'roles' ? await dir.byName('role', id) : await dir.get('role', id);
    if (!role || role.containerId === management.id || dir.realm.defaultRole?.id === role.id) return false;
    const manage = role.clientRole
      ? has('manage-clients') || allows('client', role.containerId, 'manage')
      : has('manage-realm');
    return manage && (await mappings('map-role-composite'));
  }
  return false;
}

async function legacyGrants(dir: Directory, management: Client, identity: Identity) {
  if (!management.authorizationServicesEnabled) return;
  const server = await readServer(dir, management);
  if (!server.resources.length) return;
  if (!server.policies.some((p) => p.policies.length > 0)) return;
  const decide = await decisions(dir, server, identity);
  const allows = (kind: Target['kind'], targetId: string, ...scopes: string[]) => {
    const descriptor = { kind, id: targetId };
    const resource = server.resources.find(
      (r) => r.owner.id === management.id && r.name === resourceName(descriptor),
    );
    if (!resource) return false;
    return scopes.some((scope) => {
      const permission = linkedPermission(server, resource, descriptor, scope);
      return !!permission?.policies.length && decide(permission);
    });
  };
  return allows;
}
