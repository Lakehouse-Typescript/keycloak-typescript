import type { Directory, User, Client } from '../model.js';
import { decisions, type DecisionIdentity } from '../authz/evaluate.js';
import { readServer } from '../authz/store.js';
import { activeV2, authorizationSchema } from './admin-v2.js';

export type AdminV2 = Awaited<ReturnType<typeof adminV2>>;
export type UserAccess = AdminV2['user'];
export async function adminV2(dir: Directory, identity: DecisionIdentity) {
  const owner = await dir.get('client', dir.realm.adminPermissionsClient!.id);
  const server = await readServer(dir, owner);
  const test = await decisions(dir, server, identity, true);
  const names = new Map(server.resources.map((r) => [r._id, r.name]));
  const scopeNames = new Map(server.scopes.map((s) => [s.id, s.name]));
  // A specific decision overrides a type-wide decision for the same scope.
  const decisionsByTarget = new Map<string, Map<string, boolean>>();
  for (const p of server.policies) {
    if (p.type !== 'scope' || !p.policies.length) continue;
    const result = test(p);
    for (const id of p.resources) {
      const name = names.get(id);
      if (!name) continue;
      const grants = decisionsByTarget.get(name) ?? new Map<string, boolean>();
      for (const key of p.scopes) {
        const scope = scopeNames.get(key);
        if (scope) grants.set(scope, result && grants.get(scope) !== false);
      }
      decisionsByTarget.set(name, grants);
    }
  }
  const check = (type: string, id: string, scope: string) =>
    decisionsByTarget.get(id)?.get(scope) ?? decisionsByTarget.get(type)?.get(scope);
  const allowed = (type: string, id: string, ...scopes: string[]) =>
    scopes.some((scope) => check(type, id, scope) === true);
  const groups = server.policies.some((p) => p.config.defaultResourceType === 'Groups')
    ? new Map((await dir.list('group')).map((g) => [g.id, g.parentId]))
    : undefined;
  const aliases = authorizationSchema.resourceTypes.Users!.scopeAliases;
  async function access(id: string) {
    const memberships = new Set<string>();
    if (groups)
      for (const group of await dir.targets(id, 'group')) {
        let current: string | undefined = group.id;
        while (current && !memberships.has(current)) {
          memberships.add(current);
          current = groups.get(current);
        }
      }
    const has = (scope: string) => {
      const direct = check('Users', id, scope);
      if (direct === false) return false;
      let granted = direct === true;
      for (const group of memberships)
        for (const alias of aliases[scope] ?? []) {
          const inherited = check('Groups', group, alias);
          if (inherited === false) return false;
          granted ||= inherited === true;
        }
      return granted;
    };
    const manage = has('manage');
    return {
      manageGroupMembership: has('manage-group-membership'),
      delegate: has('delegate'),
      resetPassword: check('Users', id, 'reset-password') ?? manage,
      view: has('view'),
      mapRoles: has('map-roles'),
      impersonate: has('impersonate'),
      manage,
    };
  }
  const cache = new Map<string, ReturnType<typeof access>>();
  function user(id: string) {
    let result = cache.get(id);
    if (!result) {
      result = access(id);
      cache.set(id, result);
    }
    return result;
  }
  return { allowed, user };
}

export async function principalPermissions(dir: Directory, user: User, client?: Client) {
  if (!activeV2(dir)) return;
  return adminV2(dir, {
    user,
    client: client ?? { id: '' },
    scope: '',
    claims: {},
    roles: (await dir.roles(user.id)).map((r) => r.id),
  });
}
