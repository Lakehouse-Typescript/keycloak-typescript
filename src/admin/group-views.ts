import type { Directory, Group, Role } from '../model.js';
import type { Query } from './admin-helpers.js';
import { customFields } from './admin-user-search.js';
import { page } from '../http.js';

export interface GroupRights {
  access: {
    view: boolean;
    viewMembers: boolean;
    manageMembers: boolean;
    manage: boolean;
    manageMembership: boolean;
  };
  realmRoles: boolean;
  clientRoles: boolean;
  forGroup?: (id: string) => GroupRights['access'];
  mayMap?: (role: Role) => Promise<boolean>;
}
const unrestricted: GroupRights = {
  access: { view: true, viewMembers: true, manageMembers: true, manage: true, manageMembership: true },
  realmRoles: true,
  clientRoles: true,
};
export interface GroupView extends Omit<Group, 'attributes'> {
  attributes?: Group['attributes'];
  subGroups: GroupView[];
  subGroupCount?: number;
  realmRoles?: string[];
  clientRoles?: Record<string, string[]>;
  access?: GroupRights['access'];
}

export async function groupViews(
  dir: Directory,
  groups: Group[],
  {
    brief = false,
    counts = false,
    admin = false,
    hierarchy = false,
    rights = unrestricted,
  }: {
    brief?: boolean;
    counts?: boolean;
    admin?: boolean;
    hierarchy?: boolean;
    rights?: GroupRights | undefined;
  } = {},
) {
  const nodes = new Map<string, GroupView>();
  for (const { attributes, ...group } of groups) {
    const access = rights.forGroup?.(group.id) ?? rights.access;
    if (!access.view) continue;
    nodes.set(group.id, {
      ...group,
      subGroups: [],
      ...(counts ? { subGroupCount: 0 } : {}),
      ...(admin ? { access } : {}),
      ...(brief ? {} : { attributes, realmRoles: [], clientRoles: Object.create(null) }),
    });
  }
  // One aggregate and one direct mapping query per batch, independent of tree depth.
  const ids = [...nodes.keys()];
  const visible = new Map<string, boolean>();
  for (let i = 0; i < ids.length; i += 500) {
    const batch = ids.slice(i, i + 500);
    if (counts && rights.forGroup) {
      const children = await dir.table('group').whereIn('container', batch).select('id', 'container');
      for (const child of children)
        if (rights.forGroup(child.id).view) nodes.get(child.container)!.subGroupCount!++;
    } else if (counts) {
      const rows = await dir
        .table('group')
        .whereIn('container', batch)
        .select('container')
        .count<{ container: string; total: string | number }[]>({ total: 'id' })
        .groupBy('container');
      for (const row of rows) nodes.get(row.container)!.subGroupCount = Number(row.total);
    }
    if (!brief && (rights.realmRoles || rights.clientRoles || rights.mayMap)) {
      const rows = await dir
        .db('links as l')
        .join('entities as r', 'r.id', 'l.target')
        .leftJoin('entities as c', 'c.id', 'r.container')
        .where({ 'r.realm': dir.realm.id, 'r.kind': 'role' })
        .whereIn('l.source', batch)
        .orderBy('r.name')
        .select('l.source', 'r.name', 'r.id', 'r.data', 'r.container', 'c.name as clientId');
      for (const row of rows) {
        const node = nodes.get(row.source)!;
        const realmRole = row.container === dir.realm.id;
        if (!(realmRole ? rights.realmRoles : rights.clientRoles)) {
          if (!rights.mayMap) continue;
          if (!visible.has(row.id)) visible.set(row.id, await rights.mayMap(JSON.parse(row.data)));
          if (!visible.get(row.id)) continue;
        }
        if (realmRole) node.realmRoles!.push(row.name);
        else if (row.clientId) (node.clientRoles![row.clientId] ??= []).push(row.name);
      }
    }
  }
  const roots: GroupView[] = [];
  for (const node of nodes.values()) {
    const parent = hierarchy && node.parentId && nodes.get(node.parentId);
    if (parent) parent.subGroups.push(node);
    else roots.push(node);
  }
  return roots;
}

function byName(term: string, exact: boolean, prefix = false) {
  const pieces = term.toLowerCase().split(/\*+/).filter(Boolean);
  return ({ name }: Group) => {
    if (exact) return name === term;
    const value = name.toLowerCase();
    if (prefix && !term.startsWith('*') && !value.startsWith(pieces[0] ?? '')) return false;
    let offset = 0;
    for (const piece of pieces) {
      const index = value.indexOf(piece, offset);
      if (index < 0) return false;
      offset = index + piece.length;
    }
    return true;
  };
}

export async function groupList(
  dir: Directory,
  q: Query,
  rights: GroupRights = unrestricted,
  parent?: string,
) {
  const counts = q.subGroupsCount?.toLowerCase() !== 'false';
  const brief = (q.briefRepresentation?.toLowerCase() ?? (parent ? 'false' : 'true')) === 'true';
  const options = { brief, rights, counts, admin: true };
  const visible = (group: Group) => !rights.forGroup || rights.forGroup(group.id).view;
  const matches = byName(q.search?.trim() ?? '', q.exact === 'true', !!parent);
  if (parent || (q.search === undefined && q.q === undefined)) {
    const children = (await dir.list('group', parent ?? dir.realm.id)).filter(visible);
    const rows = q.search === undefined ? children : children.filter(matches);
    return groupViews(dir, page(rows, q, parent ? 10 : rows.length), options);
  }
  const groups = (await dir.list('group')).filter(visible);
  const fields = q.q !== undefined ? [...customFields(q.q)] : undefined;
  const results = groups.filter(
    fields
      ? (g) =>
          fields.every(
            ([key, value]) => Object.hasOwn(g.attributes, key) && g.attributes[key]!.includes(value),
          )
      : matches,
  );
  const selected = page(results, q, results.length);
  if (q.populateHierarchy?.toLowerCase() === 'false') return groupViews(dir, selected, options);

  // Page the matches first. Ancestors provide context and do not consume the page limit.
  const index = new Map(groups.map((g) => [g.id, g]));
  const needed = new Set<string>();
  for (const match of selected) {
    let group: Group | undefined = match;
    while (group && !needed.has(group.id)) {
      needed.add(group.id);
      group = group.parentId ? index.get(group.parentId) : undefined;
    }
  }
  return groupViews(
    dir,
    groups.filter((g) => needed.has(g.id)),
    { ...options, hierarchy: true },
  );
}
export async function groupCount(dir: Directory, q: Query, rights?: GroupRights) {
  if (rights?.forGroup) {
    const matches = byName(q.search ?? '', false);
    return {
      count: (await dir.list('group')).filter(
        (g) => rights.forGroup!(g.id).view && matches(g) && (q.top !== 'true' || !g.parentId),
      ).length,
    };
  }
  if (q.search !== undefined)
    return { count: (await dir.list('group')).filter(byName(q.search, false)).length };
  const groups = dir.table('group');
  if (q.top === 'true') groups.where({ container: dir.realm.id });
  const result = await groups.count({ n: 'id' }).first();
  return { count: Number(result?.n ?? 0) };
}
