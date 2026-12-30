import type { Client, Entry } from 'ldapts';
import { connection, dnKey, equal, loadMemberships, memberAttr, nameAttr, values } from './ldap-client.js';
import {
  fromUser,
  recursiveMembership,
  groupAttributes,
  value,
  type Component,
  type Provider,
} from './ldap-config.js';
import { fail, HttpError, string } from '../http.js';
import type { Directory, Group } from '../model.js';

export async function mappedGroupByPath(dir: Directory, path: string) {
  let parent: Group | undefined;
  for (const name of path.replace(/^\/|\/$/g, '').split('/')) {
    if (!name) return;
    parent = await dir.byName('group', name, parent?.id);
    if (!parent) return;
  }
  return parent;
}
export async function groupRoot(dir: Directory, m: Component) {
  const path = value(m, 'groups.path', '/');
  if (path === '/') return;
  return (await mappedGroupByPath(dir, path)) ?? fail(400, 'ldapErrorMissingGroupsPathGroup');
}
// Validate the complete tree before creating or updating any realm groups.
function tree(m: Component, entries: Entry[], ancestors?: Map<string, string>) {
  const all = new Map<string, Entry>(),
    parents = ancestors ?? new Map<string, string>(),
    names = new Map<string, string>();
  const preserve = value(m, 'preserve.group.inheritance') === 'true';
  for (const entry of entries) {
    const key = dnKey(entry.dn);
    const name = string(values(entry, nameAttr(m))[0], 'LDAP group name');
    if (name.includes('/') || name === '.' || name === '..' || all.has(key))
      fail(400, 'Ambiguous LDAP group');
    all.set(key, entry);
    names.set(key, name);
  }
  if (preserve && !ancestors)
    for (const [parent, entry] of all) {
      for (const dn of values(entry, memberAttr(m))) {
        const child = dnKey(dn);
        if (!all.has(child)) {
          if (
            child.endsWith(',' + dnKey(value(m, 'groups.dn'))) &&
            child.startsWith(nameAttr(m).toLowerCase() + '=') &&
            value(m, 'ignore.missing.groups') !== 'true'
          )
            fail(400, 'Missing LDAP subgroup');
          continue;
        }
        if (parents.has(child) && parents.get(child) !== parent) fail(400, 'GroupsMultipleParents');
        parents.set(child, parent);
      }
    }
  const ordered: string[] = [],
    done = new Set<string>(),
    paths = new Map<string, string>(),
    seen = new Set<string>();
  for (const key of all.keys()) {
    const chain = new Set<string>();
    let cursor: string | undefined = key;
    while (cursor && !done.has(cursor)) {
      if (chain.has(cursor)) fail(400, 'Cyclic LDAP group hierarchy');
      chain.add(cursor);
      cursor = parents.get(cursor);
    }
    for (const current of [...chain].reverse()) {
      const parent = parents.get(current);
      const path = (parent ? paths.get(parent) : '') + '/' + names.get(current);
      if (seen.has(path)) fail(400, 'Duplicate LDAP group path');
      seen.add(path);
      paths.set(current, path);
      ordered.push(current);
      done.add(current);
    }
  }
  return { ordered, parents, all, names, paths };
}
async function project(
  dir: Directory,
  m: Component,
  entries: Entry[],
  lookup = false,
  ancestors?: Map<string, string>,
) {
  const { ordered, parents, all, names } = tree(m, entries, ancestors);
  let added = 0,
    updated = 0;
  const root = await groupRoot(dir, m),
    groups = new Map<string, Group>();
  for (const key of ordered) {
    const parentKey = parents.get(key);
    const parent = parentKey ? groups.get(parentKey) : root;
    const name = names.get(key)!;
    const existing = await dir.byName('group', name, parent?.id);
    if (existing && lookup) {
      groups.set(key, existing);
      continue;
    }
    const attributes = { ...existing?.attributes };
    for (const attr of groupAttributes(m)) {
      const data = values(all.get(key)!, attr);
      if (data.length) attributes[attr] = data;
      else delete attributes[attr];
    }
    const group = await dir.group({ name, attributes }, parent, existing);
    groups.set(key, group);
    if (existing) updated++;
    else added++;
  }
  return { added, updated, groups };
}

export async function refreshGroups(dir: Directory, client: Client, p: Provider, m: Component) {
  const entries = await loadMemberships(
    client,
    p,
    m,
    undefined,
    value(m, 'preserve.group.inheritance') === 'true',
  );
  const { added, updated, groups } = await project(dir, m, entries);
  let removed = 0;
  if (value(m, 'drop.non.existing.groups.during.sync') === 'true') {
    const { removeGroup } = await import('../realm/realm-import.js');
    const root = await groupRoot(dir, m);
    const kept = new Set([...groups.values()].map((group) => group.id));
    // Delete leaves first so every removed group gets counted once. The
    // configured root itself and its siblings stay outside this sync.
    const stale = (await dir.list('group'))
      .filter((group) => !kept.has(group.id) && (!root || group.path.startsWith(root.path + '/')))
      .sort((a, b) => b.path.length - a.path.length);
    for (const group of stale) await removeGroup(dir, group.id);
    removed = stale.length;
  }
  return { added, updated, removed };
}

export async function syncGroups(dir: Directory, p: Provider, m: Component, direction?: string) {
  const counts = { ignored: false, added: 0, updated: 0, removed: 0, failed: 0 };
  if (direction === 'keycloakToFed')
    return {
      ...counts,
      status: '0 groups imported to LDAP, 0 groups updated to LDAP, 0 groups removed from LDAP',
    };
  if (direction !== 'fedToKeycloak') fail(400, 'Unknown sync direction');
  try {
    const { added, updated, removed } = await connection(dir, p, (client) =>
      refreshGroups(dir, client, p, m),
    );
    return {
      ...counts,
      added,
      updated,
      removed,
      status: added + ' imported groups, ' + updated + ' updated groups, ' + removed + ' removed groups',
    };
  } catch (e) {
    if (e instanceof HttpError) throw e;
    fail(400, 'Directory group synchronization failed');
  }
}

// During sign-in follow only the user's branches. The server matches each DN,
// so parent lookups work even if member values use a different spelling.
async function loadAncestors(client: Client, p: Provider, m: Component, entries: Entry[]) {
  const parents = new Map<string, string>();
  const seen = new Set(entries.map((entry) => dnKey(entry.dn)));
  for (const child of entries) {
    const matches = await loadMemberships(client, p, m, equal(memberAttr(m), child.dn));
    if (matches.length > 1) fail(400, 'GroupsMultipleParents');
    const parent = matches[0];
    if (!parent) continue;
    const key = dnKey(parent.dn);
    parents.set(dnKey(child.dn), key);
    if (!seen.has(key)) {
      seen.add(key);
      entries.push(parent);
    }
  }
  return parents;
}

export async function mappedGroups(
  dir: Directory,
  client: Client,
  p: Provider,
  m: Component,
  entries: Entry[],
) {
  const direct = entries.map((entry) => dnKey(entry.dn));
  const ancestors =
    value(m, 'preserve.group.inheritance') === 'true'
      ? await loadAncestors(client, p, m, entries)
      : undefined;
  const { groups } = await project(dir, m, entries, true, ancestors);
  return direct.map((key) => groups.get(key)!.id);
}

export async function membershipGroup(client: Client, p: Provider, m: Component, group: Group) {
  const preserve = value(m, 'preserve.group.inheritance') === 'true';
  const entries = await loadMemberships(
    client,
    p,
    m,
    preserve ? undefined : equal(nameAttr(m), group.name),
    preserve || (!recursiveMembership(m) && !fromUser(m)),
  );
  const { paths, all } = tree(m, entries);
  const root = value(m, 'groups.path', '/');
  const key = [...paths].find(([, path]) => (root === '/' ? '' : root) + path === group.path)?.[0];
  return key ? all.get(key) : undefined;
}
