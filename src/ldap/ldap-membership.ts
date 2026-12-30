import { importSearchResult } from './ldap.js';
import { lookupRole } from '../admin/role-reference.js';
import { OrFilter, type Filter, type Client, type Entry } from 'ldapts';
import {
  connection,
  dnKey,
  directoryId,
  idFilter,
  equal,
  inChain,
  loadMemberships,
  memberAttr,
  nameAttr,
  pages,
  search,
  values,
} from './ldap-client.js';
import {
  fromUser,
  recursiveMembership,
  groupMapper,
  fixedRoleMapper,
  fixedGroupMapper,
  roleMapper,
  membershipUserAttribute,
  usernameAttribute,
  rdnAttribute,
  providers,
  value,
  type Component,
  type Provider,
} from './ldap-config.js';
import { mappedGroups, membershipGroup, mappedGroupByPath } from './ldap-groups.js';
import { projectRoles, roleTarget } from './ldap-roles.js';
import { digest, fail } from '../http.js';
import type { Directory, Group, User, Role } from '../model.js';

export interface DirectoryGrants {
  groups: string[];
  roles: Role[];
}
function mappers(p: Provider, mode: string) {
  return p.mappers.filter(
    (m) => (m.providerId === groupMapper || m.providerId === roleMapper) && value(m, 'mode') === mode,
  );
}

async function resolve(
  dir: Directory,
  client: Client,
  p: Provider,
  selected: Component[],
  entry: Entry,
): Promise<DirectoryGrants> {
  const groups = new Set<string>(),
    roles = new Map<string, Role>();
  for (const m of selected) {
    if (m.providerId === fixedRoleMapper) {
      const role = await lookupRole(dir, value(m, 'role'));
      if (role) roles.set(role.id, role);
      continue;
    }
    if (m.providerId === fixedGroupMapper) {
      const group = await mappedGroupByPath(dir, value(m, 'group'));
      if (group) groups.add(group.id);
      continue;
    }
    const target = m.providerId === roleMapper ? await roleTarget(dir, m) : undefined;
    if (m.providerId === roleMapper && !target) continue;
    const attr = membershipUserAttribute(p, m);
    const refs = attr ? values(entry, attr) : [entry.dn];
    if (!refs.length) continue;
    let entries: Entry[];
    if (fromUser(m)) {
      const direct = new Set(refs.map(dnKey));
      entries = (await loadMemberships(client, p, m)).filter((e) => direct.has(dnKey(e.dn)));
    } else {
      const match = recursiveMembership(m) ? inChain : equal;
      entries = await loadMemberships(client, p, m, match(memberAttr(m), refs[0]!));
    }
    if (!entries.length) continue;
    if (target) {
      for (const role of (await projectRoles(dir, m, target, entries)).roles) roles.set(role.id, role);
    } else {
      for (const id of await mappedGroups(dir, client, p, m, entries)) groups.add(id);
    }
  }
  return { groups: [...groups], roles: [...roles.values()] };
}

export async function importMemberships(
  dir: Directory,
  p: Provider,
  user: User,
  entry: Entry,
  client?: Client,
) {
  const selected = mappers(p, 'IMPORT');
  if (!selected.length) return;
  const run = (c: Client) => resolve(dir, c, p, selected, entry);
  const grants = client ? await run(client) : await connection(dir, p, run);
  for (const id of grants.groups) await dir.link(user.id, id);
  for (const role of grants.roles) await dir.link(user.id, role.id);
}

export async function liveMemberships(dir: Directory, id: string): Promise<DirectoryGrants> {
  if (!dir.ldap?.endpoints.size) return { groups: [], roles: [] };
  const row = await dir
    .db('ldap_links')
    .join('ldap_providers', 'ldap_links.provider', 'ldap_providers.id')
    .where({ 'ldap_links.user_id': id, 'ldap_providers.realm': dir.realm.id })
    .first('ldap_providers.data', 'ldap_links.external_id');
  if (!row) return { groups: [], roles: [] };
  const p: Provider = JSON.parse(row.data);
  const selected = mappers(p, 'READ_ONLY').concat(
    p.mappers.filter((m) => m.providerId === fixedRoleMapper || m.providerId === fixedGroupMapper),
  );
  if (!selected.length || value(p, 'enabled', 'true') !== 'true') return { groups: [], roles: [] };
  const user = await dir.get('user', id);
  const uuid = user.attributes.LDAP_ID?.[0];
  if (!uuid || user.federationLink !== p.id || digest(uuid) !== row.external_id)
    return { groups: [], roles: [] };
  try {
    return await connection(dir, p, async (client) => {
      const { searchEntries } = await client.search(value(p, 'usersDn'), {
        ...search(p, idFilter(p, uuid)),
        sizeLimit: 2,
      });
      const entry = searchEntries[0];
      if (!entry || searchEntries.length !== 1 || directoryId(p, entry) !== uuid)
        return { groups: [], roles: [] };
      return resolve(dir, client, p, selected, entry);
    });
  } catch {
    fail(503, 'Directory membership lookup failed');
  }
}

function memberQueries(p: Provider, m: Component, entry: Entry): { filter?: Filter; dns?: Set<string> }[] {
  const attribute = value(m, 'memberof.ldap.attribute', 'memberOf');
  if (recursiveMembership(m)) return [{ filter: inChain(attribute, entry.dn) }];
  if (fromUser(m)) return [{ filter: equal(attribute, entry.dn) }];

  const uid = membershipUserAttribute(p, m);
  const members = values(entry, memberAttr(m));
  const rdn = rdnAttribute(p);
  const base = ',' + dnKey(value(p, 'usersDn'));
  const queries: { filter?: Filter; dns?: Set<string> }[] = [];
  // Narrow ordinary DNs by the RDN attribute, then compare the whole DN so equal
  // names in different branches never grant membership. Keep compound DNs intact.
  const dns = uid ? undefined : new Set(members.map(dnKey));
  const filters: Filter[] = [];
  for (const member of members) {
    if (uid) filters.push(equal(uid, member));
    else {
      if (!dnKey(member).endsWith(base)) continue;
      const first = /^([a-zA-Z][\w-]*)=([^\\,+]+),/.exec(member);
      if (!first) return [{ dns: dns! }];
      if (first[1]!.toLowerCase() === rdn.toLowerCase()) filters.push(equal(rdn, first[2]!));
    }
  }
  for (let i = 0; i < filters.length; i += 64) {
    const part = filters.slice(i, i + 64);
    queries.push({ filter: new OrFilter({ filters: part }), ...(dns ? { dns } : {}) });
  }
  return queries;
}

async function appendMembers(
  dir: Directory,
  client: Client,
  p: Provider,
  entries: Entry[],
  users: Map<string, User>,
  end: number,
) {
  for (let offset = 0; offset < entries.length && users.size < end; offset += 300) {
    const batch = entries.slice(offset, offset + 300);
    const keys = batch.map((entry) => digest(directoryId(p, entry)));
    const rows = await dir
      .db('ldap_links as l')
      .join('entities as u', 'l.user_id', 'u.id')
      .where({ 'l.provider': p.id, 'u.realm': dir.realm.id, 'u.kind': 'user' })
      .whereIn('l.external_id', keys)
      .select('l.external_id', 'u.data');
    const linked = new Map<string, User>(rows.map((row) => [row.external_id, JSON.parse(row.data)]));
    const names = batch.flatMap((entry, i) =>
      linked.has(keys[i]!)
        ? []
        : values(entry, usernameAttribute(p))
            .slice(0, 1)
            .map((name) => name.toLowerCase()),
    );
    const known = new Set<string>(
      names.length ? await dir.table('user').whereIn('name', names).pluck('name') : [],
    );
    for (const [i, entry] of batch.entries()) {
      const key = keys[i]!;
      let user = linked.get(key);
      if (!user) {
        user = await importSearchResult(dir, p, entry, client, known);
        if (!user) continue;
        known.add(user.username);
        linked.set(key, user);
      }
      users.set(user.id, user);
      if (users.size >= end) return;
    }
  }
}

async function targetMappers(dir: Directory, p: Provider, target: Group | Role) {
  const selected: Component[] = [];
  for (const m of mappers(p, 'READ_ONLY')) {
    if ('containerId' in target) {
      if (m.providerId === roleMapper && (await roleTarget(dir, m))?.id === target.containerId)
        selected.push(m);
    } else if (m.providerId === groupMapper) {
      const path = value(m, 'groups.path', '/');
      if (target.path.startsWith(path === '/' ? '/' : path + '/')) selected.push(m);
    }
  }
  return selected;
}

async function* memberCandidates(
  client: Client,
  p: Provider,
  m: Component,
  target: Group | Role,
  remaining: number,
) {
  let entries: Entry[];
  if ('containerId' in target) {
    const direct = !recursiveMembership(m) && !fromUser(m);
    const attribute = nameAttr(m);
    const matches = await loadMemberships(client, p, m, equal(attribute, target.name), direct);
    entries = matches.filter((entry) => values(entry, attribute)[0] === target.name);
  } else {
    const group = await membershipGroup(client, p, m, target);
    if (!group) return;
    entries = [group];
  }
  for (const entry of entries) {
    for (const { filter, dns } of memberQueries(p, m, entry)) {
      const query = search(p, filter);
      for await (const page of pages(client, p, value(p, 'usersDn'), query, filter ? remaining : Infinity)) {
        if (page.searchReferences.length) fail(503, 'Incomplete LDAP member lookup');
        yield dns ? page.searchEntries.filter((user) => dns.has(dnKey(user.dn))) : page.searchEntries;
      }
    }
  }
}

// The admin request owns a transaction. Lock providers in discovery order and import
// only as far as the requested page, including users skipped by its offset.
export async function liveMembers(
  dir: Directory,
  target: Group | Role,
  users: Map<string, User>,
  end: number,
) {
  if (!dir.ldap?.endpoints.size || users.size >= end) return;
  for (const p of await providers(dir, true)) {
    if (value(p, 'enabled', 'true') !== 'true') continue;
    const selected = await targetMappers(dir, p, target);
    if (!selected.length) continue;
    let importing = false;
    try {
      await connection(dir, p, async (client) => {
        for (const m of selected) {
          for await (const candidates of memberCandidates(client, p, m, target, end - users.size)) {
            importing = true;
            await appendMembers(dir, client, p, candidates, users, end);
            importing = false;
            if (users.size >= end) return;
          }
        }
      });
    } catch (error) {
      if (importing) throw error;
      fail(503, 'Directory member lookup failed');
    }
    if (users.size >= end) return;
  }
}
