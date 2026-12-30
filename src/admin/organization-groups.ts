import { randomUUID } from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { attributes, type Directory, type Types, type Data } from '../model.js';
import { mappings, noContent, type Query } from './admin-helpers.js';
import { fail, found, object, page, string } from '../http.js';
import { memberList, type Organization } from './organizations.js';

type OrgGroup = Types['organizationGroup'];
const kind = 'organizationGroup';
async function lookup(dir: Directory, organizationId: string, id: string) {
  const group = await dir.get(kind, id);
  if (group.organizationId !== organizationId) fail(404, 'Organization group not found');
  return group;
}
export async function groupRepresentation(dir: Directory, group: OrgGroup, brief: boolean, count = false) {
  const { id, name, path, parentId, attributes } = group;
  const result: Data = { id, name, path, parentId: parentId ?? group.organizationId, subGroups: [] };
  if (count) result.subGroupCount = (await dir.list(kind, id)).length;
  if (!brief) {
    const realmRoles: string[] = [],
      clientRoles: Record<string, string[]> = Object.create(null);
    for (const role of await dir.targets(id, 'role')) {
      if (role.clientRole) {
        const client = await dir.get('client', role.containerId);
        (clientRoles[client.clientId] ??= []).push(role.name);
      } else realmRoles.push(role.name);
    }
    Object.assign(result, { attributes, realmRoles, clientRoles });
  }
  return result;
}
export async function memberGroups(
  dir: Directory,
  organization_id: string,
  user_id: string,
): Promise<OrgGroup[]> {
  const rows = await dir
    .table(kind)
    .whereIn(
      'id',
      dir.db('organization_group_members').where({ organization_id, user_id }).select('group_id'),
    )
    .orderBy('name')
    .select('data');
  return rows.map((r) => JSON.parse(r.data));
}
export async function removeOrganizationGroups(dir: Directory, container: string) {
  for (const child of await dir.list(kind, container)) await removeOrganizationGroups(dir, child.id);
  await dir.table(kind).where({ container }).del();
}
export async function saveOrganizationGroup(
  dir: Directory,
  org: string,
  body: Data,
  parent?: OrgGroup,
  previous?: OrgGroup,
): Promise<OrgGroup> {
  const name = string(body.name ?? previous?.name, 'group name');
  if (name.includes('/')) fail(400, 'Invalid group name');
  if (previous && parent && (previous.id === parent.id || parent.path.startsWith(previous.path + '/')))
    fail(400, 'Invalid group parent');
  const group: OrgGroup = {
    id: previous?.id ?? randomUUID(),
    organizationId: org,
    ...(parent ? { parentId: parent.id } : {}),
    name,
    path: (parent?.path ?? '') + '/' + name,
    attributes: body.attributes === undefined ? (previous?.attributes ?? {}) : attributes(body),
  };
  const container = parent?.id ?? org;
  if (previous) {
    await dir
      .table(kind)
      .where({ id: group.id })
      .update({ container, name, data: JSON.stringify(group) });
    if (previous.path !== group.path) {
      for (const child of await dir.list(kind, group.id))
        await saveOrganizationGroup(dir, org, {}, group, child);
    }
  } else await dir.save(kind, group, name, container);
  return group;
}
function groupMatches(group: OrgGroup, q: Query) {
  if (q.q) {
    return q.q
      .trim()
      .split(/\s+/)
      .every((term) => {
        const separator = term.indexOf(':');
        if (separator < 1) return false;
        const key = term.slice(0, separator),
          value = term.slice(separator + 1).toLowerCase();
        return (
          Object.hasOwn(group.attributes, key) &&
          group.attributes[key]?.some((v) => v.toLowerCase() === value)
        );
      });
  }
  if (q.search === undefined) return true;
  const name = group.name;
  const query = q.search.trim();
  if (q.exact === 'true') return name === query;
  const lower = name.toLowerCase();
  const [prefix = '', ...parts] = query.toLowerCase().split('*');
  if (!lower.startsWith(prefix)) return false;
  let offset = prefix.length;
  for (const part of parts) {
    const index = lower.indexOf(part, offset);
    if (index === -1) return false;
    offset = index + part.length;
  }
  return true;
}
export async function groupRoutes(
  dir: Directory,
  org: Organization,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  url: string,
  q: Query,
) {
  const [id, op, child, more, extra] = parts;
  const get = req.method === 'GET',
    del = req.method === 'DELETE',
    put = req.method === 'PUT',
    post = req.method === 'POST';
  const brief = q.briefRepresentation !== 'false',
    count = q.subGroupsCount === 'true';
  if (id === 'group-by-path' && get && op) {
    let group: OrgGroup | undefined;
    for (const name of parts.slice(1).flatMap((part) => part.split('/'))) {
      group = found(await dir.byName(kind, name, group?.id ?? org.id), 'Group');
    }
    return groupRepresentation(dir, found(group, 'Group'), brief, count);
  }
  const group = id ? await lookup(dir, org.id, id) : undefined;
  if (!group || (op === 'children' && !child)) {
    if (get) {
      const groups = await dir.list(
        kind,
        !group && (q.search !== undefined || q.q) ? undefined : (group?.id ?? org.id),
      );
      const selected = groups.filter((g) => g.organizationId === org.id && groupMatches(g, q));
      return Promise.all(page(selected, q).map((g) => groupRepresentation(dir, g, brief, count)));
    }
    if (post) {
      const body = object(req.body);
      const existing = body.id ? await lookup(dir, org.id, string(body.id, 'group ID')) : undefined;
      const record = await saveOrganizationGroup(dir, org.id, body, group, existing);
      if (existing) return noContent(reply);
      const root = group ? url.slice(0, url.lastIndexOf('/' + group.id + '/children')) : url;
      reply.code(201).header('Location', root + '/' + record.id);
      return groupRepresentation(dir, record, !group);
    }
    fail(405, 'Method not allowed');
  }
  if (!op) {
    if (get) return groupRepresentation(dir, group, false, count);
    if (put) {
      const parent = group.parentId ? await lookup(dir, org.id, group.parentId) : undefined;
      await saveOrganizationGroup(dir, org.id, object(req.body), parent, group);
      return noContent(reply);
    }
    if (del) {
      await removeOrganizationGroups(dir, group.id);
      await dir.table(kind).where({ id: group.id }).delete();
      return noContent(reply);
    }
  }
  if (op === 'members' && !more) {
    if (get && !child) return memberList(dir, org.id, q, group.id);
    if (child && (put || del)) {
      const member = { organization_id: org.id, user_id: child };
      if (!(await dir.db('organization_members').where(member).first()))
        fail(400, 'User is not an organization member');
      const row = { ...member, group_id: group.id };
      if (put) await dir.db('organization_group_members').insert(row);
      else await dir.db('organization_group_members').where(row).delete();
      return noContent(reply);
    }
  }
  if (op === 'role-mappings' && parts.length <= 5)
    return mappings(dir, req, reply, group.id, child, more, extra);
  fail(404, 'Unknown organization group endpoint');
}
