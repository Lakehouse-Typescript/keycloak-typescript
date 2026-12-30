import type { FastifyRequest, FastifyReply } from 'fastify';
import type { Tokens } from '../oidc/tokens.js';
import type { Client, Directory, User } from '../model.js';
import { object, fail, params, pagination, string, strings } from '../http.js';
import { noContent } from '../admin/admin-helpers.js';
import { array, withServerLock, resolve, type Resource, type Server } from './store.js';
import { shareKey, shareRow, type Share } from './sharing.js';

async function lookup(dir: Directory, value: unknown): Promise<User | undefined> {
  const name = string(value, 'username').toLowerCase();
  const users = await dir
    .table('user')
    .andWhere((b) => b.where({ name }).orWhere({ email: name }))
    .select('data')
    .limit(2);
  if (users.length > 1) fail(400, 'ambiguous_user');
  return users.length ? JSON.parse(users[0].data) : undefined;
}
function person({ username, firstName, lastName, email }: User) {
  return { username, firstName, lastName, email };
}

async function replace(dir: Directory, client: Client, id: string, owner: string, input: unknown) {
  const changes = array(input).map(object);
  if (!changes.length) fail(400, 'invalid_permissions');
  await withServerLock(dir, client, async (tx, server) => {
    const resource = server.resources.find((r) => r._id === id);
    if (!resource?.ownerManagedAccess || resource.owner.id !== owner) fail(400, 'invalid_resource');
    for (const change of changes) {
      const requester = await lookup(tx, change.username);
      if (!requester) fail(404, 'User not found');
      const scopes = new Set(
        strings(change.scopes).map((key) => {
          const scope = resolve(server.scopes, key);
          if (!resource.scopes.includes(scope.id)) fail(400, 'invalid_scope');
          return scope.id;
        }),
      );
      await tx
        .db('uma_permissions')
        .where({ client_id: client.id, resource_id: id, owner_id: owner, requester_id: requester.id })
        .whereNotIn('scope_id', [...scopes])
        .del();
      for (const scope of scopes)
        await tx
          .db('uma_permissions')
          .insert(shareRow(client, resource, scope, requester.id, true))
          .onConflict(shareKey)
          .merge(['granted']);
    }
  });
}

interface Entry {
  client: Client;
  server: Server;
  resource: Resource;
  shares: Share[];
}
function view({ client, resource, server }: Entry, ids = resource.scopes) {
  const { name, _id, uris, displayName, icon_uri } = resource;
  const scopes = ids.filter(Boolean).map((key) => {
    const { name, displayName, iconUri } = resolve(server.scopes, key);
    return { name, displayName, iconUri };
  });
  return {
    name,
    _id,
    displayName,
    icon_uri,
    client: { clientId: client.clientId, name: client.name, baseUrl: client.baseUrl },
    uris: uris.length ? uris : undefined,
    scopes: scopes.length ? scopes : undefined,
  };
}
async function people(dir: Directory, entries: Entry[], granted: boolean) {
  const ids = new Set(
    entries.flatMap((e) => e.shares.filter((s) => !!s.granted === granted).map((s) => s.requester_id)),
  );
  const users = new Map<string, User>();
  for (const row of await dir
    .table('user')
    .whereIn('id', [...ids])
    .select('id', 'data'))
    users.set(row.id, JSON.parse(row.data));
  return ({ server, shares }: Entry) => {
    const grouped = new Map<string, string[]>();
    for (const row of shares) {
      if (!!row.granted !== granted || !users.has(row.requester_id)) continue;
      const scopes = grouped.get(row.requester_id) ?? [];
      if (row.scope_id) scopes.push(resolve(server.scopes, row.scope_id).name);
      grouped.set(row.requester_id, scopes);
    }
    return [...grouped].map(([id, scopes]) => ({ ...person(users.get(id)!), scopes }));
  };
}

export async function accountResources(
  tokens: Tokens,
  user: User,
  req: FastifyRequest,
  reply: FastifyReply,
  path: string,
  version?: string,
) {
  const { dir } = tokens;
  if (!dir.realm.userManagedAccessAllowed) fail(403, 'User-managed access not enabled');
  const [, key, ...rest] = path.replace(/\/$/, '').split('/');
  const sub = rest.join('/'),
    q = params(req.query);
  const incoming = key === 'shared-with-me' || key === 'pending-requests';
  const listing = !key || incoming || key === 'shared-with-others';
  if (listing && sub) fail(404, 'Unknown resource endpoint');
  const get = req.method === 'GET';
  if (!get && (listing || req.method !== 'PUT' || sub !== 'permissions')) fail(405, 'Method not allowed');
  const entries = new Map<string, Entry>();
  const servers = await dir
    .db('resource_servers as s')
    .join('entities as c', 'c.id', 's.client_id')
    .where({ 's.realm': dir.realm.id, 'c.realm': dir.realm.id })
    .select('s.data as state', 'c.data as client');
  for (const row of servers) {
    const server: Server = JSON.parse(row.state),
      client: Client = JSON.parse(row.client);
    for (const resource of server.resources) {
      if (!listing && resource._id !== key) continue;
      if (!incoming && resource.owner.id !== user.id) {
        if (!listing) fail(400, 'invalid_resource', 'invalid_resource');
        continue;
      }
      if (listing && q.name && !resource.name.toLowerCase().includes(q.name.toLowerCase())) continue;
      entries.set(resource._id, { server, client, resource, shares: [] });
    }
  }
  if (!listing) {
    const entry = entries.get(key!);
    if (!entry) fail(404, 'Resource not found');
    if (!get) {
      await replace(dir, entry.client, key!, user.id, req.body);
      return noContent(reply);
    }
    if (!sub) return view(entry);
  }
  if (key) {
    const rows = dir
      .db('uma_permissions')
      .where(incoming ? { requester_id: user.id } : { owner_id: user.id });
    if (!listing) rows.where({ resource_id: key });
    if (listing) rows.where({ granted: key !== 'pending-requests' });
    for (const row of (await rows.orderBy('created_at')) as Share[]) {
      const entry = entries.get(row.resource_id);
      if (entry?.client.id === row.client_id && entry.resource.owner.id === row.owner_id)
        entry.shares.push(row);
    }
  }
  if (!listing) {
    const entry = entries.get(key!)!;
    if (sub === 'user') {
      const result = await lookup(dir, q.value);
      if (!result) return noContent(reply);
      if (result.id !== user.id && !entry.shares.some((r) => r.requester_id === result.id))
        return reply.code(403).send();
      return { id: result.id, ...person(result) };
    }
    if (sub === 'permissions' || sub === 'permissions/requests')
      return (await people(dir, [entry], sub === 'permissions'))(entry);
    fail(404, 'Unknown resource endpoint');
  }
  const items = [...entries.values()]
    .filter((e) => !key || e.shares.length)
    .sort((a, b) => a.resource.name.localeCompare(b.resource.name));
  if (key === 'pending-requests') return items.flatMap((e) => e.shares.map((s) => view(e, [s.scope_id])));
  const { start, limit } =
    q.first !== undefined && q.max !== undefined ? pagination(q, 100) : { start: 0, limit: items.length };
  const links: string[] = [];
  const link = (offset: number, rel: string) =>
    links.push(
      '<' +
        tokens.issuer +
        '/account/' +
        (version ? version + '/' : '') +
        path +
        '?first=' +
        offset +
        '&max=' +
        limit +
        '>; rel="' +
        rel +
        '"',
    );
  if (limit && start + limit < items.length) link(start + limit, 'next');
  if (limit && start > 0) link(Math.max(0, start - limit), 'prev');
  if (links.length) reply.header('Link', links.join(', '));
  const page = items.slice(start, start + limit);
  if (key === 'shared-with-others') {
    const granted = await people(dir, page, true);
    return page.map((e) => ({ ...view(e, []), permissions: granted(e) }));
  }
  return page.map((e) => view(e, incoming ? e.shares.map((s) => s.scope_id) : undefined));
}
