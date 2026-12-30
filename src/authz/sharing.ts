import { randomUUID } from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type { Directory, Client, User } from '../model.js';
import { object, fail, params, pagination } from '../http.js';
import { noContent } from '../admin/admin-helpers.js';
import { readServer, withServerLock, type Resource, type Server } from './store.js';
import type { Grant, Selection } from './evaluate.js';

export interface Share {
  id: string;
  client_id: string;
  resource_id: string;
  scope_id: string;
  owner_id: string;
  requester_id: string;
  granted: boolean;
  created_at: number;
}

export function shareRow(
  client: Client,
  resource: Resource,
  scope: string,
  requester: string,
  granted: boolean,
): Share {
  return {
    id: randomUUID(),
    client_id: client.id,
    resource_id: resource._id,
    scope_id: scope,
    owner_id: resource.owner.id,
    requester_id: requester,
    granted,
    created_at: Date.now(),
  };
}
export const shareKey = ['client_id', 'resource_id', 'scope_id', 'requester_id'];
export async function sharedScopes(dir: Directory, client: Client, user: User, server: Server) {
  const result = new Map<string, Set<string>>();
  const managed = new Map(server.resources.filter((r) => r.ownerManagedAccess).map((r) => [r._id, r]));
  if (!managed.size) return result;
  const rows: Share[] = await dir
    .db('uma_permissions')
    .where({ client_id: client.id, requester_id: user.id, granted: true });
  for (const row of rows) {
    const resource = managed.get(row.resource_id);
    if (resource?.owner.id !== row.owner_id) continue;
    const scopes = result.get(row.resource_id) ?? new Set<string>();
    scopes.add(row.scope_id);
    result.set(row.resource_id, scopes);
  }
  return result;
}

export async function submitRequests(
  dir: Directory,
  client: Client,
  user: User,
  server: Server,
  requests: Selection[],
  grants: Grant[],
) {
  const names = new Map(server.scopes.map((s) => [s.id, s.name]));
  const approved = new Map(grants.map((g) => [g.rsid, new Set(g.scopes ?? [])]));
  const missing: Share[] = [];
  for (const { resource, scopes } of requests) {
    if (!resource?.ownerManagedAccess || resource.owner.id === client.id || resource.owner.id === user.id)
      continue;
    const allowed = approved.get(resource._id);
    // The empty key represents a resource with no scopes, never a wildcard.
    for (const scope of scopes.length ? scopes : ['']) {
      if (scope && !resource.scopes.includes(scope)) continue;
      if (allowed && (!scope || allowed.has(names.get(scope)!))) continue;
      missing.push(shareRow(client, resource, scope, user.id, false));
    }
  }
  if (!missing.length) return;
  await withServerLock(dir, client, async (tx, current) => {
    const resources = new Map(current.resources.map((r) => [r._id, r]));
    for (const row of missing) {
      const r = resources.get(row.resource_id);
      if (
        !r?.ownerManagedAccess ||
        r.owner.id !== row.owner_id ||
        !(row.scope_id ? r.scopes.includes(row.scope_id) : !r.scopes.length)
      )
        fail(400, 'Permission ticket is no longer valid', 'invalid_ticket');
      if (!(await tx.table('user').where({ id: row.owner_id }).first('id'))) continue;
      await tx.db('uma_permissions').insert(row).onConflict(shareKey).ignore();
    }
  });
}

export async function permissionTickets(
  dir: Directory,
  client: Client,
  user: User,
  req: FastifyRequest,
  reply: FastifyReply,
  id?: string,
) {
  const service = user.serviceAccountClientId === client.clientId;
  const client_id = client.id;
  const invalid = (): never => fail(400, 'invalid_ticket', 'invalid_request');
  if (req.method === 'GET' && (!id || id === 'count')) {
    const q = params(req.query),
      server = await readServer(dir, client);
    const rows = dir.db('uma_permissions').where({ client_id });
    if (!service) rows.andWhere((b) => b.where({ owner_id: user.id }).orWhere({ requester_id: user.id }));
    if (q.resourceId) rows.where({ resource_id: q.resourceId });
    if (q.scopeId)
      rows.where({
        scope_id:
          server.scopes.find((s) => s.id === q.scopeId)?.id ??
          server.scopes.find((s) => s.name === q.scopeId)?.id ??
          q.scopeId,
      });
    for (const key of ['owner', 'requester']) {
      const value = q[key];
      if (!value) continue;
      const match =
        (await dir.table('user').where({ id: value }).first('id')) ??
        (await dir.byName('user', value.toLowerCase()));
      rows.where({ [key + '_id']: match?.id ?? value });
    }
    if (q.granted !== undefined) rows.where({ granted: q.granted === 'true' });
    if (id === 'count') return Number((await rows.count({ total: 'id' }).first())?.total ?? 0);
    const { start, limit } = pagination(q, 100);
    const list: Share[] = await rows.orderBy('created_at').orderBy('id').offset(start).limit(limit);
    const names = new Map<string, string>();
    if (q.returnNames === 'true') {
      const ids = new Set(list.flatMap((row) => [row.owner_id, row.requester_id]));
      for (const row of await dir
        .table('user')
        .whereIn('id', [...ids])
        .select('id', 'name'))
        names.set(row.id, row.name);
    }
    return list.map((row) => ({
      id: row.id,
      owner: row.owner_id,
      resource: row.resource_id,
      scope: row.scope_id || undefined,
      granted: !!row.granted,
      requester: row.requester_id,
      ...(q.returnNames === 'true'
        ? {
            scopeName: server.scopes.find((s) => s.id === row.scope_id)?.name,
            resourceName: server.resources.find((r) => r._id === row.resource_id)?.name,
            ownerName: names.get(row.owner_id),
            requesterName: names.get(row.requester_id),
          }
        : {}),
    }));
  }
  return withServerLock(dir, client, async (tx, server) => {
    const rows = () => tx.db('uma_permissions').where({ client_id });
    if (req.method === 'POST' && !id) {
      const body = object(req.body);
      if (
        body.id != null ||
        !body.resource ||
        !(body.scope || body.scopeName) ||
        !(body.requester || body.requesterName) ||
        (body.granted !== undefined && typeof body.granted !== 'boolean')
      )
        fail(400, 'Invalid permission', 'invalid_permission');
      const resource = server.resources.find((r) => r._id === body.resource);
      if (!resource) fail(400, 'Unknown resource', 'invalid_resource_id');
      if (!service && user.id !== resource.owner.id) fail(403, 'Owner required', 'not_authorised');
      if (!resource.ownerManagedAccess || resource.owner.id === client.id)
        fail(400, 'User-managed resource required', 'invalid_permission');
      const requester =
        typeof body.requester === 'string'
          ? await tx.table('user').where({ id: body.requester }).first('id')
          : typeof body.requesterName === 'string'
            ? await tx.byName('user', body.requesterName.toLowerCase())
            : undefined;
      if (!requester) fail(400, 'Unknown requester', 'invalid_permission');
      const scope = server.scopes.find((s) => (body.scope ? s.id === body.scope : s.name === body.scopeName));
      if (!scope) fail(400, 'Unknown scope', 'invalid_scope');
      if (!resource.scopes.includes(scope.id))
        fail(400, 'Scope is not assigned to resource', 'invalid_resource_id');
      const row = shareRow(client, resource, scope.id, requester.id, body.granted === true);
      if (
        await rows()
          .where({ resource_id: row.resource_id, scope_id: scope.id, requester_id: row.requester_id })
          .first()
      )
        fail(400, 'Permission exists', 'invalid_permission');
      await tx.db('uma_permissions').insert(row);
      return {
        id: row.id,
        resource: row.resource_id,
        scope: row.scope_id,
        owner: row.owner_id,
        requester: row.requester_id,
        granted: row.granted,
      };
    }
    const deleting = req.method === 'DELETE';
    if (!((deleting && id) || (req.method === 'PUT' && !id))) fail(405, 'Method not allowed');
    const body = deleting ? { id, granted: false } : object(req.body);
    if (typeof body.id !== 'string' || typeof body.granted !== 'boolean') return invalid();
    const row: Share | undefined = await rows().where({ id: body.id }).first();
    if (!row) return invalid();
    if (!service && user.id !== row.owner_id && !(deleting && user.id === row.requester_id))
      fail(403, 'Owner required', 'not_authorised');
    const target = rows().where({ id: row.id });
    if (body.granted) await target.update({ granted: true });
    else await target.del();
    return noContent(reply);
  });
}
