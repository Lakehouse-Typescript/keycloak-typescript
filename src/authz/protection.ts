import { adminStore } from '../admin/admin-v2.js';
import { ownerPolicies } from './owner-policies.js';
import { Resources } from './resources.js';
import { uriResources } from './paths.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { fail, object, page, params, string, strings } from '../http.js';
import type { Tokens } from '../oidc/tokens.js';
import { ticket } from '../sessions/tickets.js';
import { matches, noContent } from '../admin/admin-helpers.js';
import {
  array,
  editServer,
  readServer,
  remove,
  resolve,
  saveResource,
  viewResource,
  type Server,
} from './store.js';
import { permissionTickets } from './sharing.js';
import { readClaims, type PermissionClaims } from './claims.js';
import type { PermissionTicket } from './uma.js';
export async function protection(tokens: Tokens, req: FastifyRequest, reply: FastifyReply, path: string[]) {
  const [kind, id, extra] = path;
  const auth = await tokens.resource(req);
  if (!auth) fail(401, 'Protection token required', 'invalid_token');
  const { client, user, payload } = auth;
  if (adminStore(tokens.dir, client)) fail(403, 'Protected administrative client', 'access_denied');
  if (kind === 'uma-policy' && path.length <= 2) {
    if (!client.authorizationServicesEnabled)
      fail(403, 'Client is not a resource server', 'invalid_clientId');
    const owner = user.serviceAccountClientId === client.clientId ? client.id : user.id;
    return ownerPolicies(tokens.dir, client, owner, req, reply, id);
  }
  const access = payload.resource_access as Record<string, { roles?: string[] }> | undefined;
  if (
    !client.authorizationServicesEnabled ||
    !access?.[client.clientId]?.roles?.includes('uma_protection') ||
    !(await tokens.dir.roles(user.id)).some((r) => r.containerId === client.id && r.name === 'uma_protection')
  )
    fail(403, 'Protection role required', 'access_denied');
  if (kind === 'permission' && id === 'ticket' && path.length <= 3)
    return permissionTickets(tokens.dir, client, user, req, reply, extra);
  if (extra) fail(404, 'Unknown protection endpoint');
  const server = await readServer(tokens.dir, client);
  if (kind === 'permission' && !id && req.method === 'POST') {
    const claims: PermissionClaims = Object.create(null);
    const resources = new Resources(server, client.id);
    const requests = array(req.body)
      .map(object)
      .flatMap((body): PermissionTicket['requests'] => {
        if (body.claims != null) Object.assign(claims, readClaims(body.claims));
        const names = strings(body.resource_scopes ?? []);
        const ids = [
          ...new Set(
            names.map(
              (name) => resources.scopeIds.get(name) ?? fail(400, 'Unknown resource scope', 'invalid_scope'),
            ),
          ),
        ];
        if (body.resource_id == null) {
          if (!ids.length) fail(400, 'Resource id or name not provided.', 'invalid_resource_id');
          return [{ id: null, scopes: ids }];
        }
        const key = string(body.resource_id, 'resource_id');
        const exact = resources.byId.get(key);
        const targets = exact
          ? [exact]
          : server.resources.filter(
              (r) => r.name === key && (r.owner.id === client.id || r.owner.id === user.id),
            );
        if (!targets.length) fail(400, 'Unknown resource', 'invalid_resource_id');
        return targets.map((resource) => {
          const available = resources.scopes(resource);
          if (ids.some((id) => !available.includes(id))) fail(400, 'Unknown resource scope', 'invalid_scope');
          return {
            id: resource._id,
            owner: resource.owner.id,
            managed: resource.ownerManagedAccess,
            scopes: ids.length ? ids : available,
          };
        });
      });
    if (!requests.length) fail(400, 'Permissions required', 'invalid_request');
    const payload: PermissionTicket = { client: client.id, requests };
    if (Object.keys(claims).length) payload.claims = claims;
    reply.code(201);
    return { ticket: await ticket(tokens, 'uma', payload, Math.min(300, tokens.realm.accessTokenLifespan)) };
  }
  if (kind !== 'resource_set') fail(404, 'Unknown protection endpoint');
  const check = (s: Server) => {
    if (!s.allowRemoteResourceManagement) fail(403, 'Remote resource management disabled', 'access_denied');
  };
  check(server);
  const find = (s: Server) => s.resources.find((r) => r._id === id) ?? fail(404, 'Unknown resource');
  if (req.method === 'GET') {
    if (id) {
      const r = find(server),
        scopes = r.scopes.map((id) => ({ name: resolve(server.scopes, id).name }));
      return { ...viewResource(server, r), owner: { id: r.owner.id }, resource_scopes: scopes, scopes };
    }
    const q = params(req.query);
    const matchesUri = q.uri
      ? uriResources(server.resources, client.id, q.uri, q.matchingUri === 'true')
      : server.resources;
    return page(
      matchesUri
        .filter(
          (r) =>
            (!q._id || r._id === q._id) &&
            matches(r.name, q.name, q.exactName === 'true') &&
            (!q.type || r.type === q.type) &&
            (!q.owner || r.owner.id === q.owner || r.owner.name === q.owner) &&
            (!q.scope || r.scopes.some((id) => resolve(server.scopes, id).name === q.scope)),
        )
        .map((r) => (q.deep === 'true' ? viewResource(server, r) : r._id)),
      q,
    );
  }
  return editServer(tokens.dir, client, async (dir, current) => {
    check(current);
    if (req.method === 'POST' && !id) {
      const resource = await saveResource(dir, client, current, object(req.body));
      const result = viewResource(current, resource);
      reply.code(201);
      return { ...result, resource_scopes: result.scopes };
    }
    if (id && req.method === 'PUT') {
      await saveResource(dir, client, current, object(req.body), find(current));
      return noContent(reply);
    }
    if (id && req.method === 'DELETE') {
      remove(current, 'resources', find(current)._id);
      return noContent(reply);
    }
    return fail(405, 'Method not allowed');
  });
}
