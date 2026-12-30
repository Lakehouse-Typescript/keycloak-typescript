import { activeV2, adminStore, authorizationSchema, pruneAdminResources } from '../admin/admin-v2.js';
import { Resources } from './resources.js';
import { uriResources } from './paths.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { matches, noContent } from '../admin/admin-helpers.js';
import { fail, found, object, page, params, string } from '../http.js';
import type { Client, Directory } from '../model.js';
import {
  editServer,
  permission,
  readServer,
  remove,
  resolve,
  saveResource,
  saveScope,
  settings,
  viewResource,
  type Server,
} from './store.js';
import {
  exportSettings,
  importSettings,
  listedPolicy,
  policyTargets,
  policyView,
  providers,
  savePolicy,
} from './policies.js';
import { preview } from './evaluate.js';

export async function authorizationAdmin(
  dir: Directory,
  client: Client,
  req: FastifyRequest,
  reply: FastifyReply,
  path: string[],
  issuer: string,
) {
  const [kind, key, sub, extra] = path;
  const get = req.method === 'GET',
    post = req.method === 'POST',
    put = req.method === 'PUT',
    del = req.method === 'DELETE';
  const q = params(req.query),
    body = () => object(req.body);
  if (extra) fail(404, 'Unknown authorization path');
  const create = (value: unknown) => {
    reply.code(201);
    return value;
  };
  const none = () => noContent(reply);
  const named = (item: { name: string }) => matches(item.name, q.name, q.exact === 'true');
  const handle = async (current: Directory, server: Server) => {
    const managed = adminStore(dir, client);
    if (
      managed &&
      (kind === 'settings' || kind === 'import' || (!get && kind !== 'policy' && kind !== 'permission'))
    )
      fail(400, 'Not supported for this client.', 'invalid_request');
    if (!kind) {
      if (get)
        return {
          ...(managed && activeV2(dir) ? { authorizationSchema } : {}),
          decisionStrategy: server.decisionStrategy,
          allowRemoteResourceManagement: server.allowRemoteResourceManagement,
          policyEnforcementMode: server.policyEnforcementMode,
          id: client.id,
          clientId: client.id,
          name: client.clientId,
          resources: [],
          scopes: [],
          policies: [],
        };
      if (put) {
        settings(server, body());
        return none();
      }
    }
    if (kind === 'settings' && get && !key) return exportSettings(current, server);
    if (kind === 'import' && post && !key) {
      await importSettings(current, client, server, body());
      return none();
    }
    const { resources, scopes, policies } = server;
    if (kind === 'resource' || kind === 'scope') {
      const resource = kind === 'resource';
      if (!key) {
        if (get) {
          if (!resource) return page(scopes.filter(named).sort(byName), q);
          const candidates = q.uri
            ? uriResources(resources, client.id, q.uri, q.matchingUri === 'true')
            : resources;
          return page(
            candidates
              .filter(
                (r) =>
                  (!q._id || r._id === q._id) &&
                  named(r) &&
                  matches(r.type, q.type, q.exact === 'true') &&
                  (!q.owner || r.owner.id === q.owner || r.owner.name === q.owner) &&
                  (!q.scope || r.scopes.some((s) => s === q.scope || resolve(scopes, s).name === q.scope)),
              )
              .sort(byName)
              .map((r) => viewResource(server, r)),
            q,
          );
        }
        if (post)
          return create(
            resource
              ? viewResource(server, await saveResource(current, client, server, body()))
              : saveScope(server, body()),
          );
      }
      if (get && key === 'search' && !sub) {
        const name = string(q.name, 'name');
        if (!resource) return scopes.find((s) => s.name === name) ?? none();
        const match = resources.find((r) => r.name === name && r.owner.id === client.id);
        return match ? viewResource(server, match) : none();
      }
      if (resource) {
        const r = found(
          resources.find((r) => r._id === key),
          'Resource',
        );
        if (!sub) {
          if (get) return viewResource(server, r);
          if (put) {
            await saveResource(current, client, server, body(), r);
            return none();
          }
          if (del) {
            remove(server, 'resources', r._id);
            return none();
          }
        }
        if (get && sub === 'attributes') return r.attributes;
        const catalog = new Resources(server, client.id);
        const available = catalog.scopes(r);
        if (get && sub === 'scopes') return available.map((id) => ({ id, name: resolve(scopes, id).name }));
        if (get && sub === 'permissions')
          return policies
            .filter(
              (p) =>
                permission(p) &&
                catalog.applies(p, r) &&
                (p.resources.length ||
                  p.config.defaultResourceType ||
                  p.scopes.some((id) => available.includes(id))),
            )
            .map((p) => policyView(p));
      } else {
        const scope = found(
          scopes.find((s) => s.id === key),
          'Scope',
        );
        if (!sub) {
          if (get) return scope;
          if (put) {
            saveScope(server, body(), scope);
            return none();
          }
          if (del) {
            remove(server, 'scopes', scope.id);
            return none();
          }
        }
        if (get && sub === 'resources')
          return resources.filter((r) => r.scopes.includes(scope.id)).map(({ _id, name }) => ({ _id, name }));
        if (get && sub === 'permissions')
          return policies
            .filter((p) => permission(p) && p.scopes.includes(scope.id))
            .map((p) => policyView(p));
      }
    }
    if (kind === 'permission' || kind === 'policy') {
      const only = kind === 'permission';
      const type = providers.some((p) => p.type === key) ? key : undefined;
      if (get && key === 'providers' && !sub) return providers;
      if (post && key === 'evaluate' && !sub) return preview(current, server, client, body(), issuer);
      if (get && key === 'search' && !sub) {
        const name = string(q.name, 'name'),
          match = policies.find((p) => p.name === name);
        return match ? policyView(match, only) : none();
      }
      if (!key || (type && !sub)) {
        if (get) {
          const targets = policyTargets(server, q);
          if (!targets) return none();
          const { resourceId, scopeId } = targets;
          const visible = policies.filter(
            (p) =>
              named(p) &&
              (!q.policyId || p.id === q.policyId) &&
              (!only || permission(p)) &&
              (!type || type === p.type) &&
              (!q.type || p.type === q.type) &&
              (only || !q.permission || String(permission(p)) === q.permission) &&
              (!q.resourceType || p.config.defaultResourceType === q.resourceType) &&
              (!resourceId || p.resources.includes(resourceId)) &&
              (!scopeId || p.scopes.includes(scopeId)) &&
              (!q.policy || p.policies.includes(q.policy)),
          );
          return page(visible.sort(byName), q).map((p) =>
            listedPolicy(server, p, only || !!type, q.fields === '*'),
          );
        }
        if (post) {
          const policy = await savePolicy(current, client, server, body(), type);
          if (only && !permission(policy)) fail(400, 'Expected a permission');
          const result = policyView(policy, !!type, !!type || only);
          if (!type && only) result.config = body().config ?? {};
          return create(result);
        }
      }
      const policy = found(
        policies.find(
          (p) => p.id === (type ? sub : key) && (!type || p.type === type) && (!only || permission(p)),
        ),
        'Policy',
      );
      if (!type && sub) {
        if (get && sub === 'associatedPolicies')
          return policy.policies.map((id) => policyView(resolve(policies, id)));
        if (get && sub === 'dependentPolicies')
          return policies.filter((p) => p.policies.includes(policy.id)).map((p) => policyView(p));
        if (get && sub === 'resources')
          return policy.resources.map((id) => {
            const { _id, name, displayName } = resolve(resources, id);
            return { _id, name, displayName };
          });
        if (get && sub === 'scopes')
          return policy.scopes.map((id) => ({ id, name: resolve(scopes, id).name }));
      } else {
        if (get) return policyView(policy, only || !!type);
        if (put) {
          await savePolicy(current, client, server, body(), type, policy);
          reply.code(201);
          return null;
        }
        if (del) {
          remove(server, 'policies', policy.id);
          return none();
        }
      }
    }
    return fail(404, 'Unknown authorization endpoint');
  };
  if (get || key === 'evaluate') return handle(dir, await readServer(dir, client));
  return editServer(dir, client, async (tx, server) => {
    const result = await handle(tx, server);
    if (adminStore(dir, client)) pruneAdminResources(server);
    return result;
  });
}
function byName(a: { name: string }, b: { name: string }) {
  return a.name.localeCompare(b.name);
}
