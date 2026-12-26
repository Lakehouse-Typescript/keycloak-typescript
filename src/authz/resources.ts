import type { Resource, Server, Policy } from './store.js';

// Inheritance is resolved from the current resource server snapshot. Only a
// server-owned resource can define the scopes and permissions of a type.
export class Resources {
  readonly byId: Map<string, Resource>;
  readonly scopeNames: Map<string, string>;
  readonly scopeIds: Map<string, string>;
  private readonly types = new Map<string, { ids: Set<string>; scopes: Set<string> }>();
  constructor(
    readonly server: Server,
    readonly client: string,
  ) {
    this.byId = new Map(server.resources.map((r) => [r._id, r]));
    this.scopeNames = new Map(server.scopes.map((s) => [s.id, s.name]));
    this.scopeIds = new Map(server.scopes.map((s) => [s.name, s.id]));
    for (const r of server.resources) {
      if (!r.type || r.owner.id !== client) continue;
      const type = this.types.get(r.type) ?? { ids: new Set<string>(), scopes: new Set<string>() };
      type.ids.add(r._id);
      for (const scope of r.scopes) type.scopes.add(scope);
      this.types.set(r.type, type);
    }
  }
  private template(resource: Resource) {
    return resource.type && resource.owner.id !== this.client ? this.types.get(resource.type) : undefined;
  }
  scopes(resource: Resource) {
    const base = this.template(resource);
    return base ? [...new Set([...resource.scopes, ...base.scopes])] : resource.scopes;
  }
  applies(policy: Policy, resource?: Resource) {
    if (policy.config.defaultResourceType && policy.config.defaultResourceType !== resource?.type)
      return false;
    if (!policy.resources.length) return !!resource || policy.type === 'scope';
    if (!resource) return false;
    const base = this.template(resource);
    return policy.resources.some((id) => id === resource._id || base?.ids.has(id));
  }
}
