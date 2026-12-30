import type { Directory } from '../model.js';
import type { Mapper } from '../claims/scopes.js';

function splitRole(name: string) {
  const dot = name.lastIndexOf('.');
  return { client: dot < 0 ? undefined : name.slice(0, dot), role: name.slice(dot + 1) };
}

// Transform the grant's scoped copy. Directory assignments and offline eligibility stay unchanged.
export async function transformRoles(
  dir: Directory,
  mappers: Mapper[],
  realm: string[],
  clients: Map<string, string[]>,
) {
  const renames = mappers.filter((m) => m.protocolMapper === 'oidc-role-name-mapper');
  const additions = mappers.filter((m) => m.protocolMapper === 'oidc-hardcoded-role-mapper');
  if (!renames.length && !additions.length) return;
  const destinations = new Set<string>();
  function add(name: string) {
    const { client, role } = splitRole(name);
    if (!role || client === '') return;
    let roles = realm;
    if (client !== undefined) {
      roles = clients.get(client) ?? [];
      if (!clients.has(client)) destinations.add(client);
      clients.set(client, roles);
    }
    if (!roles.includes(role)) roles.push(role);
  }
  for (const { config } of renames) {
    const name = config.role,
      target = config['new.role.name'];
    if (!name || !target) continue;
    const { client, role } = splitRole(name);
    const roles = client === undefined ? realm : clients.get(client);
    if (!roles?.includes(role)) continue;
    roles.splice(roles.indexOf(role), 1);
    if (client !== undefined && !roles.length) clients.delete(client);
    add(target);
  }
  for (const { config } of additions) if (config.role) add(config.role);
  if (destinations.size) {
    const known = new Set(
      await dir
        .table('client')
        .whereIn('name', [...destinations])
        .pluck('name'),
    );
    for (const name of destinations) if (!known.has(name)) clients.delete(name);
  }
}
