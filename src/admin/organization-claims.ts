import { domainToASCII } from 'node:url';
import { fail } from '../http.js';
import type { Directory, User, Data, Role } from '../model.js';
import type { Mapper } from '../claims/scopes.js';
import { memberOrganizations, type Organization } from './organizations.js';
import { memberGroups } from './organization-groups.js';

export function matchingDomain(org: Organization, email?: string) {
  const value = email?.split('@')[1];
  if (!value) return;
  const domain = domainToASCII(value).toLowerCase();
  return org.domains
    .filter(
      ({ name }) =>
        name === domain ||
        (name.startsWith('*.') && (domain === name.slice(2) || domain.endsWith(name.slice(1)))),
    )
    .sort(
      (a, b) =>
        b.name.replace(/^\*\./, '').length - a.name.replace(/^\*\./, '').length ||
        a.name.length - b.name.length,
    )[0];
}
export function isOrganizationScope(name: string) {
  return name === 'organization' || name.startsWith('organization:');
}
export async function checkOrganizationScopes(dir: Directory, names: string[]) {
  const scopes = names.filter(isOrganizationScope);
  if (!scopes.length) return;
  const aliases = scopes.map((s) => s.slice('organization:'.length));
  if (
    !dir.realm.organizationsEnabled ||
    scopes.includes('organization:') ||
    (scopes.length > 1 && (aliases.includes('') || aliases.includes('*')))
  )
    fail(400, 'Invalid organization scopes', 'invalid_scope');
  if (aliases[0] === '' || aliases[0] === '*') return;
  const rows = await dir
    .db('organizations')
    .where({ realm: dir.realm.id })
    .whereIn('alias', aliases)
    .select('data');
  const enabled = new Set(
    rows
      .map((r) => JSON.parse(r.data) as Organization)
      .filter((o) => o.enabled)
      .map((o) => o.alias),
  );
  if (aliases.some((a) => !enabled.has(a))) fail(400, 'Invalid organization scopes', 'invalid_scope');
}

export async function resolveOrganizations(
  dir: Directory,
  user: User,
  names: string[],
  selected: string | null,
) {
  if (!dir.realm.organizationsEnabled || !names.some(isOrganizationScope)) return [];
  const all = (await memberOrganizations(dir, user.id)).filter((o) => o.enabled);
  if (names.includes('organization:*')) return all;
  if (names.includes('organization') && selected) return all.filter((o) => o.id === selected);
  if (names.includes('organization')) return all.length === 1 ? all : [];
  return all.filter((o) => names.includes('organization:' + o.alias));
}
export async function organizationGroups(
  dir: Directory,
  user: User,
  org: Organization,
  includeRoles: boolean,
) {
  const groups = await memberGroups(dir, org.id, user.id);
  const data: {
    groups: string[];
    realm_access?: { roles: string[] };
    resource_access?: Record<string, { roles: string[] }>;
  } = { groups: groups.map((g) => g.path) };
  if (!includeRoles) return data;
  const roles = new Map<string, Role>();
  for (const group of groups) for (const role of await dir.roles(group.id)) roles.set(role.id, role);
  const realm: string[] = [],
    clients: Record<string, { roles: string[] }> = Object.create(null);
  for (const role of roles.values()) {
    if (role.clientRole) {
      const c = await dir.get('client', role.containerId);
      (clients[c.clientId] ??= { roles: [] }).roles.push(role.name);
    } else realm.push(role.name);
  }
  if (realm.length) data.realm_access = { roles: realm };
  if (Object.keys(clients).length) data.resource_access = clients;
  return data;
}
export async function organizationClaim(
  dir: Directory,
  user: User,
  orgs: Organization[],
  config: Mapper['config'],
  groupMapper?: Mapper,
) {
  if (!orgs.length) return;
  if (!groupMapper && config.multivalued !== 'true') return orgs[0]?.alias;
  if (
    !groupMapper &&
    config['jsonType.label'] === 'String' &&
    config.addOrganizationAttributes !== 'true' &&
    config.addOrganizationId !== 'true'
  )
    return orgs.map((o) => o.alias);
  const claims: Record<string, Data> = Object.create(null);
  for (const org of orgs) {
    const data: Data = config.addOrganizationAttributes === 'true' ? { ...org.attributes } : {};
    if (config.addOrganizationId === 'true') data.id = org.id;
    if (config.addOrganizationDomain === 'true') data.domain = matchingDomain(org, user.email)?.name ?? null;
    if (groupMapper)
      Object.assign(
        data,
        await organizationGroups(dir, user, org, groupMapper.config.addGroupRoleMappings === 'true'),
      );
    claims[org.alias] = data;
  }
  return claims;
}
