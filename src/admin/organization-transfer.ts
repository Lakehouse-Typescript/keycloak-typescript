import { fail, found, object, string, strings } from '../http.js';
import type { Directory, Data, Types } from '../model.js';
import { groupRepresentation, saveOrganizationGroup } from './organization-groups.js';
import { organizationModel, saveOrganization, type Organization } from './organizations.js';
import { providerByAlias } from '../providers/providers.js';
import type { ManagementImport } from './admin-permissions.js';

function entries(value: unknown) {
  if (value == null) return [];
  if (!Array.isArray(value)) fail(400, 'Expected organization records');
  return value.map(object);
}
function membership(type: unknown) {
  if (type == null || type === 'UNMANAGED') return 'UNMANAGED';
  if (type === 'MANAGED') return type;
  return fail(400, 'Invalid membership type');
}
export async function restoreOrganizations(
  dir: Directory,
  raw: unknown,
  bindings: ManagementImport,
  mapRoles: (dir: Directory, id: string, realm: unknown, clients: unknown) => Promise<boolean>,
) {
  for (const data of entries(raw)) {
    const org = organizationModel(data);
    await saveOrganization(dir, org);
    bindings.bindId(data.id, org.id);
    const groups = new Map<string, string>();
    async function add(group: Data, parent?: Types['organizationGroup'], depth = 0) {
      if (depth > 128) fail(400, 'Organization group hierarchy is too deep');
      const saved = await saveOrganizationGroup(dir, org.id, group, parent);
      if (group.id != null) {
        const id = string(group.id, 'organization group ID');
        if (groups.has(id)) fail(400, 'Duplicate organization group ID');
        groups.set(id, saved.id);
      }
      await mapRoles(dir, saved.id, group.realmRoles, group.clientRoles);
      for (const child of entries(group.subGroups)) await add(child, saved, depth + 1);
    }
    for (const group of entries(data.groups)) await add(group);
    for (const record of entries(data.members)) {
      const user = found(
        await dir.byName('user', string(record.username, 'member name').toLowerCase()),
        'Organization member',
      );
      const link = { organization_id: org.id, user_id: user.id };
      await dir
        .db('organization_members')
        .insert({ ...link, membership_type: membership(record.membershipType) });
      for (const id of strings(record.groups ?? [])) {
        const group_id = groups.get(id) ?? fail(400, 'Unknown organization group');
        await dir.db('organization_group_members').insert({ ...link, group_id });
      }
    }
    for (const provider of entries(data.identityProviders)) {
      const p = found(
        await providerByAlias(dir, string(provider.alias, 'provider alias')),
        'Organization provider',
      );
      const link = entries(provider.organizationLinks)[0];
      if (link?.organizationId != null && data.id !== link.organizationId)
        fail(400, 'Mismatched organization link');
      const auto_membership = link?.autoMembership ?? true;
      const managed = membership(link?.membershipType) === 'MANAGED';
      if (typeof auto_membership !== 'boolean' || (managed && !auto_membership))
        fail(400, 'Invalid automatic membership');
      await dir.db('organization_providers').insert({
        organization_id: org.id,
        provider_id: p.internalId,
        auto_membership,
        managed_provider: managed ? p.internalId : null,
      });
    }
  }
}

export async function exportOrganizations(dir: Directory, includeMembers: boolean) {
  const result = [];
  for (const row of await dir
    .db('organizations')
    .where({ realm: dir.realm.id })
    .orderBy('name')
    .select('data')) {
    const org: Organization = JSON.parse(row.data);
    async function tree(parent: string): Promise<Data[]> {
      const result = [];
      for (const group of await dir.list('organizationGroup', parent)) {
        result.push({ ...(await groupRepresentation(dir, group, false)), subGroups: await tree(group.id) });
      }
      return result;
    }
    const identityProviders = (
      await dir
        .db('organization_providers as l')
        .join('identity_providers as p', 'p.id', 'l.provider_id')
        .where({ 'l.organization_id': org.id, 'p.realm': dir.realm.id })
        .orderBy('p.alias')
        .select('p.alias', 'l.auto_membership', 'l.managed_provider')
    ).map((l) => ({
      alias: l.alias,
      organizationLinks: [
        {
          organizationId: org.id,
          autoMembership: !!l.auto_membership,
          membershipType: l.managed_provider ? 'MANAGED' : 'UNMANAGED',
        },
      ],
    }));
    const members = [];
    if (includeMembers) {
      const groups = new Map<string, string[]>();
      for (const item of await dir.db('organization_group_members').where({ organization_id: org.id })) {
        const ids = groups.get(item.user_id) ?? [];
        ids.push(item.group_id);
        groups.set(item.user_id, ids);
      }
      for (const m of await dir
        .db('organization_members as m')
        .join('entities as u', 'u.id', 'm.user_id')
        .where({ 'm.organization_id': org.id, 'u.realm': dir.realm.id })
        .orderBy('u.name')
        .select('u.name', 'm.user_id', 'm.membership_type')) {
        members.push({
          username: m.name,
          membershipType: m.membership_type,
          groups: groups.get(m.user_id) ?? [],
        });
      }
    }
    result.push({ ...org, identityProviders, groups: await tree(org.id), members });
  }
  return result;
}
