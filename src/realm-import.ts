import { assignAdminScope, adminScope } from './admin-client.js';
import { providers, restoreLdap, storageType, unsynced } from './ldap-config.js';
import { authentication, updateOverrides } from './flows.js';
import { detachPermissions, ManagementImport } from './admin-permissions.js';
import { restorePolicies, registrationPolicyType } from './registration-policy.js';
import { setMappings } from './admin-helpers.js';
import { editServer } from './authz/store.js';
import { importSettings } from './authz/policies.js';
import { addIdentity } from './federation.js';
import { fail, object, string, strings } from './http.js';
import { localeName } from './localization.js';
import { pick, type Client, type Data, type Directory, type Group, type Role, type User } from './model.js';
import { providerByAlias, saveProvider, saveProviderMapper } from './providers.js';
import { changeScope, createScope, stringMap } from './scopes.js';
import { parseProfile, profileInput } from './user-profile.js';
import { profileProvider, findGroup } from './realm-export.js';
export async function writeUser(dir: Directory, body: Data, existing?: User) {
  const replace = existing && body.attributes != null;
  const readOnly =
    replace &&
    existing.federationLink &&
    (await providers(dir)).some((p) => p.id === existing.federationLink && !unsynced(p));
  const data = profileInput(
    dir.realm,
    'admin',
    body,
    existing,
    '',
    readOnly ? 'replace-attributes' : replace ? 'replace' : 'patch',
  );
  return dir.user(
    { ...pick(body, 'enabled', 'emailVerified', 'requiredActions', 'credentials'), ...data },
    existing,
  );
}
export async function removeGroup(dir: Directory, id: string) {
  for (const child of await dir.list('group', id)) await removeGroup(dir, child.id);
  await detachPermissions(dir, [{ kind: 'group', id }]);
  await dir.table('group').where({ id }).del();
}
export async function removeClient(dir: Directory, client: Client) {
  if (client.serviceAccountsEnabled) await dir.deleteService(client);
  const roles = await dir.table('role').where({ container: client.id }).select('id');
  await detachPermissions(dir, [
    { kind: 'client', id: client.id },
    ...roles.map((r) => ({ kind: 'role' as const, id: r.id })),
  ]);
  await dir.table('role').where({ container: client.id }).del();
  await dir.table('client').where({ id: client.id }).del();
}

function records(raw: unknown): Data[] {
  if (raw == null) return [];
  if (!Array.isArray(raw)) fail(400, 'Expected an array of resources');
  return raw.map(object);
}
const internalClients = new Set([
  'account',
  'account-console',
  'admin-cli',
  'broker',
  'realm-management',
  'security-admin-console',
]);
type Resource = 'IDP' | 'IDP_MAPPER' | 'CLIENT' | 'GROUP' | 'USER' | 'REALM_ROLE' | 'CLIENT_ROLE';
interface Result {
  action: 'ADDED' | 'OVERWRITTEN' | 'SKIPPED';
  resourceType: Resource;
  resourceName: string;
  id: string;
}

function reporter(policy: unknown) {
  if (policy !== 'SKIP' && policy !== 'FAIL' && policy !== 'OVERWRITE') fail(400, 'Unknown import policy');
  const results: Result[] = [];
  const seen = new Set<string>();
  function plan(resourceType: Resource, resourceName: string, id?: string, container = '') {
    const key = JSON.stringify([resourceType, container, resourceName]);
    if (seen.has(key)) fail(409, 'Duplicate resource in import: ' + resourceName);
    seen.add(key);
    const item = { resourceType, resourceName };
    if (id) {
      if (policy === 'FAIL') fail(409, resourceType + ' ' + resourceName + ' already exists');
      if (policy === 'SKIP') {
        results.push({ ...item, id, action: 'SKIPPED' });
        return;
      }
    }
    return (saved: string) => {
      results.push({ ...item, id: saved, action: id ? 'OVERWRITTEN' : 'ADDED' });
      // Java reports both the removal/replacement and the creation of each overwritten role.
      if (id && (resourceType === 'REALM_ROLE' || resourceType === 'CLIENT_ROLE'))
        results.push({ ...item, id: saved, action: 'ADDED' });
    };
  }
  const finish = () => ({
    added: results.filter((r) => r.action === 'ADDED').length,
    skipped: results.filter((r) => r.action === 'SKIPPED').length,
    overwritten: results.filter((r) => r.action === 'OVERWRITTEN').length,
    results,
  });
  return { plan, finish };
}
async function clientFor(dir: Directory, name: string) {
  return (
    (await dir.byName('client', name)) ??
    fail(412, 'Can not import client roles for nonexistent client named ' + name)
  );
}
async function mapRoles(dir: Directory, source: string, realm: unknown, clients: unknown, composite = false) {
  const roles: Role[] = [];
  async function include(names: unknown, client?: Client) {
    for (const name of strings(names ?? [])) {
      const found = await dir.byName('role', name, client?.id);
      if (!found && composite) fail(400, 'Unknown composite role: ' + name);
      roles.push(found ?? (await dir.role({ name }, client)));
    }
  }
  await include(realm);
  for (const [name, names] of Object.entries(object(clients ?? {})))
    await include(names, await clientFor(dir, name));
  if (composite) await setMappings(dir, source, roles, false);
  else for (const role of roles) await dir.link(source, role.id);
  return roles.length > 0;
}

async function saveGroup(
  dir: Directory,
  body: Data,
  bindings: ManagementImport,
  parent?: Group,
  depth = 0,
): Promise<Group> {
  if (depth > 128) fail(400, 'Group hierarchy is too deep');
  const group = await dir.group(body, parent);
  bindings.add('group', body.id, group.id);
  if (body.path != null && body.path !== group.path) fail(400, 'Group path does not match hierarchy');
  await mapRoles(dir, group.id, body.realmRoles, body.clientRoles);
  for (const child of records(body.subGroups)) await saveGroup(dir, child, bindings, group, depth + 1);
  return group;
}
async function configureRealm(dir: Directory, body: Data) {
  await restoreLdap(dir, object(body.components ?? {})[storageType]);
  await restorePolicies(dir, object(body.components ?? {})[registrationPolicyType]);
  const profile = records(object(body.components ?? {})[profileProvider]).find(
    (p) => p.providerId === 'declarative-user-profile',
  );
  if (profile) {
    const raw = strings(object(profile.config)['kc.user.profile.config'])[0];
    if (!raw) fail(400, 'Missing profile configuration');
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      fail(400, 'Invalid profile configuration');
    }
    dir.realm.profile = parseProfile(parsed);
    await dir
      .db('realms')
      .where({ id: dir.realm.id })
      .update({ user_profile: JSON.stringify(dir.realm.profile) });
  }
  for (const [locale, messages] of Object.entries(object(body.localizationTexts ?? {}))) {
    for (const [key, value] of Object.entries(stringMap(messages))) {
      if (value.includes('\0')) fail(400, 'Invalid message');
      await dir.db('realm_messages').insert({
        realm: dir.realm.id,
        locale: localeName(locale),
        message_key: string(key, 'message key'),
        value,
      });
    }
  }
  for (const scope of records(body.clientScopes)) {
    const existing = await dir.byName('scope', string(scope.name, 'scope name'));
    if (existing) await changeScope(dir, existing, scope);
    else await createScope(dir, scope);
  }
  const assignments = [
    ['defaultDefaultClientScopes', 'default'],
    ['defaultOptionalClientScopes', 'optional'],
  ] as const;
  for (const [key, assignment] of assignments)
    if (body[key] != null)
      await dir
        .db('realm_assignments')
        .where({ assignment })
        .whereIn('target', dir.table('scope').select('id'))
        .del();
  for (const [key, assignment] of assignments) {
    for (const name of strings(body[key] ?? [])) {
      const scope = (await dir.byName('scope', name)) ?? fail(400, 'Unknown client scope: ' + name);
      await dir.db('realm_assignments').insert({ target: scope.id, assignment }).onConflict('target').merge();
    }
  }
}
async function scopeLinks(dir: Directory, raw: unknown, container?: Client) {
  for (const mapping of records(raw)) {
    const subject =
      mapping.clientScope != null
        ? await dir.byName('scope', string(mapping.clientScope, 'client scope'))
        : await dir.byName('client', string(mapping.client, 'client'));
    if (!subject) fail(400, 'Unknown scope mapping target');
    for (const name of strings(mapping.roles ?? [])) {
      const role = (await dir.byName('role', name, container?.id)) ?? fail(400, 'Unknown role: ' + name);
      await dir.link(subject.id, role.id);
    }
  }
}

export async function importResources(dir: Directory, body: Data, partial = false, fineGrained = false) {
  const bindings = new ManagementImport();
  let management: { client: Client; data: Data } | undefined;
  const { plan, finish } = reporter(partial ? (body.ifResourceExists ?? 'FAIL') : 'FAIL');
  if (!partial) await configureRealm(dir, body);
  // Save the previous identities before a parent replacement cascades to its children.
  const mappers = [];
  for (const data of records(body.identityProviderMappers)) {
    const alias = string(data.identityProviderAlias, 'provider alias'),
      name = string(data.name, 'mapper name');
    const p = await providerByAlias(dir, alias);
    const existing =
      p && (await dir.db('identity_provider_mappers').where({ provider_id: p.internalId, name }).first());
    const report = plan('IDP_MAPPER', name, existing?.id, alias);
    if (report) mappers.push({ data, alias, existing, report });
  }
  for (const data of records(body.identityProviders)) {
    const alias = string(data.alias, 'alias');
    const existing = await providerByAlias(dir, alias);
    const report = plan('IDP', alias, existing?.internalId);
    if (!report) continue;
    if (existing) {
      await detachPermissions(dir, [{ kind: 'idp', id: existing.internalId }]);
      await dir.db('identity_providers').where({ realm: dir.realm.id, id: existing.internalId }).del();
    }
    const config = Object.fromEntries(
      Object.entries(object(data.config ?? {})).filter(([, v]) => v !== '**********'),
    );
    const saved = await saveProvider(dir, { ...data, config });
    bindings.add('idp', data.internalId, saved.internalId);
    report(saved.internalId);
  }
  for (const { data, alias, existing, report } of mappers) {
    const p =
      (await providerByAlias(dir, alias, false, true)) ?? fail(400, 'Unknown identity provider: ' + alias);
    const priorId = existing?.provider_id === p.internalId ? existing.id : undefined;
    report(await saveProviderMapper(dir, p, data, priorId));
  }

  const roles = object(body.roles ?? {});
  const oldClients = new Map((await dir.list('client')).map((c) => [c.clientId, c]));
  const oldRoles = new Map<string, Map<string, Role>>();
  for (const role of await dir.list('role')) {
    let names = oldRoles.get(role.containerId);
    if (!names) oldRoles.set(role.containerId, (names = new Map()));
    names.set(role.name, role);
  }
  // Full exports refer to source flow IDs. Resolve aliases after the new realm
  // has seeded its built-ins and restored the custom flow tree.
  const flowIds = new Map<string, string>();
  if (!partial && body.authenticationFlows != null) {
    const state = await authentication(dir.db, dir.realm.id);
    const byAlias = new Map(state.flows.map((f) => [f.alias, f.id]));
    for (const flow of records(body.authenticationFlows)) {
      if (typeof flow.id !== 'string' || !flow.id || typeof flow.alias !== 'string') continue;
      const id = byAlias.get(flow.alias);
      if (!id) continue;
      if (flowIds.has(flow.id)) fail(400, 'Duplicate source authentication flow ID');
      flowIds.set(flow.id, id);
    }
  }
  const clients = [];
  for (const data of records(body.clients)) {
    if (flowIds.size && data.authenticationFlowBindingOverrides != null) {
      const raw = updateOverrides(undefined, data.authenticationFlowBindingOverrides);
      data.authenticationFlowBindingOverrides = Object.fromEntries(
        Object.entries(raw).map(([key, id]) => [key, flowIds.get(id) ?? id]),
      );
    }
    const name = string(data.clientId, 'clientId');
    const existing = oldClients.get(name);
    if (internalClients.has(name) || (partial && name.endsWith('-realm'))) {
      if (partial) continue;
      if (existing) {
        const managed =
          name === 'realm-management' &&
          (data.authorizationServicesEnabled === true || data.authorizationSettings != null);
        if (managed && !fineGrained)
          fail(400, 'Enable admin-fine-grained-authz:v1 to import management permissions');
        const saved = await dir.client(
          { ...data, secret: undefined, ...(managed ? { authorizationServicesEnabled: false } : {}) },
          existing,
        );
        if (
          (name === 'admin-cli' || name === 'security-admin-console') &&
          !records(body.clientScopes).some((s) => s.name === adminScope)
        ) {
          assignAdminScope(saved);
          await dir.update('client', saved, saved.clientId);
        }
        bindings.add('client', data.id, saved.id);
        if (managed) management = { client: saved, data: object(data.authorizationSettings ?? {}) };
        continue;
      }
    }
    const report = plan('CLIENT', name, existing?.id);
    if (!report) continue;
    if (existing) await removeClient(dir, existing);
    if (data.secret === '**********') delete data.secret;
    const client = await dir.client(data, undefined, { source: 'ByAuthenticatedUser' });
    bindings.add('client', data.id, client.id);
    report(client.id);
    clients.push({ client, settings: data.authorizationSettings });
  }
  const pending: { role: Role; composites: Data }[] = [];
  async function defineRoles(raw: unknown, client?: Client) {
    const previous = client ? oldClients.get(client.clientId)?.id : dir.realm.id;
    for (const data of records(raw)) {
      const name = string(data.name, 'role name');
      const existing = previous ? oldRoles.get(previous)?.get(name) : undefined;
      // Authorization setup grants this role to the service account when the client is created.
      const automatic =
        client?.authorizationServicesEnabled && name === 'uma_protection'
          ? await dir.byName('role', name, client.id)
          : undefined;
      const seeded = automatic ?? (partial ? undefined : existing);
      const report = plan(
        client ? 'CLIENT_ROLE' : 'REALM_ROLE',
        client ? client.clientId + '-->' + name : name,
        partial && existing ? (client?.id ?? existing.id) : undefined,
      );
      if (!report) continue;
      if (existing && !seeded) {
        if (existing.id === dir.realm.defaultRole?.id) fail(400, 'Default role is managed by the realm');
        await detachPermissions(dir, [{ kind: 'role', id: existing.id }]);
        await dir.table('role').where({ id: existing.id }).del();
      }
      const role = await dir.role(data, client, seeded);
      bindings.add('role', data.id, role.id);
      report(client?.id ?? role.id);
      if (data.composites) pending.push({ role, composites: object(data.composites) });
    }
  }
  await defineRoles(roles.realm);
  for (const [name, items] of Object.entries(object(roles.client ?? {})))
    await defineRoles(items, await clientFor(dir, name));
  for (const { role, composites } of pending) {
    await dir.db('links').where({ source: role.id }).del();
    role.composite = await mapRoles(dir, role.id, composites.realm, composites.client, true);
    await dir.update('role', role, role.name);
  }
  for (const data of records(body.groups)) {
    const name = string(data.name, 'group name');
    const existing = await dir.byName('group', name);
    const report = plan('GROUP', name, existing?.id);
    if (!report) continue;
    if (existing) await removeGroup(dir, existing.id);
    report((await saveGroup(dir, data, bindings)).id);
  }
  if (!partial) {
    for (const path of strings(body.defaultGroups ?? [])) {
      const group = await findGroup(dir, path);
      await dir
        .db('realm_assignments')
        .insert({ assignment: 'group', target: group.id })
        .onConflict('target')
        .ignore();
    }
    await scopeLinks(dir, body.scopeMappings);
    for (const [client, links] of Object.entries(object(body.clientScopeMappings ?? {})))
      await scopeLinks(dir, links, await clientFor(dir, client));
  }
  for (const data of records(body.users)) {
    const username = string(
      dir.realm.registrationEmailAsUsername ? data.email : data.username,
      'username',
    ).toLowerCase();
    const existing = await dir.byName('user', username);
    const report = plan('USER', username, existing?.id);
    if (!report) continue;
    if (existing?.serviceAccountClientId) fail(400, 'Service accounts are managed by the client');
    if (existing) await dir.deleteUsers([existing.id]);
    const user = await writeUser(dir, data);
    report(user.id);
    for (const identity of records(data.federatedIdentities))
      await addIdentity(dir, user, string(identity.identityProvider, 'provider'), identity);
    await mapRoles(dir, user.id, data.realmRoles, data.clientRoles);
    for (const path of strings(data.groups ?? [])) await dir.link(user.id, (await findGroup(dir, path)).id);
  }
  for (const { client, settings } of clients)
    if (settings) await editServer(dir, client, (d, s) => importSettings(d, client, s, object(settings)));
  if (management) await bindings.restore(dir, management.client, management.data);
  return finish();
}
