import { workflowProvider, workflowComponent } from '../workflows/transfer.js';
import { exportLdap } from '../ldap/ldap-config.js';
import { definitions, model } from '../workflows/state.js';
import { registrationPolicies, registrationPolicyType } from '../authentication/registration-policy.js';
import { exportSettings } from '../authz/policies.js';
import { readServer } from '../authz/store.js';
import { authentication, allFlows } from '../browser/flows.js';
import { fail, found } from '../http.js';
import { publicRealm, type Client, type Group, type Role, type Data, type Directory } from '../model.js';
import { type Provider } from '../providers/providers.js';
import { ordered, providerType } from './realm-keys.js';

export const profileProvider = 'org.keycloak.userprofile.UserProfileProvider';

export async function findGroup(dir: Directory, path: string) {
  let group: Group | undefined;
  const parts = path.replace(/^\/|\/$/g, '').split('/');
  for (const name of parts) {
    if (!name) fail(404, 'Group path does not exist');
    group = found(await dir.byName('group', name, group?.id), 'Group');
  }
  return found(group, 'Group');
}

export function byContainer(roles: Role[], names: Map<string, string>) {
  const realm: string[] = [],
    client: Record<string, string[]> = Object.create(null);
  for (const role of roles) {
    if (!role.clientRole) realm.push(role.name);
    else (client[found(names.get(role.containerId), 'Client')] ??= []).push(role.name);
  }
  return { realm, client };
}

function masked(data: Record<string, string>, offline: boolean) {
  if (offline) return { ...data };
  return Object.fromEntries(
    Object.entries(data).map(([key, value]) => [
      key,
      /private[._-]?key|(?:^|[._-])credential$|password|secret|api[._-]?key|(?:^|[._-])(?:access|refresh)[._-]?token$/i.test(
        key,
      ) || /-----BEGIN [^-]*PRIVATE KEY-----/.test(value)
        ? '**********'
        : value,
    ]),
  );
}
async function clientData(dir: Directory, c: Client, offline: boolean) {
  const client = {
    ...c,
    attributes: masked(c.attributes, offline),
    protocolMappers: c.protocolMappers.map((m) => ({ ...m, config: masked(m.config, offline) })),
  };
  // The allowed authentication method is part of the client's contract across realms.
  const method = 'client.secret.authentication.allowed.method';
  if (['client_secret_basic', 'client_secret_post'].includes(c.attributes[method] ?? ''))
    client.attributes[method] = c.attributes[method]!;
  const secret =
    c.protocol === 'openid-connect' &&
    !c.publicClient &&
    !c.bearerOnly &&
    c.clientAuthenticatorType !== 'federated-jwt'
      ? offline
        ? ((await dir.secret(c)) ?? undefined)
        : '**********'
      : undefined;
  const authorizationSettings = c.authorizationServicesEnabled
    ? await exportSettings(dir, await readServer(dir, c))
    : undefined;
  return { ...client, secret, authorizationSettings };
}
async function providerData(dir: Directory, offline: boolean) {
  const providers: Provider[] = (
    await dir.db('identity_providers').where({ realm: dir.realm.id }).orderBy('alias').select('data')
  ).map((r) => JSON.parse(r.data));
  const mappers = await dir
    .db('identity_provider_mappers')
    .whereIn('provider_id', dir.db('identity_providers').where({ realm: dir.realm.id }).select('id'))
    .orderBy('name')
    .select('data');
  return {
    identityProviders: providers.map((p) => ({ ...p, config: masked(p.config, offline) })),
    identityProviderMappers: mappers.map((row) => {
      const m = JSON.parse(row.data);
      return { ...m, config: masked(m.config, offline) };
    }),
  };
}
async function authenticationData(dir: Directory, offline: boolean) {
  const state = await authentication(dir.db, dir.realm.id);
  const names = new Map(state.configs.map((c) => [c.id, c.alias]));
  return {
    authenticationFlows: allFlows(state.flows).map(({ steps, ...flow }) => ({
      ...flow,
      authenticationExecutions: steps.map((s) => ({
        authenticator: s.providerId,
        authenticatorFlow: !!s.flow,
        autheticatorFlow: !!s.flow,
        flowAlias: s.flow?.alias,
        priority: s.priority,
        requirement: s.requirement,
        userSetupAllowed: false,
        authenticatorConfig: s.configId ? names.get(s.configId) : undefined,
      })),
    })),
    authenticatorConfig: state.configs.map((c) => {
      const config = masked(c.config, offline);
      const key = 'require.password.update.after.registration';
      if (c.config[key] === 'true' || c.config[key] === 'false') config[key] = c.config[key];
      return { ...c, config };
    }),
    requiredActions: state.actions.map((a) => ({ ...a, config: masked(a.config, offline) })),
  };
}

export async function exportRealm(
  dir: Directory,
  includeClients: boolean,
  includeGroups: boolean,
  offline = false,
) {
  const clients = await dir.list('client'),
    names = new Map(clients.map((c) => [c.id, c.clientId]));
  const roles = await dir.list('role'),
    byId = new Map(roles.map((r) => [r.id, r]));
  const mappings = new Map<string, Role[]>();
  // Fetch only configuration links, independent of the number of users and memberships.
  const rows = await dir
    .db('links')
    .whereIn(
      'source',
      dir
        .db('entities')
        .where({ realm: dir.realm.id })
        .whereIn('kind', ['role', 'group', 'client', 'scope'])
        .select('id'),
    )
    .select('source', 'target');
  for (const { source, target } of rows) {
    const role = byId.get(target);
    if (!role) continue;
    let list = mappings.get(source);
    if (!list) mappings.set(source, (list = []));
    list.push(role);
  }
  function assigned(id: string) {
    return byContainer(mappings.get(id) ?? [], names);
  }
  const scopes = await dir.list('scope');
  const scopeMappings: Data[] = [],
    clientScopeMappings: Record<string, Data[]> = Object.create(null);
  function scopeTarget(id: string, target: Data) {
    const { realm, client } = assigned(id);
    if (realm.length) scopeMappings.push({ ...target, roles: realm });
    if (includeClients)
      for (const [key, roles] of Object.entries(client))
        (clientScopeMappings[key] ??= []).push({ ...target, roles });
  }
  for (const scope of scopes) scopeTarget(scope.id, { clientScope: scope.name });
  if (includeClients) for (const c of clients) scopeTarget(c.id, { client: c.clientId });
  const localizationTexts: Record<string, Record<string, string>> = Object.create(null);
  for (const row of await dir.db('realm_messages').where({ realm: dir.realm.id }))
    (localizationTexts[row.locale] ??= Object.create(null))[row.message_key] = row.value;
  const workflows = (await definitions(dir).select('data')).map(model);
  const output: Data = {
    ...publicRealm(dir.realm),
    ...(offline ? { smtpServer: dir.realm.smtpServer } : {}),
    ...(await providerData(dir, offline)),
    ...(await authenticationData(dir, offline)),
    localizationTexts,
    components: {
      ...(await exportLdap(dir, offline)),
      ...(workflows.length
        ? { [workflowProvider]: workflows.map((w) => workflowComponent(w, offline)) }
        : {}),
      [registrationPolicyType]: (await registrationPolicies(dir)).map(
        ({ id, name, providerId, subType, config }) => ({ id, name, providerId, subType, config }),
      ),
      [providerType]: ordered(dir.realm.signing).map(({ id, name, providerId, config }) => ({
        id,
        name,
        providerId,
        config,
      })),
      [profileProvider]: [
        {
          providerId: 'declarative-user-profile',
          config: { 'kc.user.profile.config': [JSON.stringify(dir.realm.profile)] },
        },
      ],
    },
    clientScopes: scopes.map((s) => ({
      ...s,
      attributes: masked(s.attributes, offline),
      protocolMappers: s.protocolMappers.map((m) => ({ ...m, config: masked(m.config, offline) })),
    })),
    defaultDefaultClientScopes: (await dir.assigned('scope', 'default')).map((s) => s.name),
    defaultOptionalClientScopes: (await dir.assigned('scope', 'optional')).map((s) => s.name),
    scopeMappings,
  };
  if (includeClients) {
    const reps = [];
    for (const client of clients) reps.push(await clientData(dir, client, offline));
    output.clients = reps;
    output.clientScopeMappings = clientScopeMappings;
  }
  if (includeGroups) {
    const groups = await dir.list('group');
    const trees = new Map<string, Data[]>();
    for (const group of groups) {
      const { realm, client } = assigned(group.id);
      const parent = group.parentId ?? dir.realm.id;
      if (!trees.has(parent)) trees.set(parent, []);
      if (!trees.has(group.id)) trees.set(group.id, []);
      trees
        .get(parent)!
        .push({ ...group, subGroups: trees.get(group.id), realmRoles: realm, clientRoles: client });
    }
    output.groups = trees.get(dir.realm.id) ?? [];
    const defaults = (await dir.assigned('group', 'group')).map((g) => g.path);
    if (defaults.length) output.defaultGroups = defaults;
    const realm: Data[] = [],
      client: Record<string, Data[]> = Object.create(null);
    if (includeClients) for (const c of clients) client[c.clientId] = [];
    for (const role of roles) {
      if (role.clientRole && !includeClients) continue;
      const children = assigned(role.id);
      const composite = children.realm.length > 0 || Object.keys(children.client).length > 0;
      const rep = { attributes: {}, ...role, composite, composites: composite ? children : undefined };
      if (!role.clientRole) realm.push(rep);
      else client[found(names.get(role.containerId), 'Client')]!.push(rep);
    }
    output.roles = { realm, ...(includeClients ? { client } : {}) };
  }
  return output;
}
