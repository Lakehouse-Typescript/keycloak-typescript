import { vcEnabled, vcMapperTypes } from '../oidc/vc-config.js';
import {
  type Parameter,
  type ScopeBindings,
  checkDefault,
  validateParameters,
  parameterized,
  parametersEnabled,
  parameterRequests,
  resolveParameters,
  evaluatedScope,
  parameterClaim,
} from './parameterized-scopes.js';
import { dockerSettings, dockerProtocol, dockerMapper } from '../integrations/docker-config.js';
import { attributeOverride } from '../ldap/ldap-validation.js';
import { checkMapperPolicies } from '../clients/client-policies.js';
import { isPairwise, pairwiseType, pairwiseConfig, validatePairwise } from '../oidc/pairwise.js';
import { validateNoteMapper } from '../sessions/session-notes.js';
import { claimPath, writeClaim, includeClaim } from './claim-mapping.js';
import { builtinMappers, addressFields, samlDefaults } from './builtin-mappers.js';
import {
  checkOrganizationScopes,
  isOrganizationScope,
  resolveOrganizations,
  organizationClaim,
} from '../admin/organization-claims.js';
import type { Organization } from '../admin/organizations.js';
import { offlineScope } from '../sessions/session-policy.js';
import { randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Client, Data, Directory, Group, User } from '../model.js';
import { fail, found, object, scopeNames, string, strings } from '../http.js';

export interface Mapper {
  parameters?: Parameter[];
  repeatable?: boolean;
  allowUserData?: boolean;
  id: string;
  name: string;
  protocol: Client['protocol'] | 'oid4vc';
  protocolMapper: string;
  config: Record<string, string>;
}
export interface ClientScope {
  parameters?: Parameter[];
  id: string;
  name: string;
  protocol: Mapper['protocol'];
  description?: string;
  attributes: Record<string, string>;
  protocolMappers: Mapper[];
}
export const builtIns = ['basic', 'roles', 'profile', 'email', 'acr', 'web-origins'];
export function builtinScope(name: string) {
  const descriptions = new Map([
    ['roles', 'add user roles to the access token'],
    ['basic', 'add all basic claims to the token'],
    ['web-origins', 'add allowed web origins to the access token'],
    ['acr', 'add acr (authentication context class reference) to the token'],
  ]);
  const description = descriptions.get(name);
  const display = !description || name === 'roles';
  return {
    name,
    description: description
      ? 'OpenID Connect scope for ' + description
      : 'OpenID Connect built-in scope: ' + name,
    protocolMappers: builtinMappers(name),
    attributes: {
      'include.in.token.scope': String(!description),
      'display.on.consent.screen': String(display),
      ...(display ? { 'consent.screen.text': '$' + '{' + name + 'ScopeConsentText}' } : {}),
    },
  };
}
export function stringMap(raw: unknown) {
  const entries = Object.entries(object(raw));
  if (entries.some(([, value]) => typeof value !== 'string')) fail(400, 'Expected string values');
  return Object.fromEntries(entries) as Record<string, string>;
}
function mapper(data: unknown, protocol: Mapper['protocol'], previous?: Mapper[]): Mapper {
  const v = object(data);
  if (v.protocol && v.protocol !== protocol) fail(400, 'Mapper protocol must match its client or scope');
  if (
    protocol === 'oid4vc'
      ? !vcMapperTypes.some((m) => m.id === v.protocolMapper)
      : String(v.protocolMapper).startsWith('oid4vc-')
  )
    fail(400, 'Expected a matching credential mapper');
  if ((protocol === dockerProtocol) !== (v.protocolMapper === dockerMapper))
    fail(400, 'Expected a matching registry mapper');
  if (protocol === 'saml' && !string(v.protocolMapper, 'protocolMapper').startsWith('saml-'))
    fail(400, 'Expected a SAML mapper');
  const prior = previous?.find((m) => m.name === v.name && m.protocolMapper === v.protocolMapper);
  const result = {
    id: prior?.id ?? randomUUID(),
    name: string(v.name, 'name'),
    protocol,
    protocolMapper: string(v.protocolMapper, 'protocolMapper'),
    config: stringMap(v.protocolMapper === pairwiseType ? pairwiseConfig(v.config, prior) : (v.config ?? {})),
  };
  validateNoteMapper(result);
  return result;
}
export function parseMappers(data: unknown, protocol: Mapper['protocol'], previous?: Mapper[]): Mapper[] {
  if (!Array.isArray(data)) fail(400, 'Expected protocol mappers');
  const mappers = data.map((item) => mapper(item, protocol, previous));
  checkNames(mappers);
  return mappers;
}
function checkNames(mappers: Mapper[]) {
  if (new Set(mappers.map((m) => m.name)).size !== mappers.length)
    fail(409, 'Protocol mapper already exists');
}
export function scopeModel(body: Data, previous?: ClientScope): ClientScope {
  const name = string(body.name ?? previous?.name, 'name');
  if (/\s/.test(name) || name === 'openid') fail(400, 'Invalid scope name');
  const protocol = body.protocol ?? previous?.protocol ?? 'openid-connect';
  if (
    (protocol !== 'openid-connect' &&
      protocol !== 'saml' &&
      protocol !== 'oid4vc' &&
      protocol !== dockerProtocol) ||
    (previous && previous.protocol !== protocol)
  )
    fail(400, 'Unsupported scope protocol');
  return {
    id: previous?.id ?? randomUUID(),
    name,
    protocol,
    ...(typeof body.description === 'string'
      ? { description: body.description }
      : previous?.description
        ? { description: previous.description }
        : {}),
    attributes: body.attributes ? stringMap(body.attributes) : (previous?.attributes ?? {}),
    protocolMappers: body.protocolMappers
      ? parseMappers(body.protocolMappers, protocol, previous?.protocolMappers)
      : (previous?.protocolMappers ?? []),
  };
}
export async function createScope(dir: Directory, body: Data) {
  const model = scopeModel(body);
  await validateParameters(dir, model);
  if (model.protocol === 'oid4vc' && !vcEnabled(dir.db)) fail(400, 'Unexpected protocol');
  if (model.protocol === dockerProtocol && !dockerSettings(dir.db))
    fail(400, 'Enable the Docker Registry protocol');
  await validatePairwise(dir, model);
  await dir.save('scope', model, model.name);
  return model;
}
export async function applyScopeNames(dir: Directory, client: Client, body: Data, serviceChanged = false) {
  const defaults =
    body.defaultClientScopes !== undefined
      ? strings(body.defaultClientScopes)
      : (client.defaultClientScopes ?? builtIns);
  const optional =
    body.optionalClientScopes !== undefined
      ? strings(body.optionalClientScopes)
      : (client.optionalClientScopes ?? []);
  if (defaults.some((s) => optional.includes(s))) fail(400, 'Scope assigned twice');
  const scopes = await dir.list('scope');
  const existing = new Set(
    scopes
      .filter(
        (s) =>
          s.protocol === client.protocol ||
          (s.protocol === 'oid4vc' && client.protocol === 'openid-connect' && vcEnabled(dir.db)),
      )
      .map((s) => s.name),
  );
  if ([...defaults, ...optional].some((name) => !existing.has(name))) fail(400, 'Unknown scope');
  client.defaultClientScopes = [...new Set(defaults)];
  client.optionalClientScopes = [...new Set(optional)];
  const service = 'service_account';
  if (serviceChanged && client.protocol === 'openid-connect' && existing.has(service)) {
    client.optionalClientScopes = client.optionalClientScopes.filter((name) => name !== service);
    client.defaultClientScopes = client.defaultClientScopes.filter((name) => name !== service);
    if (client.serviceAccountsEnabled) client.defaultClientScopes.push(service);
  }
  for (const s of scopes) if (client.defaultClientScopes.includes(s.name)) checkDefault(s);
  await validatePairwise(dir, client, scopes);
}
export async function requestedScopes(dir: Directory, client: Client, input?: string) {
  const requested = scopeNames(input);
  const defaults = client.defaultClientScopes ?? builtIns,
    optional = client.optionalClientScopes ?? [];
  const catalog = parametersEnabled(dir.db) ? await dir.list('scope') : [];
  const params = parameterRequests(dir, client, catalog, requested, true);
  for (const name of requested)
    if (
      name !== 'openid' &&
      !defaults.includes(name) &&
      !optional.includes(name) &&
      !params.has(name) &&
      !(isOrganizationScope(name) && optional.includes('organization'))
    )
      fail(400, 'Invalid scopes: ' + input?.replace(/[\u0000-\u001f\u007f]/g, ''), 'invalid_scope');
  const scope = [
    ...new Set([...(requested.has('openid') ? ['openid'] : []), ...defaults, ...requested]),
  ].join(' ');
  if (scope.length > 2048) fail(400, 'Too many scopes', 'invalid_scope');
  await checkOrganizationScopes(dir, scope.split(' '));
  return scope;
}
async function permittedScopes(dir: Directory, scopes: ClientScope[], user: User, audiences?: string[]) {
  if (!scopes.length) return [];
  const restricted = new Set(
    (
      await dir
        .db('links')
        .whereIn(
          'source',
          scopes.map((s) => s.id),
        )
        .distinct('source')
    ).map((r) => r.source),
  );
  if (!restricted.size) return scopes;
  const roles = new Set((await dir.roles(user.id)).map((r) => r.id));
  const clients = audiences?.length
    ? new Set((await dir.table('client').whereIn('name', audiences).select('id')).map((r) => r.id))
    : undefined;
  const result: ClientScope[] = [];
  for (const scope of scopes) {
    if (
      !restricted.has(scope.id) ||
      (await dir.roles(scope.id)).some(
        (r) => roles.has(r.id) && (!clients || !r.clientRole || clients.has(r.containerId)),
      )
    )
      result.push(scope);
  }
  return result;
}

export async function roleScope(dir: Directory, client: Client, scopes: ClientScope[]) {
  if (client.fullScopeAllowed) return;
  const own = await dir.list('role', client.id);
  const roles = await dir.roles([
    client.id,
    ...scopes.map((s) => s.id),
    ...own.filter((r) => r.composite).map((r) => r.id),
  ]);
  return new Set([...own, ...roles].map((r) => r.id));
}

export async function effective(
  dir: Directory,
  client: Client,
  scope: string,
  user: User,
  organizationId: string | null,
  audiences?: string[],
  restrictedScopes?: ReadonlySet<string>,
  bound?: ScopeBindings,
) {
  const names = scope.split(' ');
  const defaults = client.defaultClientScopes ?? builtIns;
  const linked = [...defaults, ...(client.optionalClientScopes ?? [])];
  const catalog = await dir.list('scope');
  const allowed = restrictedScopes && new Set(restrictedScopes);
  // Hidden defaults such as basic and roles have no entry in the subject's scope claim.
  if (allowed) {
    for (const entry of catalog)
      if (defaults.includes(entry.name) && entry.attributes['include.in.token.scope'] === 'false')
        allowed.add(entry.name);
  }
  const organizations =
    linked.includes('organization') && (!allowed || allowed.has('organization'))
      ? await resolveOrganizations(dir, user, names, organizationId)
      : [];
  const requests = parameterRequests(
    dir,
    client,
    catalog,
    names.filter((n) => !allowed || allowed.has(n)),
  );
  const { groups, bindings } = await resolveParameters(dir, user, requests, bound);
  const selected = catalog
    .filter((s) => !parameterized(s))
    .filter(
      (s) =>
        (!allowed || allowed.has(s.name)) &&
        linked.includes(s.name) &&
        (names.includes(s.name) || (s.name === 'organization' && organizations.length > 0)),
    );
  for (const s of catalog) {
    const values = groups.get(s.id);
    if (values) selected.push(evaluatedScope(s, values));
  }
  const active = await permittedScopes(dir, selected, user, audiences);
  const visible = new Set(
    active.filter((s) => s.attributes['include.in.token.scope'] !== 'false').map((s) => s.name),
  );
  // Java treats the client's dedicated scope as a scope named after its display name.
  // Preserve the subject binding even when other dedicated mappers are excluded.
  const direct =
    !allowed || (client.name && allowed.has(client.name))
      ? client.protocolMappers
      : client.protocolMappers.filter(isPairwise);
  return {
    bindings,
    mappers: [
      ...direct,
      ...active.filter((s) => s.protocol === client.protocol).flatMap((s) => s.protocolMappers),
    ],
    active,
    organizations,
    visible: names
      .filter(
        (s) =>
          s === 'openid' ||
          visible.has(s) ||
          (bindings[s] !== undefined && visible.has(requests.get(s)!.scope.name)) ||
          (visible.has('organization') &&
            s.startsWith('organization:') &&
            organizations.some((o) => s === 'organization:*' || s === 'organization:' + o.alias)),
      )
      .join(' '),
  };
}
// Resolve each membership from child to parent, fetching a shared ancestor only once per evaluation.
export function attributeSources(dir: Directory, user: User) {
  let direct: Group[] | undefined;
  const parents = new Map<string, Group>();
  const memberships = async () => (direct ??= await dir.targets(user.id, 'group'));
  async function values(key: string, aggregate: boolean) {
    const override = attributeOverride(user, key);
    const own =
      override !== undefined ? [override] : Object.hasOwn(user.attributes, key) ? user.attributes[key]! : [];
    if (own.length && !aggregate) return own;
    const result = new Set(own);
    const seen = new Set<string>();
    for (const member of await memberships()) {
      let group = member;
      while (!seen.has(group.id)) {
        seen.add(group.id);
        const list = Object.hasOwn(group.attributes, key) ? group.attributes[key]! : [];
        for (const item of list) result.add(item);
        if (result.size && !aggregate) return [...result];
        if (!group.parentId) break;
        const parent = parents.get(group.parentId) ?? (await dir.get('group', group.parentId));
        parents.set(parent.id, parent);
        group = parent;
      }
    }
    return [...result];
  }
  return { values, memberships };
}
export async function mappedClaims(
  dir: Directory,
  user: User,
  mappers: Mapper[],
  target: 'lightweight' | 'access' | 'id' | 'userinfo' | 'introspection',
  organizations: Organization[],
  sources = attributeSources(dir, user),
) {
  const result: Data = Object.create(null);
  for (const mapper of mappers) {
    const { config: c, protocolMapper: type } = mapper;
    if (!includeClaim(c, target)) continue;
    if (type === 'oidc-full-name-mapper') {
      const name = [user.firstName, user.lastName].filter(Boolean).join(' ');
      if (name) result.name = name;
      continue;
    }
    if (type === 'oidc-address-mapper') {
      const address: Data = {};
      for (const field of addressFields) {
        const key = c['user.attribute.' + field];
        if (key && Object.hasOwn(user.attributes, key)) {
          const value = user.attributes[key]?.[0];
          if (value) address[field === 'street' ? 'street_address' : field] = value;
        }
      }
      if (Object.keys(address).length) result.address = address;
      continue;
    }
    const claim = c['claim.name'];
    if (!claim) continue;
    let value: unknown;
    if (mapper.parameters && target !== 'userinfo') value = await parameterClaim(dir, user, mapper);
    if (type === 'oidc-organization-membership-mapper') {
      const groupMapper = mappers.find(
        (m) =>
          m.protocolMapper === 'oidc-organization-group-membership-mapper' && includeClaim(m.config, target),
      );
      value = await organizationClaim(dir, user, organizations, c, groupMapper);
    }
    if (type === 'oidc-hardcoded-claim-mapper') value = c['claim.value'];
    if (type === 'oidc-usermodel-attribute-mapper') {
      const key = c['user.attribute'];
      if (key && ['username', 'firstName', 'lastName', 'email'].includes(key))
        value = attributeOverride(user, key) ?? user[key as keyof User];
      else if (key) {
        const values = await sources.values(key, c['aggregate.attrs'] === 'true');
        if (values.length) value = c.multivalued === 'true' ? values : values[0];
      }
    }
    if (type === 'oidc-usermodel-property-mapper') {
      const key = c['user.attribute'];
      if (key && ['username', 'firstName', 'lastName', 'email', 'emailVerified', 'id'].includes(key))
        value = user[key as keyof User];
    }
    if (type === 'oidc-group-membership-mapper')
      value = (await sources.memberships()).map((g) => (c['full.path'] === 'false' ? g.name : g.path));
    if (value !== undefined) writeClaim(result, claimPath(claim), value, c['jsonType.label']);
  }
  return result;
}
export async function mapperRoute(
  dir: Directory,
  req: FastifyRequest,
  reply: FastifyReply,
  owner: Client | ClientScope,
  url: string,
  op?: string,
  id?: string,
) {
  const rows = [...owner.protocolMappers];
  if (req.method === 'GET') {
    if (op === 'protocol') return rows.filter((m) => m.protocol === id);
    if (op === 'models')
      return id
        ? found(
            rows.find((m) => m.id === id),
            'Mapper',
          )
        : rows;
  }
  let created: string | undefined;
  let proposed: Mapper[] = [];
  if (req.method === 'POST' && op === 'models' && !id) {
    const m = mapper(req.body, owner.protocol);
    proposed = [m];
    rows.push(m);
    created = m.id;
  } else if (req.method === 'POST' && op === 'add-models' && !id) {
    proposed = parseMappers(req.body, owner.protocol);
    rows.push(...proposed);
  } else if (op === 'models' && id && ['PUT', 'DELETE'].includes(req.method)) {
    const index = rows.findIndex((m) => m.id === id);
    if (index < 0) fail(404, 'Mapper not found');
    if (req.method === 'PUT') {
      const current = rows[index]!;
      const input = object(req.body);
      if (input.id != null && input.id !== id) fail(400, 'Protocol mapper id does not match path id');
      // Keycloak keeps the stored name when updating the provider or its configuration.
      const data = { ...current, ...input, name: current.name };
      const updated = { ...mapper(data, owner.protocol, [current]), id };
      proposed = [updated];
      rows[index] = updated;
    } else rows.splice(index, 1);
  } else fail(404, 'Unknown mapper operation');
  if ('clientId' in owner) await checkMapperPolicies(dir, owner, proposed);
  checkNames(rows);
  owner.protocolMappers = rows;
  await validatePairwise(dir, owner);
  if ('clientId' in owner) await dir.update('client', owner, owner.clientId);
  else await dir.update('scope', owner, owner.name);
  if (created) reply.code(201).header('Location', url + '/' + created);
  else reply.code(204);
  return null;
}
export async function assignments(
  dir: Directory,
  req: FastifyRequest,
  reply: FastifyReply,
  client: Client,
  optional: boolean,
  id?: string,
) {
  const field = optional ? 'optionalClientScopes' : 'defaultClientScopes';
  const names = new Set(client[field] ?? (optional ? [] : builtIns));
  if (!id && req.method === 'GET') return (await dir.list('scope')).filter((s) => names.has(s.name));
  if (!id || !['PUT', 'DELETE'].includes(req.method)) fail(405, 'Method not allowed');
  const scope = await dir.get('scope', id);
  if (req.method === 'PUT') names.add(scope.name);
  else names.delete(scope.name);
  await applyScopeNames(dir, client, { [field]: [...names] });
  await dir.update('client', client, client.clientId);
  reply.code(204);
  return null;
}
export async function changeScope(dir: Directory, scope: ClientScope, body?: Data) {
  const updated = body ? scopeModel(body, scope) : undefined;
  if (updated) {
    await validateParameters(dir, updated, scope);
    await validatePairwise(dir, updated, undefined, scope.name);
    if (
      parameterized(scope) !== parameterized(updated) ||
      scope.attributes['parameterized.scope.type'] !== updated.attributes['parameterized.scope.type']
    ) {
      await dir.db('consent_scopes').where({ scope_id: scope.id }).del();
    }
    await dir.update('scope', updated, updated.name);
  } else await dir.table('scope').where({ id: scope.id }).del();
  if (scope.name === updated?.name) return;
  if (scope.name === offlineScope) await dir.db('sessions').where({ offline_scope_id: scope.id }).del();
  for (const c of await dir.list('client')) {
    for (const field of ['defaultClientScopes', 'optionalClientScopes'] as const) {
      const names = c[field] ?? (field === 'defaultClientScopes' ? builtIns : []);
      c[field] = names.flatMap((n) => (n === scope.name ? (updated ? [updated.name] : []) : [n]));
    }
    await dir.update('client', c, c.clientId);
  }
}

export async function seedApplicationScopes(dir: Directory) {
  for (const [name, description] of [
    ['microprofile-jwt', 'Microprofile - JWT built-in scope'],
    ['service_account', 'Specific scope for a client enabled for service accounts'],
  ] as const) {
    if (await dir.byName('scope', name)) continue;
    const optional = name === 'microprofile-jwt';
    const scope = await createScope(dir, {
      name,
      description,
      attributes: {
        'include.in.token.scope': String(optional),
        'display.on.consent.screen': 'false',
      },
      protocolMappers: builtinMappers(name),
    });
    if (optional) await dir.db('realm_assignments').insert({ target: scope.id, assignment: 'optional' });
  }
}

export async function seedOfflineScope(dir: Directory) {
  if (await dir.byName('scope', offlineScope)) return;
  const scope = await createScope(dir, {
    name: offlineScope,
    description: 'OpenID Connect built-in scope: offline_access',
    attributes: {
      'display.on.consent.screen': 'true',
      'consent.screen.text': '${offlineAccessScopeConsentText}',
    },
  });
  await dir.db('realm_assignments').insert({ target: scope.id, assignment: 'optional' });
  const role = (await dir.byName('role', offlineScope)) ?? (await dir.role({ name: offlineScope }));
  await dir.link(scope.id, role.id);
}

export async function seedOrganizationScope(dir: Directory) {
  const scope = await createScope(dir, {
    name: 'organization',
    description: 'Additional claims about the organization a subject belongs to',
    attributes: {
      'include.in.token.scope': 'true',
      'display.on.consent.screen': 'true',
      'consent.screen.text': '${organizationScopeConsentText}',
    },
    protocolMappers: [
      {
        name: 'organization',
        protocolMapper: 'oidc-organization-membership-mapper',
        config: {
          'id.token.claim': 'true',
          'introspection.token.claim': 'true',
          'access.token.claim': 'true',
          'claim.name': 'organization',
          'jsonType.label': 'String',
          multivalued: 'true',
        },
      },
    ],
  });
  await dir.db('realm_assignments').insert({ target: scope.id, assignment: 'optional' });
}

export const samlRoleConsent = samlDefaults[0].attributes;
export async function seedSamlScope(dir: Directory, upgrade = false) {
  for (const { mapper, ...definition } of samlDefaults) {
    if ((upgrade && definition.name === 'role_list') || (await dir.byName('scope', definition.name)))
      continue;
    const scope = await createScope(dir, { ...definition, protocol: 'saml', protocolMappers: [mapper] });
    await dir.db('realm_assignments').insert({ target: scope.id, assignment: 'default' });
  }
}
