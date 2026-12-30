import { kubernetesKeys } from './provider-key-cache.js';
import { federation, assertionProvider, configureFederation } from '../broker/federated-config.js';
import { claimFilter } from '../broker/broker-profile.js';
import { validateProviderKeys } from '../broker/broker-keys.js';
import { checkTemplateChange } from '../broker/broker-mappers.js';
import {
  providerImport,
  providerCertificate,
  brokerDescriptor,
  reloadProviderKeys,
} from './provider-metadata.js';
import { providerMapperTypes } from './provider-mappers.js';
import type { Tokens } from '../oidc/tokens.js';
import { randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { created, noContent, type Query } from '../admin/admin-helpers.js';
import type { Data, Directory } from '../model.js';
import { fail, found, object, page, string } from '../http.js';
import type { Organization } from '../admin/organizations.js';
import { groupRoutes } from '../admin/organization-groups.js';

export const factories = [
  { id: 'kubernetes', name: 'Kubernetes' },
  { id: 'jwt-authorization-grant', name: 'JWT Authorization Grant' },
  { id: 'oidc', name: 'OpenID Connect v1.0' },
  { id: 'keycloak-oidc', name: 'Keycloak OpenID Connect' },
  { id: 'saml', name: 'SAML v2.0' },
];
const mask = '**********';
const oidcTypes = [
  'USER_AUTHENTICATION',
  'CLIENT_ASSERTION',
  'TRUST_MATERIAL',
  'EXCHANGE_EXTERNAL_TOKEN',
  'JWT_AUTHORIZATION_GRANT',
];
const flags = ['trustEmail', 'storeToken', 'addReadTokenRoleOnCreate', 'linkOnly', 'hideOnLogin'] as const;
const fields = ['displayName', 'firstBrokerLoginFlowAlias', 'postBrokerLoginFlowAlias'] as const;
export interface Provider {
  trustEmail?: boolean;
  linkOnly?: boolean;
  hideOnLogin?: boolean;
  firstBrokerLoginFlowAlias?: string;
  postBrokerLoginFlowAlias?: string;
  internalId: string;
  alias: string;
  providerId: string;
  enabled: boolean;
  displayName?: string;
  config: Record<string, string>;
  types: string[];
}
interface Link {
  organization_id: string;
  provider_id: string;
  auto_membership: boolean | number;
  managed_provider: string | null;
}
function settings(value: unknown) {
  const config: Record<string, string> = Object.create(null);
  for (const [name, v] of Object.entries(object(value ?? {}))) {
    if (v === null) continue;
    if (typeof v !== 'string' || !name || name.length > 255 || v.includes('\0'))
      fail(400, 'Invalid provider setting');
    config[name] = v;
  }
  return config;
}
function flagged(value: unknown, fallback: boolean) {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') fail(400, 'Expected a boolean');
  return value;
}
const sensitive = (key: string) =>
  /secret|password|privatekey|private.key|access.token|refresh.token/i.test(key);
export function redact(config: Record<string, string>) {
  return Object.fromEntries(Object.entries(config).map(([k, v]) => [k, v && sensitive(k) ? mask : v]));
}
function providerModel(body: Data, prior?: Provider): Provider {
  const alias = string(body.alias ?? prior?.alias, 'alias');
  if (!/^[\p{L}\p{N}_.~-]+$/u.test(alias) || alias === '.' || alias === '..')
    fail(400, 'Invalid provider alias');
  const providerId = string(body.providerId ?? prior?.providerId, 'providerId');
  if (!factories.some((f) => f.id === providerId)) fail(400, 'Unknown provider');
  if (prior && (prior.alias !== alias || prior.providerId !== providerId))
    fail(400, 'Provider alias and type are fixed');
  const config = settings(body.config);
  if (providerId !== 'saml') {
    validateProviderKeys(config);
    claimFilter(config);
  }
  if (
    providerId === 'saml' &&
    config.useMetadataDescriptorUrl === 'true' &&
    !config.metadataDescriptorUrl?.trim()
  )
    fail(400, 'Missing SAML metadata URL');
  if (config.allowAdminRoleMapping === 'true' || Object.values(config).some((v) => v.includes('${vault.')))
    fail(400, 'Unsupported provider setting');
  for (const key of Object.keys(config)) {
    if (!sensitive(key) || config[key] !== mask) continue;
    const old = prior?.config;
    if (
      !old ||
      !old[key] ||
      [
        'tokenUrl',
        'tokenIntrospectionUrl',
        'introspectionUrl',
        'clientAssertionAudience',
        'clientAssertionSigningAlg',
        'clientId',
        'baseUrl',
        'issuer',
        'authorizationUrl',
        'userInfoUrl',
      ].some((k) => (config[k] || '') !== (old[k] || '')) ||
      (config.clientAuthMethod || 'client_secret_post') !== (old.clientAuthMethod || 'client_secret_post')
    )
      fail(400, 'Supply the secret for the new provider settings');
    config[key] = old[key];
  }
  const optional: Data = {};
  for (const k of flags) if (body[k] != null) optional[k] = flagged(body[k], false);
  for (const k of fields) if (body[k]) optional[k] = string(body[k], k);
  return {
    internalId: prior?.internalId ?? randomUUID(),
    alias,
    providerId,
    enabled: flagged(body.enabled, true),
    ...optional,
    config,
    types:
      providerId === 'kubernetes'
        ? ['CLIENT_ASSERTION']
        : providerId === 'saml'
          ? ['USER_AUTHENTICATION']
          : providerId === 'jwt-authorization-grant'
            ? ['JWT_AUTHORIZATION_GRANT']
            : oidcTypes,
  };
}
function representation(p: Provider, links: Link[], brief = false) {
  const { alias, internalId, displayName, providerId, enabled } = p;
  if (brief) return { alias, internalId, displayName, providerId, enabled, config: {} };
  return {
    ...p,
    config: redact(p.config),
    organizationLinks: links.length
      ? links.map((row) => ({
          organizationId: row.organization_id,
          autoMembership: !!row.auto_membership,
          membershipType: row.managed_provider ? 'MANAGED' : 'UNMANAGED',
        }))
      : undefined,
  };
}
const providers = (dir: Directory) => dir.db('identity_providers').where({ realm: dir.realm.id });
export async function providerByAlias(
  dir: Directory,
  key: string,
  allowId = false,
  lock = false,
): Promise<Provider | undefined> {
  const query = providers(dir).where(function () {
    this.where({ alias: key });
    if (allowId) this.orWhere({ id: key });
  });
  if (lock) query.forUpdate();
  const rows = await query.select('id', 'alias', 'data');
  const row = rows.find((r) => r.alias === key) ?? (allowId && rows.find((r) => r.id === key));
  return row ? JSON.parse(row.data) : undefined;
}
export function searchProvider(p: Provider, q: Query) {
  if (q.type && q.type !== 'ANY' && !p.types.includes(q.type)) return false;
  if (!q.search?.trim()) return true;
  const search = q.search.trim().toLowerCase();
  return [p.alias, p.displayName].some((raw) => {
    if (!raw) return false;
    const v = raw.toLowerCase();
    if (search.startsWith('"') && search.endsWith('"')) return v === search.slice(1, -1);
    const text = search.replace(/^\*|\*$/g, '');
    return search.startsWith('*') ? v.includes(text) : v.startsWith(text);
  });
}
export function jwtProvider(p: Provider) {
  return (
    p.providerId === 'jwt-authorization-grant' ||
    (['oidc', 'keycloak-oidc'].includes(p.providerId) &&
      p.config.jwtAuthorizationGrantEnabled?.toLowerCase() === 'true')
  );
}

export async function jwtProviders(
  dir: Directory,
  issuer: string,
  supports: (p: Provider) => boolean = jwtProvider,
) {
  const rows = await providers(dir).select('data');
  return rows
    .map((row): Provider => JSON.parse(row.data))
    .filter((p) => p.enabled && p.config.issuer === issuer && supports(p));
}
export async function saveProvider(dir: Directory, body: Data, prior?: Provider) {
  const p = providerModel(body, prior);
  if (assertionProvider(p)) {
    await configureFederation(dir, p);
    await dir.db('realms').where({ id: dir.realm.id }).forUpdate().first('id');
    if (
      p.enabled &&
      (await jwtProviders(dir, p.config.issuer!, assertionProvider)).some(
        (other) => other.internalId !== p.internalId,
      )
    )
      fail(400, 'Issuer URL already used for federated client authentication');
  }
  if (jwtProvider(p)) {
    // Serialize issuer uniqueness checks with other administrator writes in the realm.
    await dir.db('realms').where({ id: dir.realm.id }).forUpdate().first('id');
    const issuer = URL.parse(p.config.issuer ?? '');
    if (
      !issuer ||
      !['http:', 'https:'].includes(issuer.protocol) ||
      issuer.username ||
      issuer.password ||
      issuer.hash ||
      issuer.search
    )
      fail(400, 'A valid provider issuer is required');
    if (
      p.enabled &&
      (await jwtProviders(dir, p.config.issuer!)).some((other) => other.internalId !== p.internalId)
    )
      fail(400, 'Issuer URL already used for JWT authorization');
    for (const name of [
      'jwtAuthorizationGrantMaxAllowedAssertionExpiration',
      'jwtAuthorizationGrantAllowedClockSkew',
    ]) {
      const raw = p.config[name];
      if (
        raw &&
        (!/^\d+$/.test(raw) || Number(raw) > 2147483647 || (name.endsWith('Expiration') && Number(raw) === 0))
      )
        fail(400, 'Invalid ' + name);
    }
  }
  if (
    prior &&
    [
      'issuer',
      'jwksUrl',
      'clientId',
      'idpEntityId',
      'entityId',
      'principalType',
      'principalAttribute',
      'nameIDPolicyFormat',
    ].some((k) => prior.config[k] !== p.config[k]) &&
    (await dir.db('federated_identities').where({ provider_id: p.internalId }).first())
  )
    fail(400, 'Use a new provider to change the trust settings of linked identities');
  const data = JSON.stringify(p);
  if (prior) await providers(dir).where({ id: p.internalId }).update({ data });
  else
    await dir
      .db('identity_providers')
      .insert({ id: p.internalId, realm: dir.realm.id, alias: p.alias, data });
  return p;
}
export async function providerRoutes(
  tokens: Tokens,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  url: string,
  q: Query,
  showLinks: boolean,
) {
  const { dir } = tokens;
  const [kind, alias, resource, id] = parts;
  const get = req.method === 'GET',
    post = req.method === 'POST';
  if (post && parts.length === 1 && kind === 'import-config') return providerImport(tokens, req.body);
  if (post && parts.length === 1 && kind === 'upload-certificate') return providerCertificate(dir, req.body);
  if (kind === 'providers' && alias && parts.length === 2 && get)
    return {
      ...found(
        factories.find((f) => f.id === alias && (f.id !== 'kubernetes' || federation(dir.db).kubernetes)),
        'Provider',
      ),
      configProperties: [],
      configMetadata: [],
      helpText: '',
    };
  if (kind !== 'instances' || parts.length > 4) fail(404, 'Unknown provider resource');
  if (!alias) {
    if (post) return created(reply, url, (await saveProvider(dir, object(req.body))).alias);
    if (!get) fail(405, 'Method not allowed');
    const query = providers(dir).orderBy('alias');
    if (q.realmOnly === 'true')
      query.whereNotIn('id', dir.db('organization_providers').select('provider_id'));
    const all: Provider[] = (await query.select('data')).map((row) => JSON.parse(row.data));
    const selected = page(
      all.filter((p) => searchProvider(p, q)),
      q,
    );
    const brief = q.briefRepresentation === 'true';
    const links: Link[] =
      showLinks && !brief
        ? await dir
            .db('organization_providers')
            .whereIn(
              'provider_id',
              selected.map((p) => p.internalId),
            )
            .orderBy('organization_id')
        : [];
    return selected.map((p) =>
      representation(
        p,
        links.filter((l) => l.provider_id === p.internalId),
        brief,
      ),
    );
  }
  const p = found(await providerByAlias(dir, alias, true, !get), 'Identity provider');
  const provider_id = p.internalId;
  if (!resource) {
    if (get)
      return representation(
        p,
        showLinks
          ? await dir.db('organization_providers').where({ provider_id }).orderBy('organization_id')
          : [],
      );
    if (req.method === 'PUT') await saveProvider(dir, object(req.body), p);
    else if (req.method === 'DELETE') {
      const { detachPermissions } = await import('../admin/admin-permissions.js');
      await detachPermissions(dir, [{ kind: 'idp', id: provider_id }]);
      await providers(dir).where({ id: provider_id }).del();
    } else fail(405, 'Method not allowed');
    return noContent(reply);
  }
  if (get && !id) {
    if (resource === 'mapper-types') return providerMapperTypes(p.providerId);
    if (resource === 'reload-keys') {
      if (p.providerId === 'kubernetes') {
        if (!federation(dir.db).kubernetes) return false;
        try {
          return await reloadProviderKeys(tokens, await kubernetesKeys(tokens, p, true));
        } catch {
          return false;
        }
      }
      return reloadProviderKeys(tokens, p);
    }
    if (resource === 'export') {
      if (p.providerId !== 'saml') return noContent(reply);
      return reply.type('application/xml; charset=utf-8').send(await brokerDescriptor(tokens, p));
    }
  }
  if (resource !== 'mappers') fail(404, 'Unknown provider resource');
  const table = () => dir.db('identity_provider_mappers').where({ provider_id });
  if (get && !id) return (await table().orderBy('name').select('data')).map((row) => JSON.parse(row.data));
  if (id) {
    const row = found(await table().where({ id }).first(), 'Provider mapper');
    if (get) return JSON.parse(row.data);
    if (req.method === 'DELETE') {
      await checkTemplateChange(dir, p, JSON.parse(row.data));
      await table().where({ id }).del();
      return noContent(reply);
    }
  }
  if (id ? req.method !== 'PUT' : !post) fail(405, 'Method not allowed');
  const saved = await saveProviderMapper(dir, p, object(req.body), id);
  return id ? noContent(reply) : created(reply, url, saved);
}
export async function saveProviderMapper(dir: Directory, p: Provider, body: Data, id?: string) {
  const provider_id = p.internalId;
  if (body.identityProviderAlias !== p.alias) fail(400, 'Invalid provider alias');
  const name = string(body.name, 'mapper name');
  const mapper = {
    id: id ?? randomUUID(),
    name,
    identityProviderAlias: p.alias,
    identityProviderMapper: string(body.identityProviderMapper, 'mapper type'),
    config: settings(body.config),
  };
  const prior = id
    ? found(await dir.db('identity_provider_mappers').where({ provider_id, id }).first(), 'Provider mapper')
    : undefined;
  await checkTemplateChange(dir, p, prior ? JSON.parse(prior.data) : undefined, mapper);
  const data = JSON.stringify(mapper);
  if (id) {
    await dir.db('identity_provider_mappers').where({ provider_id, id }).update({ name, data });
    return id;
  }
  await dir.db('identity_provider_mappers').insert({ provider_id, id: mapper.id, name, data });
  return mapper.id;
}
export async function organizationProviders(
  dir: Directory,
  org: Organization,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  url: string,
  q: Query,
) {
  const [alias, op] = parts;
  const organization_id = org.id;
  const table = () => dir.db('organization_providers').where({ organization_id });
  const get = req.method === 'GET';
  if (!alias) {
    if (get) {
      const links: Link[] = await table();
      const rows = await providers(dir)
        .whereIn(
          'id',
          links.map((r) => r.provider_id),
        )
        .orderBy('alias');
      return rows.map((row) =>
        representation(
          JSON.parse(row.data),
          links.filter((l) => l.provider_id === row.id),
        ),
      );
    }
    if (req.method !== 'POST') fail(405, 'Method not allowed');
    const p = await providerByAlias(dir, string(req.body, 'provider alias').trim(), true, true);
    if (!p) fail(400, 'Unknown identity provider');
    await dir
      .db('organization_providers')
      .insert({ organization_id, provider_id: p.internalId, auto_membership: true });
    return noContent(reply);
  }
  const p = found(await providerByAlias(dir, alias, false, !get), 'Identity provider');
  const provider_id = p.internalId;
  const link = () => table().where({ provider_id });
  const row: Link = found(await link().first(), 'Provider link');
  if (op === 'groups' && get && parts.length === 2) return groupRoutes(dir, org, req, reply, [], url, q);
  if (op) fail(404, 'Unknown provider resource');
  if (get) return representation(p, [row]);
  if (req.method === 'DELETE') await link().del();
  else if (req.method === 'PUT') {
    const body = object(req.body);
    const auto_membership = flagged(body.autoMembership, true);
    const type = body.membershipType ?? 'UNMANAGED';
    if (type !== 'MANAGED' && type !== 'UNMANAGED') fail(400, 'Invalid membership type');
    if (type === 'MANAGED') {
      if (!auto_membership) fail(400, 'Managed membership requires automatic enrollment');
      if (
        await dir
          .db('organization_providers')
          .where({ managed_provider: provider_id })
          .whereNot({ organization_id })
          .first()
      )
        fail(400, 'Another organization manages this provider');
    }
    await link().update({ auto_membership, managed_provider: type === 'MANAGED' ? provider_id : null });
  } else fail(405, 'Method not allowed');
  return noContent(reply);
}
