import { type AdminV2 } from './admin-v2-evaluation.js';
import { detachAdminResources } from './admin-v2.js';
import { visibleUser } from '../account/user-profile.js';
import { providerByAlias, organizationProviders } from '../providers/providers.js';
import { invitationRoutes } from './invitations.js';
import type { Tokens } from '../oidc/tokens.js';
import { randomUUID } from 'node:crypto';
import { domainToASCII } from 'node:url';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { attributes, type Data, type Directory, type User } from '../model.js';
import { created, matches, noContent, type Query } from './admin-helpers.js';
import { fail, found, object, page, string } from '../http.js';
import {
  groupRoutes,
  memberGroups,
  removeOrganizationGroups,
  groupRepresentation,
} from './organization-groups.js';

export interface Organization {
  id: string;
  name: string;
  alias: string;
  enabled: boolean;
  attributes: Record<string, string[]>;
  description?: string;
  redirectUrl?: string;
  domains: { name: string; verified: boolean; autoRedirect: boolean }[];
}

function boolean(value: unknown, fallback: boolean) {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') fail(400, 'Invalid boolean');
  return value;
}
export function organizationModel(body: Data, previous?: Organization): Organization {
  const name = string(body.name, 'name'),
    alias = string(body.alias ?? name, 'alias');
  if (previous && previous.alias !== alias) fail(400, 'Cannot change the alias');
  if (/[\s:/?#@*%\\\[\]]/.test(alias)) fail(400, 'Invalid organization alias');
  if (body.domains !== undefined && !Array.isArray(body.domains)) fail(400, 'Invalid domains');
  const domains = (body.domains ?? []).map((raw: unknown) => {
    const domain = object(raw);
    const input = string(domain.name, 'domain');
    if (/[\s:/?#@%\\]/.test(input)) fail(400, 'Invalid domain');
    const wildcard = input.startsWith('*.');
    const base = domainToASCII(wildcard ? input.slice(2) : input).toLowerCase();
    const name = wildcard ? '*.' + base : base;
    if (
      !base ||
      name.length > 253 ||
      base.split('.').some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    )
      fail(400, 'Invalid domain');
    return {
      name,
      verified: boolean(domain.verified, false),
      autoRedirect: boolean(domain.autoRedirect, false),
    };
  });
  if (new Set(domains.map((d) => d.name)).size !== domains.length) fail(400, 'Duplicate organization domain');
  const org: Organization = {
    id: previous?.id ?? randomUUID(),
    name,
    alias,
    enabled: boolean(body.enabled, true),
    domains,
    attributes: attributes(body),
  };
  if (body.description) org.description = string(body.description, 'description', 65535);
  if (body.redirectUrl) {
    const redirect = string(body.redirectUrl, 'redirectUrl', 2048);
    if (!URL.canParse(redirect) || !['https:', 'http:'].includes(new URL(redirect).protocol))
      fail(400, 'Invalid redirect URL');
    org.redirectUrl = redirect;
  }
  return org;
}
export async function saveOrganization(dir: Directory, org: Organization, update = false) {
  const realm = dir.realm.id,
    { id, name, alias } = org,
    data = JSON.stringify(org);
  if (update) {
    await dir.db('organizations').where({ realm, id }).update({ name, data });
    await dir.db('organization_domains').where({ organization_id: id }).delete();
  } else await dir.db('organizations').insert({ realm, id, name, alias, data });
  for (const { name: domain } of org.domains) {
    if (await dir.db('organization_domains').where({ realm, domain }).first())
      fail(400, 'Domain already linked to an organization');
    await dir.db('organization_domains').insert({ realm, organization_id: id, domain });
  }
}
export async function memberOrganizations(dir: Directory, userId: string): Promise<Organization[]> {
  const rows = await dir
    .db('organizations')
    .where({ realm: dir.realm.id })
    .whereIn('id', dir.db('organization_members').where({ user_id: userId }).select('organization_id'))
    .orderBy('name')
    .select('data');
  return rows.map((r) => JSON.parse(r.data));
}
function representation(org: Organization, q: Query) {
  if (q.briefRepresentation === 'false') return org;
  const { attributes, ...brief } = org;
  return brief;
}
function briefMember(user: User, membershipType: string, brief: boolean) {
  const { attributes, requiredActions, ...profile } = user;
  return { ...(brief ? profile : user), membershipType };
}
export async function memberList(dir: Directory, orgId: string, q: Query, groupId?: string) {
  const query = dir
    .table('user')
    .join('organization_members as m', 'entities.id', 'm.user_id')
    .where('m.organization_id', orgId)
    .orderBy('name');
  if (groupId)
    query.whereIn(
      'entities.id',
      dir
        .db('organization_group_members')
        .where({ organization_id: orgId, group_id: groupId })
        .select('user_id'),
    );
  if (q.membershipType) query.where('m.membership_type', q.membershipType);
  const rows = await query.select('entities.data', 'm.membership_type');
  const users = rows.map((r) =>
    briefMember(
      visibleUser(dir.realm, JSON.parse(r.data)),
      r.membership_type,
      q.briefRepresentation === undefined ? !groupId : q.briefRepresentation === 'true',
    ),
  );
  return page(
    users.filter((u) =>
      [u.username, u.firstName, u.lastName, u.email].some((s) => matches(s, q.search, q.exact === 'true')),
    ),
    q,
    groupId ? 100 : 10,
  );
}
export async function organizations(
  tokens: Tokens,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  url: string,
  q: Query,
  scoped?: AdminV2,
) {
  const { dir } = tokens;
  if (!dir.realm.organizationsEnabled) fail(404, 'Organizations not enabled for this realm.');
  const [id, resource, member, op] = parts,
    realm = dir.realm.id;
  const get = req.method === 'GET',
    post = req.method === 'POST',
    put = req.method === 'PUT',
    del = req.method === 'DELETE';
  if (!id || (id === 'count' && parts.length === 1)) {
    if (get) {
      const organizations = dir.db('organizations').where({ realm });
      if (q.identityProvider) {
        const provider = await providerByAlias(dir, q.identityProvider);
        if (!provider) fail(400, 'Unknown identity provider');
        organizations.whereIn(
          'id',
          dir
            .db('organization_providers')
            .where({ provider_id: provider.internalId })
            .select('organization_id'),
        );
      }
      const rows = await organizations.orderBy('name').select('data');
      const orgs: Organization[] = rows.map((r) => JSON.parse(r.data));
      const filtered = orgs.filter((o) => {
        if (scoped && !scoped.allowed('Organizations', o.id, 'view')) return false;
        if (q.q)
          return q.q.split(/\s+/).every((term) => {
            const sep = term.indexOf(':');
            const key = term.slice(0, sep);
            return (
              sep > 0 && Object.hasOwn(o.attributes, key) && o.attributes[key]?.includes(term.slice(sep + 1))
            );
          });
        return [o.name, ...o.domains.map((d) => d.name)].some((v) =>
          matches(v, q.search, q.exact === 'true'),
        );
      });
      return id ? filtered.length : page(filtered, q, 10).map((o) => representation(o, q));
    }
    if (post && !id) {
      const org = organizationModel(object(req.body));
      await saveOrganization(dir, org);
      return created(reply, url, org.id);
    }
    fail(405, 'Method not allowed');
  }
  if (id === 'members' && resource && member === 'organizations' && get && parts.length === 3) {
    await dir.get('user', resource);
    return (await memberOrganizations(dir, resource)).map((o) => representation(o, q));
  }
  const query = dir.db('organizations').where({ realm, id });
  if (!get) query.forUpdate();
  const org: Organization = JSON.parse(found(await query.first(), 'Organization').data);
  const members = () => dir.db('organization_members').where({ organization_id: id });
  if (!resource) {
    if (get) return org;
    if (put) {
      await saveOrganization(dir, organizationModel(object(req.body), org), true);
      return noContent(reply);
    }
    if (del) {
      await removeOrganizationGroups(dir, id);
      await dir.deleteUsers(await members().where({ membership_type: 'MANAGED' }).pluck('user_id'));
      await detachAdminResources(dir, [id]);
      await dir.db('organizations').where({ realm, id }).delete();
      return noContent(reply);
    }
  }
  if (
    resource === 'invitations' ||
    (resource === 'members' && post && (member === 'invite-user' || member === 'invite-existing-user'))
  )
    return invitationRoutes(tokens, org, req, reply, parts.slice(1), q);
  if (resource === 'identity-providers')
    return organizationProviders(dir, org, req, reply, parts.slice(2), url, q);
  if (resource === 'groups') return groupRoutes(dir, org, req, reply, parts.slice(2), url, q);
  if (resource === 'members') {
    if (!member) {
      if (get) return memberList(dir, id, q);
      if (post) {
        const uid = string(req.body, 'user ID').trim();
        const user = await dir.get('user', uid);
        if (user.serviceAccountClientId) fail(400, 'Expected a user account');
        await dir
          .db('organization_members')
          .insert({ organization_id: id, user_id: uid, membership_type: 'UNMANAGED' });
        return created(reply, url, uid);
      }
    } else if (member === 'count' && get && !op) {
      return Number((await members().count({ total: '*' }).first())?.total);
    } else if (parts.length <= 4) {
      const membership = () => members().where({ user_id: member });
      const row = found(await membership().first(), 'Member');
      const user = await dir.get('user', member);
      if (get && !op) return briefMember(visibleUser(dir.realm, user), row.membership_type, false);
      if (get && op === 'organizations')
        return (await memberOrganizations(dir, member)).map((o) => representation(o, q));
      if (get && op === 'groups') {
        const groups = page(
          (await memberGroups(dir, id, member)).filter((g) => matches(g.name, q.search)),
          q,
        );
        return Promise.all(
          groups.map((group) => groupRepresentation(dir, group, q.briefRepresentation !== 'false')),
        );
      }
      if (put && op === 'membership-type') {
        if (req.body !== 'MANAGED' && req.body !== 'UNMANAGED') fail(400, 'Invalid membership type');
        await membership().update({ membership_type: req.body });
        return noContent(reply);
      }
      if (del && !op) {
        if (row.membership_type === 'MANAGED') await dir.deleteUsers([member]);
        else await membership().del();
        return noContent(reply);
      }
    }
  }
  fail(404, 'Unknown organization endpoint');
}
