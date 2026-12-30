import { attributeOverride } from '../ldap/ldap-validation.js';
import { verifiedContext } from './saml-context.js';
import { escape as xml } from '../browser/browser-page.js';
import { attributeSources, effective, roleScope, type Mapper } from '../claims/scopes.js';
import { sessionNotes, noteValue } from '../sessions/session-notes.js';
import type { Session } from '../oidc/tokens.js';
import type { Client, Directory, User } from '../model.js';
import { memberOrganizations } from '../admin/organizations.js';
import { organizationGroups } from '../admin/organization-claims.js';

function attribute(name: string, values: string[], friendly?: string, format?: string) {
  if (!name || !values.length) return '';
  const kind = format === 'URI Reference' ? 'uri' : format === 'Unspecified' ? 'unspecified' : 'basic';
  const label = friendly?.trim() ? ' FriendlyName="' + xml(friendly) + '"' : '';
  return `<saml:Attribute Name="${xml(name)}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:${kind}"${label}>${values.map((value) => '<saml:AttributeValue>' + xml(value) + '</saml:AttributeValue>').join('')}</saml:Attribute>`;
}

async function organizationAttributes(dir: Directory, user: User, mappers: Mapper[]) {
  const membership = mappers.some((m) => m.protocolMapper === 'saml-organization-membership-mapper');
  const groups = mappers.find((m) => m.protocolMapper === 'saml-organization-group-membership-mapper');
  if (!dir.realm.organizationsEnabled || (!membership && !groups)) return '';
  const organizations = (await memberOrganizations(dir, user.id)).filter((o) => o.enabled);
  let result = membership
    ? attribute(
        'organization',
        organizations.map((o) => o.alias),
        'organization',
      )
    : '';
  if (groups)
    for (const org of organizations) {
      const info = await organizationGroups(dir, user, org, groups.config.addGroupRoleMappings === 'true');
      const prefix = 'organization.' + org.alias + '.';
      result += attribute(prefix + 'groups', info.groups, 'Organization Groups');
      if (info.realm_access)
        result += attribute(
          prefix + 'realm_access.roles',
          info.realm_access.roles,
          'Organization Realm Roles',
        );
      if (info.resource_access)
        for (const [client, roles] of Object.entries(info.resource_access))
          result += attribute(
            prefix + 'resource_access.' + client + '.roles',
            roles.roles,
            'Organization Client Roles',
          );
    }
  return result;
}

function validUri(value: string) {
  // SAML audiences may be relative URIs, including ordinary client identifiers.
  if (!value || /[\s\u0000-\u001f\u007f<>"{}|\\^`]|%(?![a-f\d]{2})/i.test(value)) return false;
  return URL.canParse(value, 'https://example.org/');
}

export async function assertionMappings(
  dir: Directory,
  client: Client,
  user: User,
  format: string,
  session?: Session,
  level = -1,
  requestedContext?: string,
) {
  const { active, mappers } = await effective(dir, client, client.defaultClientScopes.join(' '), user, null);
  const notes = sessionNotes(session);
  const sources = attributeSources(dir, user);
  const properties = new Map([
    ['email', user.email],
    ['firstName', user.firstName],
    ['lastName', user.lastName],
    ['username', user.username],
    ['id', user.id],
    ['emailVerified', String(user.emailVerified)],
  ]);
  const own = (key: string) => (Object.hasOwn(user.attributes, key) ? user.attributes[key] : undefined);
  const userAttribute = (key: string) =>
    ['email', 'firstName', 'lastName', 'username'].includes(key) ? properties.get(key) : own(key)?.[0];
  const subject = mappers.find(
    (m) =>
      m.protocolMapper === 'saml-user-attribute-nameid-mapper' && m.config['mapper.nameid.format'] === format,
  );
  const nameId = subject ? userAttribute(subject.config['user.attribute'] ?? '') : undefined;
  const audiences = new Set([client.clientId]);
  const resolve = mappers.some((m) => m.protocolMapper === 'saml-audience-resolve-mapper');
  const roles: string[] = [];
  if (resolve || mappers.some((m) => m.protocolMapper === 'saml-role-list-mapper')) {
    const aliases = new Map<string, string>();
    for (const m of mappers) {
      if (m.protocolMapper === 'saml-hardcode-role-mapper' && m.config.role) roles.push(m.config.role);
      if (
        m.protocolMapper === 'saml-role-name-mapper' &&
        m.config.role &&
        m.config['new.role.name'] &&
        !aliases.has(m.config.role)
      )
        aliases.set(m.config.role, m.config['new.role.name']);
    }
    const permitted = await roleScope(dir, client, active);
    const clients = new Map<string, Client>();
    for (const role of await dir.roles(user.id)) {
      if (permitted && !permitted.has(role.id)) continue;
      let key = role.name;
      if (role.clientRole) {
        const owner = clients.get(role.containerId) ?? (await dir.get('client', role.containerId));
        clients.set(owner.id, owner);
        key = owner.clientId + '.' + role.name;
        if (resolve && owner.protocol === 'saml' && validUri(owner.clientId)) audiences.add(owner.clientId);
      }
      roles.push(aliases.get(key) ?? role.name);
    }
  }
  let result = await organizationAttributes(dir, user, mappers);
  for (const { protocolMapper: type, config: c } of mappers) {
    if (type === 'saml-audience-mapper') {
      const value = c['included.client.audience'] || c['included.custom.audience'];
      if (value && validUri(value)) audiences.add(value);
      continue;
    }
    const name = c['attribute.name'],
      key = c['user.attribute'] ?? '';
    if (!name) continue;
    let values: string[] = [];
    if (type === 'saml-role-list-mapper') values = roles;
    else if (type === 'saml-group-membership-mapper')
      values = (await sources.memberships()).map((g) => (c['full.path'] === 'true' ? g.path : g.name));
    else if (type === 'saml-user-attribute-mapper' && key) {
      const property = attributeOverride(user, key) ?? properties.get(key);
      values =
        property !== undefined && ['email', 'firstName', 'lastName', 'username'].includes(key)
          ? [property]
          : await sources.values(key, c['aggregate.attrs'] === 'true');
    } else {
      const value =
        type === 'saml-user-session-note-mapper'
          ? noteValue(notes, c.note)
          : type === 'saml-user-property-mapper'
            ? properties.get(key)
            : type === 'saml-hardcode-attribute-mapper'
              ? c['attribute.value']
              : undefined;
      if (value !== undefined) values = [value];
    }
    const split =
      (type === 'saml-role-list-mapper' || type === 'saml-group-membership-mapper') && c.single !== 'true';
    for (const group of split ? values.map((v) => [v]) : [values])
      result += attribute(name, group, c['friendly.name'], c['attribute.nameformat']);
  }
  const context = mappers.some((m) => m.protocolMapper === 'saml-authn-context-class-ref-mapper')
    ? verifiedContext(client, dir.realm, level, requestedContext)
    : undefined;
  return {
    authnContext:
      context && validUri(context) ? context : 'urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified',
    nameId: subject ? nameId : null,
    audiences: [...audiences].map((value) => '<saml:Audience>' + xml(value) + '</saml:Audience>').join(''),
    statement: result ? '<saml:AttributeStatement>' + result + '</saml:AttributeStatement>' : '',
  };
}
