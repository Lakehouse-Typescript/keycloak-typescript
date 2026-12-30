import { vcEnabled } from '../oidc/vc-config.js';
import { vcAdmin } from '../oidc/verifiable-credentials.js';
import { validatePasswordLists } from '../account/password-policy.js';
import { adminV2, type UserAccess, type AdminV2 } from './admin-v2-evaluation.js';
import { activeV2, provisionAdmin } from './admin-v2.js';
import { checkDefault } from '../claims/parameterized-scopes.js';
import { authorizedRoles } from '../oidc/oidc-claims.js';
import { targetsAdminApi } from './admin-client.js';
import { groupList, groupViews, groupCount, type GroupRights } from './group-views.js';
import { registryInstallation } from '../integrations/docker-installation.js';
import { flowConsole } from '../browser/flow-console.js';
import { validateImports } from '../ldap/ldap-validation.js';
import { userSearch } from './admin-user-search.js';
import { liveMembers } from '../ldap/ldap-membership.js';
import { ldapComponents, userStorage } from '../ldap/ldap-admin.js';
import {
  storageType,
  mapperType,
  providers as ldapProviders,
  publicProvider,
  type LdapAccess,
} from '../ldap/ldap-config.js';
import { SourceHost } from '../providers/trusted-hosts.js';
import { KeyCacheReset } from '../providers/provider-key-cache.js';
import { type LogoutBatch } from '../sessions/backchannel-logout.js';
import { recoveryAction } from '../authentication/recovery-config.js';
import { managementPath, managementPermissions, detachPermissions } from './admin-permissions.js';
import { allowGroupMove, ordinaryRole, delegated, isPolicyPreview, canPreview } from './admin-delegation.js';
import { typeView, replaceTypes } from '../clients/client-types.js';
import { workflowRoutes } from '../workflows/admin.js';
import { changeGroup, signal } from '../workflows/state.js';
import { registerNode, notifications } from '../clients/client-nodes.js';
import { policyView, policySettings } from '../clients/client-policies.js';
import { clientSecretOperation } from '../clients/client-secrets.js';
import {
  registrationPolicies,
  registrationPolicyType,
  changePolicy,
} from '../authentication/registration-policy.js';
import { importRealm, importResources, writeUser, removeGroup, removeClient } from '../realm/realm-import.js';
import { exportRealm, findGroup } from '../realm/realm-export.js';
import { availableScopes, evaluateScopes } from '../claims/scope-evaluation.js';
import { adjustRealmSessions } from '../sessions/session-policy.js';
import { initialAccess, registrationProviders, issueRegistration } from '../clients/client-registration.js';
import { convertDescription } from '../clients/client-description.js';
import { sessions, sessionCount, clientSessionStats, removeSignIn } from '../sessions/session-admin.js';
import { adminConsents, revokeConsent } from '../account/consent.js';
import { clientCertificates } from '../clients/client-certificates.js';
import {
  changeKeys,
  component,
  keyMetadata,
  keyTypes,
  makeProvider,
  ordered,
  providerType,
} from '../realm/realm-keys.js';
import { authorizationAdmin } from '../authz/admin.js';
import { editServer } from '../authz/store.js';
import { importSettings } from '../authz/policies.js';
import { spMetadata, previewSaml } from '../saml/saml.js';
import { federatedRoutes, linkedIdentities } from '../broker/federation.js';
import { providerRoutes } from '../providers/providers.js';
import { adminEmail } from '../mail/email-actions.js';
import { deliver, publicSmtp, smtpSettings, type MailDelivery } from '../mail/mail.js';
import { manageAuthentication } from '../browser/flow-admin.js';
import { actionEnabled, authentication, validateBindings } from '../browser/flows.js';
import { adminEvent, type Actor, type AdminChange, eventRoutes } from '../observability/events.js';
import { localization } from '../browser/localization.js';
import { organizations } from './organizations.js';
import { created, mappings, matches, noContent, setMappings, type Query } from './admin-helpers.js';
import {
  credentials,
  storePassword,
  adminPassword,
  moveCredential,
  publicCredential,
} from '../authentication/credentials.js';
import { profileMetadata, parseProfile, unmanaged, visibleUser } from '../account/user-profile.js';
import { assignments, changeScope, createScope, mapperRoute } from '../claims/scopes.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { DB } from '../database.js';
import {
  Directory,
  publicRealm,
  storedRealm,
  realmByName,
  realmSettings,
  type Client,
  type Group,
  type Role,
  type User,
  type Data,
} from '../model.js';
import { Tokens } from '../oidc/tokens.js';
import { fail, found, object, page, pagination, params, string } from '../http.js';

export async function authorize(
  req: FastifyRequest,
  db: DB,
  base: string,
  parts: string[],
  fineGrained = false,
) {
  const [realm, resource, , op] = parts;
  if (!req.headers.authorization) fail(401, 'Unauthorized');
  for (const name of new Set(['master', realm])) {
    if (!name) continue;
    const source = await realmByName(db, name);
    if (!source?.enabled) continue;
    const dir = new Directory(db, source);
    const issuer = base + '/realms/' + encodeURIComponent(name);
    const identity = await new Tokens(dir, issuer).resource(req);
    if (!identity) continue;
    if (!targetsAdminApi(identity.payload, issuer)) fail(401, 'Admin API audience and scope required');
    const actor: Actor & { groupRights?: GroupRights; userAccess?: UserAccess; scoped?: AdminV2 } = {
      realmId: source.id,
      clientId: identity.client.id,
      userId: identity.user.id,
      ipAddress: req.ip,
    };
    const roles = await authorizedRoles(dir, identity);
    if (name === 'master' && roles.some((r) => !r.clientRole && r.name === 'admin'))
      return { ...actor, allRealms: true };
    const management = await dir.byName('client', 'realm-management');
    if (name === realm && management) {
      const has = (permission: string) =>
        roles.some((r) => r.clientRole && r.containerId === management.id && r.name === permission);
      if (has('realm-admin')) return actor;
      if (
        resource === 'clients' &&
        parts[2] &&
        parts[2] === source.adminPermissionsClient?.id &&
        op === 'authz'
      ) {
        if (has('manage-realm') || (req.method === 'GET' && has('view-realm'))) return actor;
        fail(403, 'Forbidden');
      }
      const canViewGroups = has('view-users') || has('manage-users');
      const manage = has('manage-users');
      const groupRights: GroupRights = {
        access: {
          view: true,
          viewMembers: canViewGroups,
          manageMembers: manage,
          manage,
          manageMembership: manage,
        },
        realmRoles: has('view-realm') || has('manage-realm'),
        clientRoles: has('view-clients') || has('manage-clients'),
        ...(manage ? { mayMap: (role: Role) => ordinaryRole(dir, management, role) } : {}),
      };
      const reader = () => ({ ...actor, groupRights });
      if (resource === 'groups' && manage) {
        if (req.method === 'POST' && (!parts[2] || (op === 'children' && !parts[4]))) {
          if (parts[2] && object(req.body).id != null && !(await allowGroupMove(dir, management, parts[2])))
            fail(403, 'Forbidden');
          return actor;
        }
        if (parts[2] && !op && (req.method === 'PUT' || req.method === 'DELETE')) return actor;
      }
      if (req.method === 'GET') {
        if (
          resource === 'groups' &&
          (!parts[2] || parts[2] === 'count') &&
          !canViewGroups &&
          !activeV2(dir) &&
          has('query-groups')
        )
          return parts[2] === 'count' ? reader() : { ...actor, queryOnly: true };
        if (resource === 'default-groups' && !parts[2] && (has('view-realm') || has('manage-realm')))
          return canViewGroups ? reader() : { ...actor, queryOnly: true };
        const realmRole = (resource === 'roles' || resource === 'roles-by-id') && op === 'groups';
        const clientRole = resource === 'clients' && op === 'roles' && parts[5] === 'groups';
        if (realmRole || clientRole) {
          const allowed = clientRole
            ? has('view-clients') || has('manage-clients')
            : has('view-realm') || has('manage-realm');
          if (!allowed || (!canViewGroups && !has('query-groups'))) fail(403, 'Forbidden');
          return canViewGroups ? reader() : { ...actor, queryOnly: true };
        }
      }
      if (
        req.method === 'GET' &&
        resource === 'ui-ext' &&
        parts[2] === 'realms' &&
        op === 'names' &&
        (has('view-realm') || has('manage-realm'))
      )
        return actor;
      const administrator = {
        user: identity.user,
        client: identity.client,
        claims: identity.payload,
        roles: roles.map((r) => r.id),
        scope: typeof identity.payload.scope === 'string' ? identity.payload.scope : '',
      };
      const v2 = activeV2(dir) ? await adminV2(dir, administrator) : undefined;
      if (
        resource === 'users' &&
        req.method === 'GET' &&
        !canViewGroups &&
        (!parts[2] || parts[2] === 'count')
      ) {
        if (v2 && (has('query-users') || v2.allowed('Users', '', 'view')))
          return { ...actor, userAccess: v2.user };
        if (!fineGrained && has('query-users')) return { ...actor, queryOnly: true };
      }
      if (v2 && req.method === 'GET') {
        if (
          resource === 'clients' &&
          !has('manage-clients') &&
          !has('view-clients') &&
          !op &&
          (parts[2]
            ? v2.allowed('Clients', parts[2], 'view')
            : has('query-clients') || v2.allowed('Clients', '', 'view'))
        )
          return { ...actor, scoped: v2 };
        if (
          resource === 'organizations' &&
          !has('manage-organizations') &&
          !has('view-organizations') &&
          !op &&
          (!parts[2] || parts[2] === 'count') &&
          (has('query-organizations') || v2.allowed('Organizations', '', 'view'))
        )
          return { ...actor, scoped: v2 };
        if (resource === 'groups' && !canViewGroups) {
          groupRights.forGroup = (id) => ({
            view: v2.allowed('Groups', id, 'view'),
            viewMembers: v2.allowed('Groups', id, 'view-members'),
            manageMembers: v2.allowed('Groups', id, 'manage-members'),
            manage: v2.allowed('Groups', id, 'manage'),
            manageMembership: v2.allowed('Groups', id, 'manage-membership'),
          });
          if (
            (!parts[2] || parts[2] === 'count') &&
            !op &&
            (has('query-groups') || v2.allowed('Groups', '', 'view'))
          )
            return reader();
          if (parts[2] && op === 'children' && v2.allowed('Groups', parts[2], 'view')) return reader();
        }
      }
      if (v2 && resource === 'organizations' && parts[2] && parts[2] !== 'count' && !op) {
        if (req.method === 'GET' && v2.allowed('Organizations', parts[2], 'view')) return actor;
        if (req.method === 'PUT' && v2.allowed('Organizations', parts[2], 'manage')) return actor;
      }
      if (fineGrained || v2) {
        if (await delegated(dir, management, administrator, has, req, parts, groupRights, v2)) {
          if (v2 && resource === 'users' && req.method === 'GET' && !canViewGroups)
            return { ...reader(), userAccess: v2.user };
          return req.method === 'GET' ? reader() : actor;
        }
        if (managementPath(parts)) fail(403, 'Forbidden');
      }
      if (resource === 'client-policies' || resource === 'client-types') {
        if (has('manage-realm') || (req.method === 'GET' && has('view-realm'))) return actor;
        fail(403, 'Forbidden');
      }
      if (
        resource === 'credential-registrators' &&
        req.method === 'GET' &&
        (has('view-realm') || has('manage-realm'))
      )
        return actor;
      if (
        resource === 'users' &&
        op === 'disable-credential-types' &&
        req.method === 'PUT' &&
        has('manage-users')
      )
        return actor;
      if (resource === 'push-revocation' || resource === 'clear-keys-cache') {
        if (has('manage-realm')) return actor;
        fail(403, 'Forbidden');
      }
      if (
        resource === 'clients' &&
        ['client-secret', 'nodes', 'push-revocation', 'test-nodes-available'].includes(op ?? '')
      ) {
        if (has('manage-clients')) return actor;
        fail(403, 'Forbidden');
      }
      if (
        resource === 'clients-initial-access' ||
        resource === 'client-description-converter' ||
        (resource === 'clients' && op === 'registration-access-token')
      ) {
        if (
          has('manage-clients') ||
          (resource === 'clients-initial-access' && req.method === 'GET' && has('view-clients'))
        )
          return actor;
        fail(403, 'Forbidden');
      }
      if (resource === 'client-registration-policy') {
        if (has('view-realm') || has('manage-realm')) return actor;
        fail(403, 'Forbidden');
      }
      if (
        ((resource === 'sessions' && req.method === 'DELETE') ||
          (resource === 'logout-all' && req.method === 'POST') ||
          (resource === 'users' && op === 'logout' && req.method === 'POST')) &&
        has('manage-users')
      )
        return actor;
      if (
        resource === 'client-session-stats' &&
        req.method === 'GET' &&
        (has('view-realm') || has('manage-realm'))
      )
        return { ...actor, hideSessions: !(has('view-clients') || has('manage-clients')) };
      if (req.method === 'POST' && (resource === 'partialImport' || resource === 'partial-export')) {
        if (!has('manage-realm')) fail(403, 'Forbidden');
        if (resource === 'partial-export') {
          const q = params(req.query);
          if (q.exportClients === 'true' && !has('view-clients') && !has('manage-clients'))
            fail(403, 'Forbidden');
          if (
            q.exportGroupsAndRoles === 'true' &&
            !has('query-groups') &&
            !has('view-users') &&
            !has('manage-users')
          )
            fail(403, 'Forbidden');
        }
        return actor;
      }
      if (resource === 'users' && parts[2] === 'profile') {
        if (
          has('manage-realm') ||
          (req.method === 'GET' &&
            (has('view-realm') || has('query-users') || has('view-users') || has('manage-users')))
        )
          return actor;
        fail(403, 'Forbidden');
      }
      if (resource === 'user-storage') {
        if (has('manage-users') || (req.method === 'GET' && (has('query-users') || has('view-users'))))
          return actor;
        fail(403, 'Forbidden');
      }
      if (resource === 'testLDAPConnection' || resource === 'ldap-server-capabilities') {
        if (has('manage-realm')) return actor;
        fail(403, 'Forbidden');
      }
      if (resource === 'components' || resource === 'keys') {
        if (has('manage-realm') || (req.method === 'GET' && has('view-realm'))) return actor;
        fail(403, 'Forbidden');
      }
      if (resource === 'client-scopes' || resource === 'client-templates') {
        if (req.method === 'GET') {
          if (has('view-clients') || has('manage-clients')) return actor;
          if (!parts[2] && has('query-clients')) return { ...actor, queryOnly: true };
        } else if (has('manage-clients') && has('manage-realm')) return actor;
        fail(403, 'Forbidden');
      }
      if (resource === 'clients' && op === 'certificates') {
        if (
          has('manage-clients') ||
          (has('view-clients') &&
            (req.method === 'GET' || (req.method === 'POST' && parts[5] === 'download')))
        )
          return actor;
        fail(403, 'Forbidden');
      }
      if (resource === 'clients' && op === 'authz') {
        if (isPolicyPreview(req, parts)) {
          if (await canPreview(dir, req, parts[2]!, has)) return actor;
          fail(403, 'Forbidden');
        }
        if (has('manage-authorization') || (has('view-authorization') && req.method === 'GET')) return actor;
        fail(403, 'Forbidden');
      }
      if (resource === 'testSMTPConnection' && req.method === 'POST' && has('manage-realm')) return actor;
      if (
        resource === 'users' &&
        req.method === 'PUT' &&
        op &&
        ['send-verify-email', 'execute-actions-email', 'reset-password-email'].includes(op) &&
        has('manage-users')
      )
        return actor;
      if (
        (resource === 'events' || resource === 'admin-events') &&
        (has('manage-events') || (req.method === 'GET' && has('view-events')))
      )
        return actor;
      if (
        (resource === 'authentication' ||
          (resource === 'ui-ext' && parts[2] === 'authentication-management' && req.method === 'GET')) &&
        (has('manage-realm') || (req.method === 'GET' && has('view-realm')))
      )
        return actor;
      if (resource === 'localization' && (has('manage-realm') || (req.method === 'GET' && has('view-realm'))))
        return actor;
      const manageProviders = has('manage-identity-providers');
      const viewProviders = manageProviders || has('view-identity-providers');
      if (
        resource === 'users' &&
        op === 'federated-identity-links' &&
        params(req.query).linked === 'false' &&
        (!has('manage-users') || !viewProviders)
      )
        fail(403, 'Forbidden');
      if (resource === 'users' && op === 'vc' && has('manage-users')) return actor;
      if (resource === 'users' && op === 'consents' && req.method === 'DELETE' && has('manage-users'))
        return actor;
      if (resource === 'users' && op === 'federated-identity' && has('manage-users')) return actor;
      if (
        resource === 'identity-provider' &&
        (req.method === 'GET' && parts[4] !== 'reload-keys' ? viewProviders : manageProviders)
      ) {
        return { ...actor, hideLinks: !(has('view-organizations') || has('manage-organizations')) };
      }
      if (resource === 'organizations') {
        const manage = has('manage-organizations');
        const view = manage || has('view-organizations');
        if (parts[3] === 'identity-providers') {
          if (req.method === 'GET' ? view && viewProviders : manage && manageProviders) return actor;
          fail(403, 'Forbidden');
        }
        const members = parts.includes('members');
        const invitations =
          parts[3] === 'invitations' ||
          (parts[3] === 'members' &&
            req.method === 'POST' &&
            ['invite-user', 'invite-existing-user'].includes(parts[4] ?? ''));
        if (invitations) {
          if (!manage) fail(403, 'Forbidden');
          return actor;
        }
        if (req.method === 'GET') {
          if (view && (!members || has('view-users') || has('manage-users'))) return actor;
          if (has('query-organizations') && (!parts[2] || parts[2] === 'count'))
            return { ...actor, queryOnly: true };
        } else if (
          manage &&
          (!members || has('manage-users')) &&
          !parts.includes('role-mappings') &&
          (req.method !== 'DELETE' || parts.length !== 3 || has('manage-users'))
        )
          return actor;
      }
      if (req.method === 'GET') {
        if (
          (!resource || ['roles', 'roles-by-id'].includes(resource)) &&
          (has('view-realm') || has('manage-realm'))
        )
          return actor;
        if (
          resource === 'clients' &&
          (op === 'user-sessions' || op === 'offline-sessions') &&
          (has('view-clients') || has('manage-clients'))
        )
          return { ...actor, hideSessions: !(has('view-users') || has('manage-users')) };
        if (
          resource === 'clients' &&
          op !== 'client-secret' &&
          (op !== 'available-client-scopes' || has('manage-clients')) &&
          (op !== 'evaluate-scopes' ||
            parts[4] === 'protocol-mappers' ||
            parts[4] === 'scope-mappings' ||
            has('view-users') ||
            has('manage-users')) &&
          (has('view-clients') || has('manage-clients'))
        )
          return actor;
        if (
          ['users', 'groups', 'group-by-path'].includes(resource ?? '') &&
          (has('view-users') || has('manage-users'))
        )
          return reader();
      }
    }
    fail(403, 'Forbidden');
  }
  fail(401, 'Unauthorized');
}
export async function admin(
  req: FastifyRequest,
  reply: FastifyReply,
  db: DB,
  base: string,
  parts: string[],
  mailDelivery?: MailDelivery,
  origins: ReadonlySet<string> = new Set(),
  typesEnabled = false,
  fineGrained = false,
  logoutBatch?: LogoutBatch,
  sectorOrigins?: ReadonlySet<string>,
  ldap?: LdapAccess,
) {
  // Start with a locking read so concurrent parent changes see the latest tree,
  // including under MySQL's repeatable-read isolation.
  if (req.headers.authorization && req.method !== 'GET' && parts[1] === 'groups' && parts[0])
    await db('realms').where({ name: parts[0] }).forUpdate().first('id');
  const actor = await authorize(req, db, base, parts, fineGrained);
  if ('queryOnly' in actor && actor.queryOnly) return parts[2] === 'count' ? 0 : [];
  if ('hideSessions' in actor && actor.hideSessions) return [];
  if (
    req.method === 'GET' &&
    parts.length === 4 &&
    parts[1] === 'ui-ext' &&
    parts[2] === 'realms' &&
    parts[3] === 'names'
  ) {
    const q = params(req.query);
    const rows = db('realms').select('name', 'settings').orderBy('name');
    if (!('allRealms' in actor && actor.allRealms)) rows.where({ id: actor.realmId });
    const search = q.search?.toLowerCase() ?? '';
    return page(
      (await rows)
        .filter((r) => r.name.toLowerCase().includes(search))
        .map((r) => ({ name: r.name, displayName: JSON.parse(r.settings).displayName })),
      q,
      10,
    );
  }
  const change: AdminChange = {};
  const result = await dispatch(
    req,
    reply,
    db,
    base,
    parts,
    actor.userId,
    change,
    mailDelivery,
    !('hideLinks' in actor && actor.hideLinks),
    origins,
    typesEnabled,
    fineGrained,
    logoutBatch,
    sectorOrigins,
    ldap,
    actor.groupRights,
    'userAccess' in actor ? actor.userAccess : undefined,
    'scoped' in actor ? actor.scoped : undefined,
  );
  if (req.method !== 'GET' && parts[0] && !(req.method === 'DELETE' && parts.length === 1)) {
    const realm = await realmByName(db, parts[0]);
    if (realm) await adminEvent(db, realm, actor, req, reply, parts.slice(1), change);
  }
  return result;
}
async function dispatch(
  req: FastifyRequest,
  reply: FastifyReply,
  db: DB,
  base: string,
  parts: string[],
  actorId: string,
  change: AdminChange,
  mailDelivery?: MailDelivery,
  showProviderLinks = true,
  origins: ReadonlySet<string> = new Set(),
  typesEnabled = false,
  fineGrained = false,
  logoutBatch?: LogoutBatch,
  sectorOrigins?: ReadonlySet<string>,
  ldap?: LdapAccess,
  rights?: GroupRights,
  userAccess?: UserAccess,
  scoped?: AdminV2,
) {
  const [realm, resource, id, op, child, more, extra, target] = parts;
  if (realm && (resource === 'events' || resource === 'admin-events')) {
    const dir = new Directory(db, found(await realmByName(db, realm), 'Realm'));
    return eventRoutes(dir, req, reply, parts.slice(1));
  }
  const get = req.method === 'GET',
    put = req.method === 'PUT',
    post = req.method === 'POST',
    del = req.method === 'DELETE';
  const q = params(req.query),
    url = base + '/admin/realms' + parts.map((x) => '/' + encodeURIComponent(x)).join('');
  const body = () => object(req.body);
  const updater = { userId: actorId, host: new SourceHost(req.ip) };
  if (!typesEnabled && post && (!realm || resource === 'partialImport')) {
    const clients = body().clients;
    if (Array.isArray(clients) && clients.some((c) => object(c).type != null))
      fail(400, 'Enable client-types to import typed clients');
  }
  if (!realm) {
    if (get)
      return (await db('realms').select('id', 'name', 'settings').orderBy('name')).map((r) => ({
        ...JSON.parse(r.settings),
        smtpServer: publicSmtp(JSON.parse(r.settings).smtpServer),
        realm: r.name,
        id: r.id,
      }));
    if (post) {
      const data = body();
      if (data.smtpServer) {
        const smtp = { ...object(data.smtpServer) };
        for (const key of ['password', 'authTokenClientSecret'])
          if (smtp[key] === '**********') delete smtp[key];
        data.smtpServer = smtp;
      }
      const dir = await importRealm(db, data, { typesEnabled, sectorOrigins, updater, fineGrained });
      return created(reply, url, dir.realm.realm);
    }
    fail(405, 'Method not allowed');
  }
  const typeWrite =
    (resource === 'client-types' && put) ||
    (resource === 'authentication' && (put || post || del)) ||
    (!resource && put) ||
    (resource === 'partialImport' && post) ||
    (resource === 'clients' && !op && (put || post) && body().type != null);
  const info = found(await realmByName(db, realm, typeWrite), 'Realm'),
    dir = new Directory(db, info, logoutBatch, sectorOrigins, updater, ldap);
  if (
    resource === 'user-storage' ||
    resource === 'testLDAPConnection' ||
    resource === 'ldap-server-capabilities'
  )
    return userStorage(dir, req, reply, parts, q);
  if (managementPath(parts)) {
    if (!fineGrained) fail(501, 'Feature not enabled', 'Feature not enabled');
    return managementPermissions(dir, parts, req.method, req.body);
  }
  if (resource === 'workflows')
    return workflowRoutes(
      dir,
      req,
      reply,
      parts.slice(2),
      q,
      url,
      base + '/realms/' + encodeURIComponent(realm),
    );
  if (resource === 'credential-registrators' && get && !id) {
    const state = await authentication(db, info.id);
    return ['CONFIGURE_TOTP', 'webauthn-register', 'webauthn-register-passwordless', recoveryAction].filter(
      (alias) => actionEnabled(state, alias),
    );
  }
  if (resource === 'clear-keys-cache' && post && !id) {
    reply.code(204);
    return new KeyCacheReset(info.id);
  }
  if (resource === 'push-revocation' && post && !id) return notifications(dir);
  if (resource === 'client-types' && !id && (get || put)) {
    if (!typesEnabled) fail(501, 'Feature not enabled', 'Feature not enabled');
    if (get) return typeView(info);
    await replaceTypes(dir, body());
    return noContent(reply);
  }
  if (resource === 'client-policies' && (id === 'policies' || id === 'profiles') && !op) {
    if (get) return policyView(info, id, q['include-global-' + id] === 'true');
    if (!put) fail(405, 'Method not allowed');
    const row = await db('realms').where({ id: info.id }).forUpdate().first();
    const current = JSON.parse(row.settings);
    const next = policySettings(
      { [id === 'profiles' ? 'clientProfiles' : 'clientPolicies']: body() },
      {
        clientProfiles: current.clientProfiles ?? { profiles: [] },
        clientPolicies: current.clientPolicies ?? { policies: [] },
      },
    );
    await db('realms')
      .where({ id: info.id })
      .update({ settings: JSON.stringify({ ...current, ...next }) });
    return noContent(reply);
  }
  const registrationIssuer = base + '/realms/' + encodeURIComponent(realm);
  if (resource === 'clients-initial-access' && !op)
    return initialAccess(dir, registrationIssuer, req, reply, id);
  if (resource === 'client-registration-policy' && id === 'providers' && get && !op)
    return registrationProviders(dir);
  if (resource === 'client-description-converter' && post && !id) return convertDescription(req.body);
  if (resource === 'partialImport' && post && !id) return importResources(dir, body(), true);
  if (resource === 'partial-export' && post && !id)
    return exportRealm(dir, q.exportClients === 'true', q.exportGroupsAndRoles === 'true');
  if (resource === 'group-by-path' && get && id)
    return (
      await groupViews(dir, [await findGroup(dir, parts.slice(2).join('/'))], { counts: true, rights })
    )[0];
  if (resource === 'keys' && get && !id) return keyMetadata(info);
  if (resource === 'components') {
    const policies = await registrationPolicies(dir);
    const ldapList = await ldapProviders(dir, !get);
    if (!id && get)
      return [
        ...ordered(info.signing).map((r) => component(info, r)),
        ...policies,
        ...ldapList.flatMap((p) => [publicProvider(p), ...p.mappers]),
      ].filter(
        (c) =>
          (!q.parent || q.parent === c.parentId) &&
          (!q.type || q.type === c.providerType) &&
          (!q.providerId || q.providerId === c.providerId) &&
          (!q.name || q.name === c.name),
      );
    if (
      (id && ldapList.some((p) => p.id === id || p.mappers.some((m) => m.id === id))) ||
      (!id && post && (body().providerType === storageType || body().providerType === mapperType))
    )
      return ldapComponents(dir, req, reply, parts, q, url, ldapList);
    const rule = policies.find((p) => p.id === id);
    if (rule && get && !op) return rule;
    if (!op && ((!id && post && body().providerType === registrationPolicyType) || (rule && (put || del)))) {
      const result = await changePolicy(dir, del ? null : body(), id);
      return post ? created(reply, url, result) : noContent(reply);
    }
    if (id && get) {
      const current = found(
        info.signing.find((r) => r.id === id),
        'Component',
      );
      if (!op) return component(info, current);
      if (op === 'sub-component-types' && !child) {
        if (!q.type) fail(400, 'Missing component type');
        if (q.type !== providerType) fail(404, 'Unknown component type');
        return keyTypes;
      }
    }
    if (!op && ((post && !id) || (id && (put || del)))) {
      const data = del ? {} : body();
      if (
        (post && data.providerType !== providerType) ||
        (data.providerType !== undefined && data.providerType !== providerType) ||
        (data.parentId !== undefined && data.parentId !== info.id)
      )
        fail(400, 'Invalid component type or parent');
      const { result } = await changeKeys(db, info, async (keys) => {
        const current = id
          ? found(
              keys.find((r) => r.id === id),
              'Component',
            )
          : undefined;
        if (del && current) {
          keys.splice(keys.indexOf(current), 1);
          return current.id;
        }
        const provider = await makeProvider(info.realm, data, current);
        if (current) keys[keys.indexOf(current)] = provider;
        else keys.push(provider);
        return provider.id;
      });
      return post ? created(reply, url, result) : noContent(reply);
    }
    fail(404, 'Unknown component endpoint');
  }
  if (!resource) {
    if (get) return publicRealm(info);
    if (put) {
      if (body().realm !== undefined && body().realm !== realm) fail(400, 'Realm rename requires migration');
      const settings = realmSettings(body(), info);
      if (!vcEnabled(db)) settings.verifiableCredentialsEnabled = info.verifiableCredentialsEnabled;
      if (body().passwordPolicy !== undefined) await validatePasswordLists(db, settings.passwordPolicy);
      if (settings.adminPermissionsEnabled && !info.adminPermissionsEnabled)
        Object.assign(settings, { adminPermissionsClient: await provisionAdmin(dir) });
      validateBindings(await authentication(db, info.id, true), settings);
      if (realm === 'master' && !settings.enabled) fail(400, 'Master realm must remain enabled');
      await db('realms')
        .where({ id: info.id })
        .update({ settings: JSON.stringify(storedRealm({ ...info, ...settings })) });
      await adjustRealmSessions(db, info, { ...info, ...settings });
      return noContent(reply);
    }
    if (del) {
      if (realm === 'master') fail(400, 'Master realm must remain available');
      await db('realms').where({ id: info.id }).del();
      return noContent(reply);
    }
  }
  if (
    resource &&
    ['default-groups', 'default-default-client-scopes', 'default-optional-client-scopes'].includes(resource)
  ) {
    const kind = resource === 'default-groups' ? 'group' : 'scope';
    const assignment =
      kind === 'group' ? 'group' : resource === 'default-default-client-scopes' ? 'default' : 'optional';
    if (get && !id && kind === 'group')
      return groupViews(dir, await dir.assigned('group', 'group'), { brief: true });
    if (get && !id) return dir.assigned(kind, assignment);
    if (id && !op && (put || del)) {
      if (put && assignment === 'default') checkDefault(await dir.get('scope', id));
      else await dir.get(kind, id);
      if (put) await db('realm_assignments').insert({ target: id, assignment }).onConflict('target').merge();
      else await db('realm_assignments').where({ target: id, assignment }).delete();
      return noContent(reply);
    }
  }
  if (resource === 'testSMTPConnection' && post && !id) {
    const actor = await db('entities').where({ id: actorId, kind: 'user' }).first();
    if (!actor?.email) fail(500, 'The administrator needs an email address');
    let settings = body();
    if (typeof settings.config === 'string') {
      try {
        settings = object(JSON.parse(settings.config));
      } catch {
        fail(400, 'Invalid SMTP configuration');
      }
    }
    const smtpServer = smtpSettings(settings, info.smtpServer);
    await deliver(
      { ...info, smtpServer },
      actor.email,
      'SMTP test',
      'Your email configuration works.',
      '<p>Your email configuration works.</p>',
      mailDelivery ? { ...mailDelivery, sender: undefined } : undefined,
    );
    return noContent(reply);
  }
  if (resource === 'client-session-stats' && get && !id) return clientSessionStats(dir);
  if (resource === 'logout-all' && post && !id) {
    await db('sessions').where({ realm: info.id }).del();
    return { successRequests: [], failedRequests: [] };
  }
  if (resource === 'sessions' && id && del && !op) {
    if (!(await removeSignIn(dir, id, q.isOffline === 'true'))) fail(404, 'Session not found');
    return noContent(reply);
  }
  if (resource === 'ui-ext' && id === 'authentication-management' && get)
    return flowConsole(dir, parts.slice(3), q);
  if (resource === 'ui-ext' && id === 'info' && get) return { userProfileProvidersEnabled: true };
  if (resource === 'authentication') return manageAuthentication(dir, req, reply, parts.slice(2), base);
  if (resource === 'attack-detection' && id === 'brute-force' && op === 'users') {
    if (child) {
      const user = await dir.get('user', child);
      if (get) return dir.status(user.id);
      if (del) {
        await db('login_failures').where({ user_id: user.id }).del();
        return noContent(reply);
      }
    } else if (del) {
      await db('login_failures').whereIn('user_id', dir.table('user').select('id')).del();
      return noContent(reply);
    }
  }
  if (resource === 'users' || (get && resource === 'ui-ext' && id === 'brute-force-user')) {
    if (id === 'profile') {
      if (!op && get) return info.profile;
      if (op === 'metadata' && !child && get) return profileMetadata(info, 'admin', '', false);
      if (!op && put) {
        const config = parseProfile(body());
        await db('realms')
          .where({ id: info.id })
          .update({ user_profile: JSON.stringify(config) });
        return config;
      }
      fail(404, 'Unknown profile endpoint');
    }
    if (!id || id === 'count' || resource === 'ui-ext') {
      if (get) {
        if (resource === 'users') {
          const result = await userSearch(dir, q, id === 'count', userAccess);
          if (userAccess && typeof result !== 'number')
            return Promise.all(
              result.map(async (user) => ({ ...visibleUser(info, user), access: await userAccess(user.id) })),
            );
          return typeof result === 'number' ? result : result.map((user) => visibleUser(info, user));
        }
        const exact = q.exact === 'true';
        const users = (await dir.list('user')).filter(
          (u) =>
            !u.serviceAccountClientId &&
            ['username', 'email', 'firstName', 'lastName'].every((key) =>
              matches(u[key as 'username' | 'email' | 'firstName' | 'lastName'], q[key], exact),
            ) &&
            (!q.enabled || String(u.enabled) === q.enabled) &&
            (!q.emailVerified || String(u.emailVerified) === q.emailVerified) &&
            (!q.search || [u.username, u.email, u.firstName, u.lastName].some((v) => matches(v, q.search))),
        );
        return Promise.all(
          page(users, q).map(async (user) => ({
            ...visibleUser(info, user),
            access: { manage: true },
            bruteForceStatus: await dir.status(user.id),
          })),
        );
      }
      if (post && !id) return created(reply, url, (await writeUser(dir, body())).id);
    }
    if (!id) fail(405, 'Method not allowed');
    if (put && !op) {
      const data = body();
      const row = found(await dir.table('user').where({ id }).forUpdate().first(), 'user');
      const previous: User = JSON.parse(row.data);
      if (
        previous.serviceAccountClientId &&
        data.username !== undefined &&
        data.username !== previous.username
      )
        fail(400, 'Service account names are managed by the client');
      const updated = await writeUser(dir, data, previous);
      if (previous.enabled !== updated.enabled)
        change.details = {
          previous_enabled: String(previous.enabled),
          updated_enabled: String(updated.enabled),
        };
      if (data.enabled === true && (!previous.enabled || (await dir.status(id)).disabled))
        change.clearedFailure = !!(await db('login_failures').where({ user_id: id }).del());
      return noContent(reply);
    }
    const local = await dir.get('user', id);
    const user = get && local.federationLink ? (await validateImports(dir, [local]))[0] : local;
    if (!user) {
      // Return the response normally so the transaction commits removal of the stale import.
      reply.code(404);
      return { errorMessage: 'User not found' };
    }
    if (op === 'vc' && !extra) return vcAdmin(dir, user, req, reply, child, more);
    if (op === 'consents') {
      if (get && !child) return adminConsents(dir, user);
      if (del && child && !more) {
        const app = found(await dir.byName('client', child), 'Client');
        if (!(await revokeConsent(dir, user, app))) fail(404, 'Consent not found');
        return noContent(reply);
      }
      fail(404, 'Unknown consent operation');
    }
    if (op === 'federated-identity' || op === 'federated-identity-links')
      return federatedRoutes(dir, user, req, reply, parts.slice(3), q);
    if (
      put &&
      !child &&
      op &&
      ['send-verify-email', 'execute-actions-email', 'reset-password-email'].includes(op)
    ) {
      await adminEmail(
        new Tokens(dir, base + '/realms/' + encodeURIComponent(realm), mailDelivery),
        req,
        user,
        op,
      );
      return noContent(reply);
    }
    if (op === 'groups' && child === 'count' && get)
      return { count: (await dir.targets(id, 'group')).filter((g) => matches(g.name, q.search)).length };
    if (op === 'configured-user-storage-credential-types' && get)
      return user.federationLink ? ['password'] : [];
    if (op === 'credentials') {
      if (get && !child) return credentials(db, id);
      if (!child) fail(400, 'Expected a credential ID');
      const key = publicCredential(db, id, child);
      if (del && !more) {
        if (!(await key.del())) fail(404, 'Credential not found');
        await dir.logout(id);
        return noContent(reply);
      }
      if (put && more === 'userLabel') {
        const label = string(req.body, 'credential label');
        if (!(await key.update({ label }))) fail(404, 'Credential not found');
        return noContent(reply);
      }
      if (post && (more === 'moveToFirst' || (more === 'moveAfter' && extra))) {
        await moveCredential(db, id, child, more === 'moveAfter' ? extra : undefined);
        return noContent(reply);
      }
    }
    if (op === 'disable-credential-types' && put) {
      if (!Array.isArray(req.body) || req.body.some((v) => typeof v !== 'string'))
        fail(400, 'Invalid credential types');
      const removed = await db('credentials')
        .where({ user_id: id })
        .whereNot({ type: 'ldap-password' })
        .whereIn('type', req.body)
        .del();
      if (removed) await dir.logout(id);
      return noContent(reply);
    }
    if (op === 'unmanagedAttributes' && get) return unmanaged(info, user);
    if (!op) {
      if (get) {
        const identities = await linkedIdentities(dir, id);
        return {
          ...visibleUser(info, user),
          ...(userAccess ? { access: await userAccess(id) } : {}),
          ...(identities.length ? { federatedIdentities: identities } : {}),
          ...(q.userProfileMetadata === 'true'
            ? { userProfileMetadata: profileMetadata(info, 'admin', '', true, false, user) }
            : {}),
        };
      }
      if (del) {
        if (user.serviceAccountClientId) fail(400, 'Manage service accounts through clients');
        await dir.deleteUsers([id]);
        return noContent(reply);
      }
    }
    if (op === 'logout' && post && !child) {
      await dir.logout(id, true);
      return noContent(reply);
    }
    if (op === 'sessions' && get && !child) return sessions(dir, { user_id: id });
    if (op === 'offline-sessions' && get && child && !more) {
      await dir.get('client', child);
      return sessions(dir, { user_id: id, client_id: child }, true);
    }
    if (op === 'reset-password' && put && !child) {
      const credential = body();
      if (user.serviceAccountClientId || (credential.type && credential.type !== 'password'))
        fail(400, 'Expected a password credential');
      const actions = new Set(user.requiredActions);
      await storePassword(db, id, await adminPassword(db, user, credential.value, dir.realm.passwordPolicy));
      if (credential.temporary) actions.add('UPDATE_PASSWORD');
      else actions.delete('UPDATE_PASSWORD');
      await dir
        .table('user')
        .where({ id })
        .update({
          data: JSON.stringify({ ...user, requiredActions: [...actions] }),
        });
      await dir.logout(id);
      return noContent(reply);
    }
    if (op === 'groups' && !more) {
      if (get && !child)
        return groupViews(
          dir,
          page(
            (await dir.targets(id, 'group')).filter((g) => matches(g.name, q.search)),
            q,
          ),
          { brief: q.briefRepresentation?.toLowerCase() !== 'false', rights },
        );
      if ((put || del) && child) {
        const group = await dir.get('group', child);
        if (await changeGroup(dir, id, child, del))
          await signal(
            dir,
            del ? 'user-group-membership-removed' : 'user-group-membership-added',
            id,
            group.path,
          );
        return noContent(reply);
      }
    }
    if (op === 'role-mappings') return mappings(dir, req, reply, id, child, more, extra);
  }
  if (resource === 'identity-provider')
    return providerRoutes(
      new Tokens(dir, registrationIssuer, mailDelivery, origins),
      req,
      reply,
      parts.slice(2),
      url,
      q,
      showProviderLinks,
    );
  if (resource === 'localization') return localization(dir, req, reply, parts.slice(2), q);
  if (resource === 'organizations')
    return organizations(
      new Tokens(dir, base + '/realms/' + encodeURIComponent(realm), mailDelivery),
      req,
      reply,
      parts.slice(2),
      url,
      q,
      scoped,
    );
  if (resource === 'groups') {
    if (get && !id) return groupList(dir, q, rights);
    if (get && id === 'count' && !op) return groupCount(dir, q, rights);
    if (post && (!id || (op === 'children' && !child))) {
      const data = body();
      string(data.name, 'name');
      const parent = id ? await dir.get('group', id) : undefined;
      if (data.id != null) {
        const previous = await dir.get('group', string(data.id, 'id'));
        if (previous.parentId !== parent?.id) await dir.group({}, parent, previous);
        return noContent(reply);
      }
      return created(reply, base + '/admin/realms/' + realm + '/groups', (await dir.group(data, parent)).id);
    }
    if (!id) fail(405, 'Method not allowed');
    const group = await dir.get('group', id);
    if (!op) {
      if (get) return (await groupViews(dir, [group], { counts: true, admin: true, rights }))[0];
      if (put) {
        const data = body();
        if (data.id != null && data.id !== id) fail(400, 'Invalid group id');
        string(data.name, 'name');
        await dir.group(
          { ...data, description: data.description ?? null },
          group.parentId ? await dir.get('group', group.parentId) : undefined,
          group,
        );
        return noContent(reply);
      }
      if (del) {
        await removeGroup(dir, id);
        return noContent(reply);
      }
    }
    if (op === 'children' && !child && get) return groupList(dir, q, rights, id);
    if (op === 'members' && get && !child) return members(dir, group, q);
    if (op === 'role-mappings') return mappings(dir, req, reply, id, child, more, extra);
  }
  if (resource === 'client-scopes' || resource === 'client-templates') {
    if (!id) {
      if (get) return dir.list('scope');
      if (post) return created(reply, url, (await createScope(dir, body())).id);
      fail(405, 'Method not allowed');
    }
    const scope = await dir.get('scope', id);
    if (op === 'protocol-mappers') return mapperRoute(dir, req, reply, scope, url, child, more);
    if (op === 'scope-mappings') return mappings(dir, req, reply, id, child, more, extra);
    if (!op) {
      if (get) return scope;
      if (put || del) {
        await changeScope(dir, scope, put ? body() : undefined);
        return noContent(reply);
      }
    }
  }
  if (resource === 'clients') {
    if (!id) {
      if (get)
        return page(
          (await dir.list('client'))
            .filter((c) => !scoped || scoped.allowed('Clients', c.id, 'view'))
            .filter((c) => matches(c.clientId, q.clientId, q.search !== 'true'))
            .map((c) => clientView(c, scoped)),
          q,
        );
      if (post && !typesEnabled && body().type != null)
        fail(400, 'Enable client-types to create typed clients');
      if (post) return created(reply, url, (await writeClient(dir, body())).id);
      fail(405, 'Method not allowed');
    }
    const client = await dir.get('client', id);
    if (op === 'nodes' && ((post && !child) || (del && child && !more))) {
      await registerNode(dir, id, del ? child : body().node, del);
      return noContent(reply);
    }
    if (!child && ((op === 'push-revocation' && post) || (op === 'test-nodes-available' && get)))
      return notifications(dir, client, get);
    if (op === 'registration-access-token' && post && !child)
      return issueRegistration(dir, registrationIssuer, client);
    if (op === 'certificates' && child && !extra) return clientCertificates(dir, client, req, child, more);
    if (op === 'authz' && child === 'resource-server')
      return authorizationAdmin(dir, client, req, reply, parts.slice(5), registrationIssuer);
    if (
      get &&
      client.protocol === 'docker-v2' &&
      op === 'installation' &&
      child === 'providers' &&
      more &&
      !extra
    )
      return registryInstallation(dir, client, registrationIssuer, reply, more);
    if (get && client.protocol === 'saml') {
      const tokens = new Tokens(dir, base + '/realms/' + encodeURIComponent(realm));
      if (op === 'installation' && child === 'providers' && more === 'saml-sp-descriptor' && !extra)
        return reply.type('text/plain; charset=utf-8').send(spMetadata(tokens, client));
      if (op === 'evaluate-scopes' && child === 'generate-example-saml-response' && !more) {
        if (!q.userId) fail(404, 'No userId provided');
        const [subject] = await validateImports(dir, [await dir.get('user', q.userId)]);
        const xml = await previewSaml(tokens, client, found(subject, 'User'));
        return reply.type('application/json; charset=utf-8').send(JSON.stringify(xml));
      }
    }
    if (get && op === 'available-client-scopes' && !child) return availableScopes(dir);
    if (get && op === 'evaluate-scopes')
      return evaluateScopes(dir, client, base + '/realms/' + encodeURIComponent(realm), parts.slice(4), q);
    if (op === 'protocol-mappers') return mapperRoute(dir, req, reply, client, url, child, more);
    if (op === 'scope-mappings') return mappings(dir, req, reply, id, child, more, extra);
    if (op === 'default-client-scopes' || op === 'optional-client-scopes')
      return assignments(dir, req, reply, client, op === 'optional-client-scopes', child);
    if (op === 'roles')
      return roles(dir, req, reply, url, q, child, more, extra, client, false, target, rights);
    if (!op) {
      if (get) return clientView(client, scoped);
      if (put) {
        await writeClient(dir, body(), client);
        return noContent(reply);
      }
      if (del) {
        await removeClient(dir, client);
        return noContent(reply);
      }
    }
    if (
      op === 'client-secret' &&
      !more &&
      ((!child && (get || post)) || (child === 'rotated' && (get || del)))
    ) {
      const result = await clientSecretOperation(dir, id, child === 'rotated', req.method);
      return result ?? noContent(reply);
    }
    if (op === 'service-account-user' && get && !child) {
      if (!client.serviceAccountsEnabled) fail(400, 'Service account disabled');
      return visibleUser(
        info,
        found(
          await dir.byName('user', 'service-account-' + client.clientId.toLowerCase()),
          'Service account',
        ),
      );
    }
    if ((op === 'user-sessions' || op === 'offline-sessions') && get && !child)
      return sessions(dir, { client_id: id }, op === 'offline-sessions', q);
    if ((op === 'session-count' || op === 'offline-session-count') && get && !child)
      return sessionCount(dir, id, op === 'offline-session-count');
  }
  if (resource === 'roles' || resource === 'roles-by-id')
    return roles(dir, req, reply, url, q, id, op, child, undefined, resource === 'roles-by-id', more, rights);
  fail(404, 'Unknown admin endpoint');
}
async function members(dir: Directory, target: Group | Role, q: Query) {
  const { start, limit } = pagination(q, 100);
  if (!limit) return [];
  const end = Math.min(start + limit, Number.MAX_SAFE_INTEGER);
  const local = await dir
    .table('user')
    .whereIn('id', dir.db('links').where({ target: target.id }).select('source'))
    .orderBy('name')
    .limit(end)
    .select('id', 'data');
  const users = new Map<string, User>(local.map((row) => [row.id, JSON.parse(row.data)]));
  await liveMembers(dir, target, users, end);
  const selected = [...users.values()].slice(start);
  return (await validateImports(dir, selected)).map((user) => visibleUser(dir.realm, user));
}
async function roles(
  dir: Directory,
  req: FastifyRequest,
  reply: FastifyReply,
  url: string,
  q: Query,
  name?: string,
  op?: string,
  child?: string,
  client?: Client,
  byId = false,
  target?: string,
  rights?: GroupRights,
) {
  const container = client?.id ?? dir.realm.id;
  if (!name && !byId) {
    if (req.method === 'GET')
      return page(
        (await dir.list('role', container)).filter((r) => matches(r.name, q.search)),
        q,
      );
    if (req.method === 'POST') return created(reply, url, (await dir.role(object(req.body), client)).name);
  }
  if (!name) fail(405, 'Method not allowed');
  const role = byId ? await dir.get('role', name) : found(await dir.byName('role', name, container), 'Role');
  if (!op) {
    if (req.method === 'GET') return role;
    if (dir.realm.defaultRole?.id === role.id) fail(400, 'Default role is managed by the realm');
    if (req.method === 'PUT') {
      await dir.role(object(req.body), client, role);
      return noContent(reply);
    }
    if (req.method === 'DELETE') {
      await detachPermissions(dir, [{ kind: 'role', id: role.id }]);
      await dir.table('role').where({ id: role.id }).del();
      return noContent(reply);
    }
  }
  if (op === 'users' && req.method === 'GET') return members(dir, role, q);
  if (op === 'groups' && req.method === 'GET') {
    const rows = await dir
      .table('group')
      .whereIn('id', dir.db('links').where({ target: role.id }).select('source'))
      .orderBy('name');
    if (rights && role.clientRole && !rights.clientRoles) fail(403, 'Forbidden');
    return groupViews(
      dir,
      page(
        rows.map((r) => JSON.parse(r.data)),
        q,
      ),
      {
        brief: q.briefRepresentation?.toLowerCase() !== 'false',
        rights,
      },
    );
  }
  if (op === 'composites') {
    if (req.method === 'GET') {
      const mapped = await dir.targets(role.id, 'role');
      if (child === 'realm') return mapped.filter((r) => !r.clientRole);
      if (child === 'clients' && target) {
        await dir.get('client', target);
        return mapped.filter((r) => r.clientRole && r.containerId === target);
      }
      if (child) fail(404, 'Unknown role container');
      return mapped;
    }
    if (!child && ['POST', 'DELETE'].includes(req.method)) {
      await setMappings(dir, role.id, req.body, req.method === 'DELETE');
      role.composite = (await dir.targets(role.id, 'role')).length > 0;
      await dir.update('role', role, role.name);
      return noContent(reply);
    }
  }
  fail(404, 'Unknown role endpoint');
}
function clientView(client: Client, scoped?: AdminV2) {
  const manage = scoped?.allowed('Clients', client.id, 'manage') ?? false;
  return {
    authenticationFlowBindingOverrides: {},
    ...client,
    ...(scoped ? { access: { view: true, manage, configure: manage } } : {}),
  };
}
async function writeClient(dir: Directory, body: Data, existing?: Client) {
  return dir.db.transaction(async (tx) => {
    const current = new Directory(tx, dir.realm, undefined, dir.sectorOrigins, dir.updater);
    // Take the flow lock before locking an existing client, matching flow edits.
    if (existing && body.authenticationFlowBindingOverrides != null)
      await authentication(tx, dir.realm.id, true);
    if (existing) {
      const row = found(
        await current.table('client').where({ id: existing.id }).forUpdate().first(),
        'Client',
      );
      existing = JSON.parse(row.data);
    }
    const client = await current.client(body, existing, { source: 'ByAuthenticatedUser' });
    if (body.authorizationSettings)
      await editServer(current, client, (d, s) =>
        importSettings(d, client, s, object(body.authorizationSettings)),
      );
    return client;
  });
}
