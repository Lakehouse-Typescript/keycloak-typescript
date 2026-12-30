import { vcAccount } from '../oidc/verifiable-credentials.js';
import type { Directory } from '../model.js';
import { downscopedToken } from '../oidc/token-context.js';
import { hasAudience } from '../authz/rpt.js';
import { accountCredentials } from './account-credentials.js';
import { authorizedRoles, introspectionClaims } from '../oidc/oidc-claims.js';
import { groupViews } from '../admin/group-views.js';
import { accountResources } from '../authz/account-resources.js';
import { logoutAccountSessions } from '../sessions/session-admin.js';
import { accountSessions } from './device-activity.js';
import { applications } from './consent.js';
import { accountLinks, unlinkAccount } from './account-links.js';
import { actionEnabled, authentication } from '../browser/flows.js';
import { updateAccountProfile } from './account-profile.js';
import { memberOrganizations } from '../admin/organizations.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { fail, object, params } from '../http.js';
import { profileMetadata, visibleUser } from './user-profile.js';
import type { Tokens } from '../oidc/tokens.js';
import { cors } from '../web.js';

export async function requireAccountClient(dir: Directory) {
  if (!(await dir.byName('client', 'account'))?.enabled) fail(404, 'Account management not enabled');
}

export async function account(req: FastifyRequest, reply: FastifyReply, tokens: Tokens, path: string) {
  await requireAccountClient(tokens.dir);
  const verified = await tokens.resource(req);
  if (!verified) fail(401, 'Invalid token', 'invalid_token');
  const { user, session, client, payload } = verified,
    { db, dir } = tokens;
  if (user.serviceAccountClientId) fail(401, 'A user sign-in is required', 'invalid_token');
  if (downscopedToken(payload.jti) && !hasAudience(payload.aud, 'account'))
    fail(401, 'Invalid account audience', 'invalid_token');
  // The account service uses introspection mappers when a token omits its audience or account roles.
  const access = payload.resource_access as Record<string, unknown> | undefined;
  const claims = payload.aud && access?.account ? payload : await introspectionClaims(dir, verified);
  if (!hasAudience(claims.aud, 'account')) fail(401, 'Invalid account audience', 'invalid_token');
  cors(req, reply, client);
  const version = /^(v\d[\w-]*)(?:\/|$)/.exec(path);
  if (version) {
    if (version[1] !== 'v1alpha1') fail(404, 'API version not found');
    path = path.slice(version[0].length);
  }
  reply.header('Cache-Control', 'no-cache');
  if (req.method === 'GET' && /^supportedLocales\/?$/.test(path)) return dir.realm.supportedLocales;
  const roles = await authorizedRoles(dir, verified, 'account', claims);
  if (path === 'applications' || path.startsWith('applications/'))
    return applications(dir, user, req, reply, path, new Set(roles.map((r) => r.name)));
  const canManage = roles.some((r) => r.name === 'manage-account');
  const vc = /^(issued-verifiable-credentials|verifiable-credentials)(?:\/([^/]+))?\/?$/.exec(path);
  if (vc && version && path.endsWith('/')) fail(404, 'Unknown account operation');
  if (vc)
    return vcAccount(
      dir,
      user,
      req,
      reply,
      new Set(roles.map((r) => r.name)),
      vc[1] === 'issued-verifiable-credentials',
      vc[2],
    );
  if (req.method === 'GET' && (path === 'groups' || path === 'groups/')) {
    if (!canManage && !roles.some((r) => r.name === 'view-groups'))
      fail(403, 'Group access required', 'insufficient_scope');
    return groupViews(dir, await dir.targets(user.id, 'group'), {
      brief: params(req.query).briefRepresentation?.toLowerCase() !== 'false',
    });
  }
  if (!canManage && !(req.method === 'GET' && roles.some((r) => r.name === 'view-profile')))
    fail(403, 'Account access required', 'insufficient_scope');
  const get = req.method === 'GET';
  if (path === 'resources' || path.startsWith('resources/'))
    return accountResources(tokens, user, req, reply, path, version?.[1]);
  if (path === '') {
    const scope = String(payload.scope ?? '');
    if (get) {
      const { id, username, firstName, lastName, email, emailVerified, attributes } = visibleUser(
        dir.realm,
        user,
        'user',
        scope,
      );
      const profile = { id, username, firstName, lastName, email, emailVerified, attributes };
      const metadata = params(req.query).userProfileMetadata;
      if (metadata && metadata.toLowerCase() !== 'true') return profile;
      const updateEmail =
        actionEnabled(await authentication(db, dir.realm.id), 'UPDATE_EMAIL') &&
        !dir.realm.registrationEmailAsUsername;
      return {
        ...profile,
        userProfileMetadata: profileMetadata(dir.realm, 'user', scope, true, updateEmail, user),
      };
    }
    if (req.method === 'POST') {
      await updateAccountProfile(dir, user, object(req.body), scope, session.sign_in ?? session.id, req.ip);
      return reply.code(204).send();
    }
  }
  if ((path === 'linked-accounts' || path === 'linked-accounts/') && get)
    return accountLinks(dir, user, params(req.query));
  const unlink = /^linked-accounts\/([^/]+)$/.exec(path);
  if (unlink && req.method === 'DELETE') {
    await unlinkAccount(tokens, user, client, unlink[1]!, req.ip);
    return reply.code(204).send();
  }
  if (get && (path === 'organizations' || path === 'organizations/') && dir.realm.organizationsEnabled) {
    return (await memberOrganizations(dir, user.id)).map(
      ({ id, name, alias, description, enabled, domains }) => ({
        id,
        name,
        alias,
        description,
        enabled,
        domains: domains.map((d) => d.name),
      }),
    );
  }
  if (path === 'credentials' || path.startsWith('credentials/'))
    return accountCredentials(
      req,
      reply,
      dir,
      { ...verified, payload: { ...payload, acr: payload.acr ?? claims.acr } },
      path,
    );
  if (get && /^sessions(?:\/devices)?\/?$/.test(path)) {
    return accountSessions(dir, session, path.startsWith('sessions/devices'));
  }
  const logout = req.method === 'DELETE' && /^sessions(?:\/([^/]*))?$/.exec(path);
  if (logout) {
    await logoutAccountSessions(
      dir,
      session,
      req.ip,
      logout[1],
      params(req.query).current?.toLowerCase() === 'true',
    );
    return reply.code(204).send();
  }
  fail(404, 'Unknown account operation');
}
