import { groupViews } from './group-views.js';
import { accountResources } from './authz/account-resources.js';
import { logoutAccountSessions } from './session-admin.js';
import { accountSessions } from './device-activity.js';
import { recoveryAction, recoveryType, recoveryMetadata } from './recovery-config.js';
import { recoveryThreshold } from './password-policy.js';
import { applications } from './consent.js';
import { accountLinks, unlinkAccount } from './account-links.js';
import { actionEnabled, authentication } from './flows.js';
import { keyKind, registrationActions } from './webauthn-policy.js';
import { userEvent } from './events.js';
import { memberOrganizations } from './organizations.js';
import { credentials } from './credentials.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { fail, object, params } from './http.js';
import { profileMetadata, visibleUser, profileInput } from './user-profile.js';
import type { Tokens } from './tokens.js';
import { cors } from './web.js';

export async function account(req: FastifyRequest, reply: FastifyReply, tokens: Tokens, path: string) {
  const verified = await tokens.resource(req);
  if (!verified) fail(401, 'Invalid token', 'invalid_token');
  const { user, session, client, payload } = verified,
    { db, dir } = tokens;
  cors(req, reply, client);
  const access = payload.resource_access as Record<string, { roles: string[] }> | undefined;
  const granted = access?.account?.roles ?? [];
  const accountClient = await dir.byName('client', 'account');
  const roles = (await dir.roles(user.id)).filter(
    (r) => r.containerId === accountClient?.id && granted.includes(r.name),
  );
  if (path === 'applications' || path.startsWith('applications/'))
    return applications(dir, user, req, reply, path, new Set(roles.map((r) => r.name)));
  const canManage = roles.some((r) => r.name === 'manage-account');
  if (req.method === 'GET' && (path === 'groups' || path === 'groups/')) {
    if (!canManage && !roles.some((r) => r.name === 'view-groups'))
      fail(403, 'Group access required', 'insufficient_scope');
    reply.header('Cache-Control', 'no-cache');
    return groupViews(dir, await dir.targets(user.id, 'group'), {
      brief: params(req.query).briefRepresentation?.toLowerCase() !== 'false',
    });
  }
  if (!canManage && !(req.method === 'GET' && roles.some((r) => r.name === 'view-profile')))
    fail(403, 'Account access required', 'insufficient_scope');
  const get = req.method === 'GET';
  if (path === 'resources' || path.startsWith('resources/'))
    return accountResources(tokens, user, req, reply, path);
  if (path === '') {
    const scope = String(payload.scope ?? '');
    if (get) {
      const { id, username, firstName, lastName, email, emailVerified, attributes } = visibleUser(
        dir.realm,
        user,
        'user',
        scope,
      );
      const updateEmail =
        actionEnabled(await authentication(db, dir.realm.id), 'UPDATE_EMAIL') &&
        !dir.realm.registrationEmailAsUsername;
      return {
        id,
        username,
        firstName,
        lastName,
        email,
        emailVerified,
        attributes,
        userProfileMetadata: profileMetadata(dir.realm, 'user', scope, true, updateEmail, user),
      };
    }
    if (req.method === 'POST') {
      const body = object(req.body);
      const protectEmail =
        dir.realm.verifyEmail ||
        dir.realm.registrationEmailAsUsername ||
        actionEnabled(await authentication(db, dir.realm.id), 'UPDATE_EMAIL');
      const fields = protectEmail && user.email ? { email: user.email, ...body } : body;
      const update = profileInput(dir.realm, 'user', fields, user, scope, 'replace');
      if (update.email !== undefined) {
        if (
          typeof update.email !== 'string' ||
          (update.email !== '' && !/^\S+@[^@\s]+\.[^@\s]+$/.test(update.email))
        )
          fail(400, 'Invalid email');
        if (tokens.realm.registrationEmailAsUsername && update.email.toLowerCase() !== user.username)
          fail(400, 'Email is the account username');
        if (update.email !== user.email && protectEmail) fail(400, 'Use the email update action');
      }
      await dir.user(update, user);
      await userEvent(dir, req.ip, 'UPDATE_PROFILE', {
        clientId: client.clientId,
        userId: user.id,
        sessionId: session.sign_in ?? session.id,
      });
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
  if (path === 'supportedLocales' && get) return dir.realm.supportedLocales;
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
  if (path === 'credentials' && get) {
    const records = await credentials(db, user.id);
    const state = await authentication(db, dir.realm.id);
    const recovery = state.actions.find((a) => a.alias === recoveryAction);
    const threshold = Number(
      recovery?.config.warning_threshold ?? recoveryThreshold(dir.realm.passwordPolicy),
    );
    return [
      {
        type: 'password',
        category: 'basic-authentication',
        displayName: 'password-display-name',
        helptext: 'password-help-text',
        iconCssClass: 'kcAuthenticatorPasswordClass',
        updateAction: 'UPDATE_PASSWORD',
        removeable: false,
        userCredentialMetadatas: records
          .filter((c) => c.type === 'password')
          .map(({ federationLink: _, ...credential }) => ({ credential })),
      },
      {
        type: 'otp',
        category: 'two-factor',
        displayName: 'otp-display-name',
        helptext: 'otp-help-text',
        iconCssClass: 'kcAuthenticatorOTPClass',
        ...(actionEnabled(state, 'CONFIGURE_TOTP') ? { createAction: 'CONFIGURE_TOTP' } : {}),
        removeable: true,
        userCredentialMetadatas: records
          .filter((c) => c.type === 'otp')
          .map((credential) => ({ credential })),
      },
      {
        type: recoveryType,
        category: 'two-factor',
        displayName: 'recovery-authn-codes-display-name',
        helptext: 'recovery-authn-codes-help-text',
        iconCssClass: 'kcAuthenticatorRecoveryAuthnCodesClass',
        ...(recovery?.enabled ? { createAction: recoveryAction } : {}),
        removeable: true,
        userCredentialMetadatas: records
          .filter((c) => c.type === recoveryType)
          .map((credential) => ({
            credential,
            ...recoveryMetadata(JSON.parse(credential.credentialData!).remainingCodes, threshold),
          })),
      },
      ...registrationActions.map((createAction, index) => {
        const type = keyKind(createAction);
        return {
          type,
          category: index ? 'passwordless' : 'two-factor',
          displayName: type + '-display-name',
          helptext: type + '-help-text',
          iconCssClass: index ? 'kcAuthenticatorWebAuthnPasswordlessClass' : 'kcAuthenticatorWebAuthnClass',
          createAction,
          removeable: true,
          userCredentialMetadatas: records
            .filter((c) => c.type === type)
            .map((credential) => ({ credential })),
        };
      }),
    ];
  }
  if (get && /^sessions(?:\/devices)?\/?$/.test(path)) {
    reply.header('Cache-Control', 'no-cache');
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
