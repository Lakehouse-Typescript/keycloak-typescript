import { loginOwner } from '../sessions/ticket-owner.js';
import { upstreamParameters } from './broker-request.js';
import { emailTrust } from './broker-profile.js';
import { disabledFlow } from '../oidc/response-types.js';
import type { SessionLimit } from '../sessions/session-count.js';
import { checkActionSession } from '../authentication/action-age.js';
import { brokerNotes, providerIdentity } from './broker-notes.js';
import { usesAccessToken, type VerifiedClaims } from './broker-conditions.js';
import { postBrokerFlow, postBrokerFactor } from './post-broker.js';
import { mappedAccess, applyAccess, type AccessDecision } from './broker-access.js';
import { authentication, browserBinding, brokerReview } from '../browser/flows.js';
import { needsBrokerReview, type ProfileValues } from '../account/user-profile.js';
import { brokerMappers, brokerNames, mappedAttributes } from './broker-mappers.js';
import { continueSamlPost } from '../saml/saml.js';
import { samlProvider, requestSaml, samlIdentity } from '../saml/saml-broker.js';
import { consumerUrls } from '../saml/saml-request.js';
import { checkLinkRequest } from '../account/account-links.js';
import { matchingDomain } from '../admin/organization-claims.js';
import type { Organization } from '../admin/organizations.js';
import type { FastifyRequest, FastifyReply } from 'fastify';
import * as oidc from 'openid-client';
import type { Login } from '../browser/browser.js';
import { allowed, cookieOptions, escape } from '../browser/browser-page.js';
import {
  authorization,
  exchangeIdentity,
  remoteClient,
  type BrokerBinding,
  type Authorization,
} from './broker-client.js';
import { linkSubject, subjectKey } from './federation.js';
import { userEvent } from '../observability/events.js';
import { digest, equal, fail, form, found, now, HttpError, random, string } from '../http.js';
import { validMailbox } from '../mail/mail.js';
import { Directory, type Data, type User, type Client } from '../model.js';
import { providerByAlias, type Provider } from '../providers/providers.js';
import { ticket, consume } from '../sessions/tickets.js';
import type { Tokens } from '../oidc/tokens.js';

interface Context {
  auth: Authorization | { requestId: string };
  flow: Login;
  alias: string;
  version: string;
  binding: string;
}
export interface PendingLink {
  id: string;
  alias: string;
  version: string;
  subject: string;
  sourceKey: string;
  username: string;
  email: string;
  localUsername: string;
  changes: ProfileChanges;
}
function usable(p: Provider, linking = false) {
  return p.enabled && (!p.linkOnly || linking) && ['oidc', 'keycloak-oidc', 'saml'].includes(p.providerId);
}
async function active(dir: Directory, alias: string, version?: string, lock = false, linking = false) {
  const p = await providerByAlias(dir, alias, false, lock);
  if (!p || !usable(p, linking)) fail(400, 'Identity provider is unavailable');
  const mappers = await brokerMappers(dir, p);
  const state = await authentication(dir.db, dir.realm.id);
  const first = p.firstBrokerLoginFlowAlias ?? dir.realm.firstBrokerLoginFlow;
  const review = brokerReview(state, first);
  const post = linking ? undefined : postBrokerFlow(state, p.postBrokerLoginFlowAlias);
  const { profile, registrationEmailAsUsername, verifyEmail } = dir.realm;
  const current = digest(
    JSON.stringify([p, mappers, first, review, post, profile, registrationEmailAsUsername, verifyEmail]),
  );
  if (version && version !== current) fail(400, 'Identity provider settings changed. Start sign-in again.');
  return { provider: p, mappers, version: current, review, post };
}
export interface BrokerLogin {
  binding?: BrokerBinding;
  alias: string;
  version: string;
  post?: boolean;
  startedBranches?: string[];
  completedMethods?: string[];
}
export async function checkBrokerLogin(dir: Directory, flow: Login, userId: string) {
  const binding = flow.brokerLogin;
  if (!binding || !flow.identityLink) fail(400, 'Start provider sign-in again');
  const { provider, post } = await active(dir, binding.alias, binding.version);
  if (
    !(await dir
      .db('federated_identities')
      .where({ id: flow.identityLink, user_id: userId, provider_id: provider.internalId })
      .first('id'))
  )
    fail(400, 'Identity link no longer available');
  return post;
}
export async function nextBrokerFactor(
  dir: Directory,
  flow: Login,
  user: User,
  configured: Set<string>,
  clientId: string,
  ip: string,
  limits?: SessionLimit[],
  request?: FastifyRequest,
) {
  const post = await checkBrokerLogin(dir, flow, user.id);
  if (!post) return;
  try {
    return await postBrokerFactor(
      dir,
      user,
      post,
      configured,
      new Set(flow.used),
      (flow.brokerLogin!.startedBranches ??= []),
      flow.brokerLogin!.completedMethods ?? [],
      limits,
      flow.scope,
      flow.assurance,
      request,
      flow,
    );
  } catch (error) {
    if (error instanceof HttpError && (error.status === 401 || error.status === 403)) {
      await userEvent(dir, ip, 'IDENTITY_PROVIDER_POST_LOGIN_ERROR', {
        clientId,
        userId: user.id,
        error: 'access_denied',
        details: { identity_provider: flow.brokerLogin!.alias },
      });
      return { denied: error.message, status: error.status };
    }
    throw error;
  }
}
export async function providerButtons(tokens: Tokens, key: string) {
  const rows = await tokens
    .db('identity_providers')
    .where({ realm: tokens.realm.id })
    .orderBy('alias')
    .select('data');
  if (!rows.length) return '';
  const links: string[] = [];
  const state = await authentication(tokens.db, tokens.realm.id);
  for (const row of rows) {
    const p: Provider = JSON.parse(row.data);
    if (!usable(p) || p.hideOnLogin) continue;
    try {
      brokerReview(state, p.firstBrokerLoginFlowAlias ?? tokens.realm.firstBrokerLoginFlow);
      postBrokerFlow(state, p.postBrokerLoginFlowAlias);
      if (p.providerId === 'saml') samlProvider(tokens, p);
      else remoteClient(tokens, p);
    } catch (error) {
      if (error instanceof HttpError) continue;
      throw error;
    }
    const url = tokens.issuer + '/broker/' + encodeURIComponent(p.alias) + '/login?session_code=' + key;
    links.push(
      '<a id="social-' +
        escape(p.alias) +
        '" href="' +
        escape(url) +
        '">' +
        escape(p.displayName || p.alias) +
        '</a>',
    );
  }
  return links.length
    ? '<nav id="kc-social-providers" aria-label="Other sign-in options">' + links.join('') + '</nav>'
    : '';
}
function allowsPassive(p: Provider) {
  return (
    p.providerId !== 'saml' &&
    !p.linkOnly &&
    p.config.acceptsPromptNoneForwardFromClient?.toLowerCase() === 'true' &&
    (!p.config.prompt || p.config.prompt === 'none')
  );
}

export async function redirectProvider(dir: Directory, alias: string, passive: boolean) {
  const p = await providerByAlias(dir, alias);
  return !!p?.enabled && (!passive || allowsPassive(p));
}

export async function startBroker(tokens: Tokens, reply: FastifyReply, flow: Login, alias: string) {
  const { provider: p, version } = await active(tokens.dir, alias, undefined, false, !!flow.linkRequest);
  if (flow.passiveBroker && !allowsPassive(p)) fail(400, 'Provider settings changed. Start sign-in again.');
  const binding = random();
  const saml = p.providerId === 'saml';
  const params = saml ? {} : upstreamParameters(p, flow);
  delete flow.brokerParameters;
  const request: Context = {
    flow,
    alias,
    version,
    binding: digest(binding),
    auth: saml
      ? { requestId: 'ID_' + random() }
      : {
          verifier: oidc.randomPKCECodeVerifier(),
          nonce: oidc.randomNonce(),
          ...(params.max_age !== undefined ? { maxAge: Number(params.max_age) } : {}),
        },
  };
  const state = await ticket(tokens, 'broker', request, 300, loginOwner(flow));
  reply.setCookie('KC_BROKER_' + state.slice(0, 16), binding, cookieOptions(tokens, 300));
  if ('requestId' in request.auth) return requestSaml(tokens, reply, p, state, request.auth.requestId);
  const url = await authorization(tokens, p, state, request.auth, params);
  return reply.redirect(url.href, 302);
}
function profile(claims: Data, dir: Directory, username: string) {
  const email = typeof claims.email === 'string' ? claims.email.trim().toLowerCase() : '';
  const localUsername = dir.realm.registrationEmailAsUsername
    ? email || username.trim().toLowerCase()
    : username.trim().toLowerCase();
  const user: Data = {
    username: localUsername,
    enabled: true,
    ...(email ? { email } : {}),
  };
  if (claims.given_name) user.firstName = string(claims.given_name, 'first name');
  if (claims.family_name) user.lastName = string(claims.family_name, 'last name');
  return user;
}
interface ProfileChanges {
  explicitVerification?: boolean;
  access: AccessDecision[];
  fields: Data;
  attributes: Record<string, string[] | null>;
}
async function applyChanges(dir: Directory, user: User, changes: ProfileChanges) {
  const fields = { ...changes.fields };
  if (typeof fields.email === 'string') {
    if (!validMailbox(fields.email)) fail(400, 'Invalid identity provider email');
    fields.email = fields.email.trim().toLowerCase();
    if (fields.email === user.email && !changes.explicitVerification) delete fields.emailVerified;
  }
  const attributes = { ...user.attributes };
  for (const [key, value] of Object.entries(changes.attributes)) {
    if (value === null) delete attributes[key];
    else attributes[key] = value;
  }
  if (JSON.stringify(attributes) !== JSON.stringify(user.attributes)) fields.attributes = attributes;
  if (fields.username !== undefined) {
    const name = string(fields.username, 'mapped username').trim().toLowerCase();
    if (/[\s<>\p{Cc}]/u.test(name)) fail(400, 'Invalid mapped username');
    if (
      dir.realm.loginWithEmailAllowed &&
      (await dir.table('user').where({ email: name }).whereNot({ id: user.id }).first())
    )
      fail(409, 'Username already in use');
    fields.username = name;
  }
  await applyAccess(dir, user.id, changes.access);
  return Object.keys(fields).length ? dir.user(fields, user) : user;
}
export async function checkEnrollment(tokens: Tokens, user: User, id: string) {
  return tokens.db.transaction(async (tx) => {
    const dir = new Directory(tx, tokens.realm);
    const identity = await tx('federated_identities').where({ id, user_id: user.id }).forUpdate().first();
    if (!identity) fail(400, 'Identity link no longer available');
    const provider = await tx('identity_providers')
      .where({ id: identity.provider_id, realm: tokens.realm.id })
      .first();
    if (!provider || !usable(JSON.parse(provider.data))) fail(400, 'Provider unavailable');
    if (!identity.pending_enrollment) return false;
    const links = dir.realm.organizationsEnabled
      ? await tx('organization_providers as l')
          .join('organizations as o', 'l.organization_id', 'o.id')
          .where({
            'l.provider_id': identity.provider_id,
            'o.realm': dir.realm.id,
            'l.auto_membership': true,
          })
          .select('o.data', 'l.organization_id', 'l.managed_provider')
      : [];
    const eligible = links.filter((link) => {
      const org: Organization = JSON.parse(link.data);
      return org.enabled && (!org.domains.length || matchingDomain(org, user.email));
    });
    if (!user.emailVerified && eligible.some((link) => JSON.parse(link.data).domains.length)) return true;
    for (const link of eligible) {
      const membership = { organization_id: link.organization_id, user_id: user.id };
      if (await tx('organization_members').where(membership).first()) continue;
      await tx('organization_members').insert({
        ...membership,
        membership_type: link.managed_provider ? 'MANAGED' : 'UNMANAGED',
      });
    }
    await tx('federated_identities').where({ id }).update({ pending_enrollment: false });
    return false;
  });
}
export async function completeLink(tokens: Tokens, user: User, link: PendingLink, ip: string) {
  return tokens.db.transaction(async (tx) => {
    const dir = new Directory(tx, tokens.realm);
    const { provider: p } = await active(dir, link.alias, link.version, true);
    const row = await dir.table('user').where({ id: user.id }).forUpdate().first();
    const current: User = JSON.parse(found(row, 'User').data);
    if (
      !current.enabled ||
      current.id !== link.id ||
      current.email !== link.email ||
      current.username !== link.localUsername
    )
      fail(400, 'Sign in again to link this account');
    const id = await linkSubject(dir, current, p, link.subject, link.username, true, link.sourceKey);
    const updated = await applyChanges(dir, current, link.changes);

    await userEvent(dir, ip, 'IDENTITY_PROVIDER_LINK_ACCOUNT', {
      userId: current.id,
      details: { identity_provider: p.alias },
    });
    return { id, user: updated };
  });
}
export async function brokerCallback(
  tokens: Tokens,
  req: FastifyRequest,
  reply: FastifyReply,
  alias: string,
  q: Record<string, string>,
) {
  const post = req.method === 'POST';
  if (post && Object.keys(q).length) fail(400, 'Unexpected broker query');
  const fields = post ? form(req) : q;
  const saml = fields.RelayState !== undefined;
  if ((post && !saml) || (saml && fields.state !== undefined)) fail(400, 'Unexpected broker binding');
  const state = string(saml ? fields.RelayState : fields.state, 'state');
  // Start a first-party navigation before checking the Lax cookie. The issuer's
  // form-action policy can also restrict redirects to the relying application.
  if (post && req.headers.accept?.includes('text/html') && fields.kc_continue === undefined) {
    const pending = await tokens
      .db('tickets')
      .where({ realm: tokens.realm.id, kind: 'broker', hash: digest(state) })
      .where('expires', '>', now())
      .first('payload');
    const context: Context | undefined = pending && JSON.parse(pending.payload);
    if (!context || context.alias !== alias || !('requestId' in context.auth))
      fail(400, 'Invalid sign-in session');
    continueSamlPost(reply, fields, state);
    return { continued: true } as const;
  }
  const request = await consume<Context>(tokens, 'broker', state);
  const cookie = 'KC_BROKER_' + state.slice(0, 16);
  const binding = req.cookies[cookie];
  if (!binding || !equal(request.binding, digest(binding)) || request.alias !== alias)
    fail(400, 'Invalid sign-in session');
  reply.clearCookie(cookie, cookieOptions(tokens, 0));
  const { provider: p } = await active(tokens.dir, alias, request.version, false, !!request.flow.linkRequest);
  const { flow } = request;
  if (flow.recent)
    await checkActionSession(
      tokens.db,
      tokens.realm,
      await authentication(tokens.db, tokens.realm.id),
      flow.action,
      flow.recent,
      req.cookies.KEYCLOAK_IDENTITY,
    );
  const client = await tokens.dir.get('client', flow.clientId);
  browserBinding(await authentication(tokens.db, tokens.realm.id), tokens.realm, client, flow);
  if (
    !client.enabled ||
    client.bearerOnly ||
    disabledFlow(client, flow) ||
    !allowed(
      flow.redirect,
      client.protocol === 'saml' ? consumerUrls(client) : client.redirectUris,
      tokens.issuer,
    )
  )
    fail(400, 'Application is unavailable');
  const samlRequest = 'requestId' in request.auth;
  if (saml !== (p.providerId === 'saml') || saml !== samlRequest) fail(400, 'Invalid broker protocol');
  let claims: Data | null = null;
  let identity: Data | undefined;
  let verified: VerifiedClaims | undefined;
  let upstream: BrokerBinding | undefined;
  if ('requestId' in request.auth)
    claims = await samlIdentity(tokens, p, req, fields, request.auth.requestId);
  else if (!q.error) {
    const result = await exchangeIdentity(tokens, p, q, request.auth, usesAccessToken(p));
    if (!result) {
      await userEvent(tokens.dir, req.ip, 'IDENTITY_PROVIDER_LOGIN_ERROR', {
        clientId: client.clientId,
        error: 'identity_provider_login_failure',
        details: { identity_provider: alias },
      });
      return { flow, claimDenied: true } as const;
    }
    ({ claims, identity, verified, binding: upstream } = result);
    if (!flow.linkRequest && result.authTime !== undefined) flow.authTime = result.authTime;
  }
  if (!claims) {
    const error =
      q.error === 'login_required' || q.error === 'interaction_required' ? q.error : 'access_denied';
    return { flow, client, denied: true, error } as const;
  }
  return tokens.db.transaction(async (tx) => {
    const dir = new Directory(tx, tokens.realm);
    const { provider, mappers, review } = await active(dir, alias, request.version, true, !!flow.linkRequest);
    const selected = identity ?? claims;
    const { source, subject, username, local, syncLocal } = brokerNames(provider, mappers, claims, selected);
    const sourceKey = subjectKey(source);
    const input = profile(selected, dir, local);
    const updates: Data = {};
    if (provider.config.syncMode === 'FORCE') {
      for (const k of ['firstName', 'lastName', 'email']) if (input[k] !== undefined) updates[k] = input[k];
    }
    if (syncLocal && !dir.realm.registrationEmailAsUsername) updates.username = input.username;
    const removed = new Set<string>();
    const delta: ProfileChanges['attributes'] = mappedAttributes(
      mappers,
      provider,
      claims,
      updates,
      { attributes: {} },
      removed,
    );
    for (const key of removed) delta[key] = null;
    const trust = emailTrust(provider, selected, updates.email);
    if (typeof updates.email === 'string') updates.emailVerified = trust.trusted;
    const changes = {
      explicitVerification: trust.explicit,
      fields: updates,
      attributes: delta,
      access: mappedAccess(provider, mappers, claims, verified),
    };
    if (flow.linkRequest) {
      if (
        alias !== flow.linkRequest.alias ||
        flow.action !== 'idp_link' ||
        !req.cookies.AUTH_SESSION_ID ||
        !equal(flow.binding, digest(req.cookies.AUTH_SESSION_ID))
      )
        fail(400, 'Invalid account linking session');
      flow.sessionNotes = brokerNotes(provider, mappers, claims, verified, username, 'link');
      let user = await checkLinkRequest(dir, client, flow.scope, flow.linkRequest);
      await linkSubject(dir, user, provider, subject, username, false, sourceKey);
      user = await applyChanges(dir, user, changes);
      await userEvent(dir, req.ip, 'FEDERATED_IDENTITY_LINK', {
        userId: user.id,
        clientId: client.clientId,
        details: { identity_provider: alias },
      });
      return { flow, client, user, connected: true } as const;
    }
    flow.brokerLogin = {
      alias,
      ...(upstream ? { binding: upstream } : {}),
      version: request.version,
      post: !!provider.postBrokerLoginFlowAlias,
    };
    const existing = await tx('federated_identities')
      .where({ provider_id: p.internalId, subject_key: subjectKey(subject) })
      .first();
    if (flow.reauthUser && existing?.user_id !== flow.reauthUser.id)
      fail(400, 'Sign in to the same account.');
    flow.sessionNotes = brokerNotes(
      provider,
      mappers,
      claims,
      verified,
      username,
      existing ? 'returning' : 'new',
    );
    let user: User;
    if (existing) {
      user = await dir.get('user', existing.user_id);
      if (
        existing.subject !== subject ||
        (existing.source_key && existing.source_key !== sourceKey) ||
        !user.enabled ||
        user.serviceAccountClientId
      )
        fail(400, 'Linked account unavailable');
      user = await applyChanges(dir, user, changes);
      const linkedUsername = provider.config.syncMode === 'FORCE' ? username : existing.username;
      if (existing.username !== linkedUsername || !existing.source_key)
        await tx('federated_identities')
          .where({ id: existing.id })
          .update({ username: linkedUsername, source_key: sourceKey });
      flow.identityLink = existing.id;
    } else {
      const imported = { ...input };
      const attributes = mappedAttributes(mappers, provider, claims, imported);
      const draft: ProfileValues = { username: String(imported.username), attributes };
      for (const k of ['email', 'firstName', 'lastName'] as const)
        if (typeof imported[k] === 'string') draft[k] = imported[k];
      const pending: BrokerReview = {
        alias,
        version: request.version,
        subject,
        sourceKey,
        username,
        changes,
        draft,
        trustedEmail: emailTrust(provider, selected, draft.email).trusted
          ? draft.email!.trim().toLowerCase()
          : '',
      };
      if (review === 'on' || (review === 'missing' && needsBrokerReview(dir.realm, draft, flow.scope))) {
        flow.brokerReview = pending;
        return { flow, client, review: true } as const;
      }
      return firstSignIn(dir, flow, client, provider, pending, req.ip);
    }
    flow.used = ['identity-provider'];
    await userEvent(dir, req.ip, 'IDENTITY_PROVIDER_LOGIN', {
      userId: user.id,
      clientId: client.clientId,
      details: { identity_provider: alias },
    });
    return { flow, client, user } as const;
  });
}

export interface BrokerReview {
  alias: string;
  version: string;
  subject: string;
  sourceKey: string;
  username: string;
  changes: ProfileChanges;
  draft: ProfileValues;
  trustedEmail: string;
}
export async function finishBrokerReview(
  tokens: Tokens,
  flow: Login,
  client: Client,
  draft: ProfileValues,
  ip: string,
) {
  const pending = flow.brokerReview ?? fail(400, 'Missing profile review');
  return tokens.db.transaction(async (tx) => {
    const dir = new Directory(tx, tokens.realm);
    const { provider } = await active(dir, pending.alias, pending.version, true);
    if (
      await tx('federated_identities')
        .where({ provider_id: provider.internalId })
        .andWhere(function () {
          this.where({ subject_key: subjectKey(pending.subject) }).orWhere({ source_key: pending.sourceKey });
        })
        .first()
    )
      fail(400, 'Identity already linked. Start sign-in again.');
    const result = await firstSignIn(dir, flow, client, provider, { ...pending, draft }, ip);
    delete flow.brokerReview;
    return result;
  });
}
async function firstSignIn(
  dir: Directory,
  flow: Login,
  client: Client,
  provider: Provider,
  pending: BrokerReview,
  ip: string,
) {
  const { subject, sourceKey, username, alias, version, draft, trustedEmail, changes } = pending;
  const email = draft.email?.trim().toLowerCase() ?? '';
  if (email && !validMailbox(email)) fail(400, 'Invalid mapped email address');
  const localUsername = string(dir.realm.registrationEmailAsUsername ? email : draft.username, 'username')
    .trim()
    .toLowerCase();
  if (/[\s<>\p{Cc}]/u.test(localUsername)) fail(400, 'Invalid mapped username');
  const sameEmail = email && (await dir.table('user').where({ email }).first());
  if (sameEmail) {
    const account: User = JSON.parse(sameEmail.data);
    if (!account.enabled || account.serviceAccountClientId) fail(400, 'Account unavailable');
    // A reviewed email selects the account to verify. Preserve that address during linking.
    if (flow.brokerReview) {
      delete changes.fields.email;
      delete changes.fields.emailVerified;
      if (changes.fields.username) changes.fields.username = localUsername;
    }
    // Local verification establishes the session. Keep the provider identity only.
    delete flow.authTime;
    flow.sessionNotes = providerIdentity(alias, username);
    flow.pendingLink = {
      id: account.id,
      alias,
      version,
      subject,
      sourceKey,
      username,
      email,
      localUsername: account.username,
      changes,
    };
    return { flow, client, link: true } as const;
  }
  if (
    await dir
      .table('user')
      .where(function () {
        this.where({ name: localUsername });
        if (dir.realm.loginWithEmailAllowed) {
          this.orWhere({ email: localUsername });
          if (email) this.orWhere({ name: email });
        }
      })
      .first()
  )
    fail(409, 'This username already belongs to a local account');
  const user = await dir.user({
    ...draft,
    username: localUsername,
    enabled: true,
    emailVerified: !!email && email === trustedEmail,
  });
  flow.identityLink = await linkSubject(dir, user, provider, subject, username, true, sourceKey);
  await applyAccess(dir, user.id, changes.access, true);
  flow.used = ['identity-provider'];
  await userEvent(dir, ip, 'IDENTITY_PROVIDER_FIRST_LOGIN', {
    userId: user.id,
    clientId: client.clientId,
    details: { identity_provider: alias },
  });
  await userEvent(dir, ip, 'IDENTITY_PROVIDER_LOGIN', {
    userId: user.id,
    clientId: client.clientId,
    details: { identity_provider: alias },
  });
  return { flow, client, user } as const;
}
