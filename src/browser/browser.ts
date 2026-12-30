import {
  changePrimary,
  primarySelection,
  primaryMenu,
  passwordlessProvider,
  type PasskeyPlan,
  type PrimarySelection,
} from '../authentication/passkey-flow.js';
import { selectAccount, type SelectedAccount } from '../authentication/username-first.js';
import { conditionalOtp, type OtpEvidence } from '../authentication/conditional-otp.js';
import { loginOwner } from '../sessions/ticket-owner.js';
import {
  accountDeletionRole,
  confirmDeletion,
  deletionForm,
  deletionResult,
  type Deletion,
} from '../account/account-deletion.js';
import { browserCertificate } from '../certificates/x509-config.js';
import { currentCertificateProof, withCertificateProof } from '../certificates/x509-proof.js';
import {
  certificatePlan,
  identifyCertificate,
  recheckCertificate,
  confirmCertificate,
  chooseCertificate,
  type CertificateLogin,
  type CertificatePlan,
} from '../certificates/x509-browser.js';
import { validatedUser } from '../ldap/ldap-validation.js';
import { checkIntentBindings, intentApprovalMatches } from '../authentication/intent-binding.js';
import {
  checkLevelPolicy,
  checkMapping,
  priorLevel,
  requestAssurance,
  policyAcrValues,
  effectiveLevel,
  type Assurance,
} from '../authentication/assurance.js';
import { FlowDenied } from './flow-conditions.js';
import { brokerParameters } from '../broker/broker-request.js';
import type { ResolvedSaml } from '../saml/saml-incoming.js';
import {
  prepareResponse,
  responseModes,
  successFields,
  type SendResponse,
} from '../oidc/authorization-response.js';
import {
  requestObject,
  requestMethodAllowed,
  requestPolicyError,
  type RequestEvidence,
} from '../oidc/request-object.js';
import {
  responsePlan,
  grantFor,
  modeFor,
  disabledFlow,
  flowError,
  responsePolicyError,
  type ResponsePlan,
} from '../oidc/response-types.js';
import { pushedAuthorization, requiresPar, pkceError } from '../oidc/par.js';
import { checkSessionLimit, SessionDenied, type SessionLimit } from '../sessions/session-count.js';
import {
  actionAge,
  checkActionSession,
  liveSession,
  recentEnough,
  validAge,
  type ActionProof,
  type ActionSession,
} from '../authentication/action-age.js';
import { recoveryPage } from '../authentication/recovery-page.js';
import { completed, type Completed } from '../authentication/auth-methods.js';
import { recoveryType, recoveryAction, recoveryProvider } from '../authentication/recovery-config.js';
import {
  generateCodes,
  nextCode,
  redeemCode,
  saveCodes,
  type CodeSetup,
  type CodeChallenge,
} from '../authentication/recovery-codes.js';
import {
  finishMethod,
  methodMenu,
  setChallenge,
  switchMethod,
  validateMethods,
  type MethodSelection,
} from '../authentication/factor-selection.js';
import { requestPolicies, selectedFlow, type BrowserPolicy } from '../clients/client-policies.js';
import {
  reviewRetry,
  profileForm,
  profileMessage,
  profileSubmission,
  submittedProfile,
} from '../account/profile-form.js';
import { needsProfile, ProfileError } from '../account/user-profile.js';
import { duplicate } from '../database.js';
import { offlineScope } from '../sessions/session-policy.js';
import { consentRequest, saveConsent, type Approval } from '../account/consent.js';
import { samlRequest, validateSaml, type SamlRequest } from '../saml/saml-request.js';
import { samlLogout } from './browser-logout.js';
import { MissingNameId, samlSuccess, samlError } from '../saml/saml.js';
import { canLink, checkLinkRequest, type LinkRequest } from '../account/account-links.js';
import {
  checkBrokerLogin,
  nextBrokerFactor,
  type BrokerLogin,
  checkEnrollment,
  brokerCallback,
  startBroker,
  redirectProvider,
  providerButtons,
  completeLink,
  type PendingLink,
  type BrokerReview,
  finishBrokerReview,
} from '../broker/broker.js';
import { ticket, consume } from '../sessions/tickets.js';
import {
  invitedSignup,
  acceptInvitation,
  verifyJoined,
  type InviteRegistration,
} from '../admin/invitations.js';
import {
  updateAddress,
  type AddressForm,
  completeEmail,
  issueEmail,
  inboxPage,
  requestReset,
} from '../mail/email-actions.js';
import { loginCookies, clearLoginCookies, rememberedUsername } from './browser-session.js';
import { allowed, cookieOptions, escape, browserPage } from './browser-page.js';
import { passwordProblem, expiredPassword } from '../account/password-policy.js';
import { termsPage, decideTerms } from '../account/terms.js';
import {
  signupPolicy,
  registerUser,
  registrationFields,
  registrationAvailable,
} from '../authentication/registration.js';
import { removalRequest, removeOwnCredential, type Removal } from '../authentication/credentials.js';
import {
  authentication,
  termsAction,
  usernameForm,
  passwordForm,
  combinedForm,
  deleteAccountAction,
  localeAction,
  actionEnabled,
  browserBinding,
  factors,
  steps,
  configuredCredentials,
  credentialLevel,
  type Flow,
  browserLimits,
} from './flows.js';
import { keyControls } from '../authentication/webauthn-browser.js';
import {
  authenticateKey,
  registerKey,
  userKeys,
  type Ceremony,
  type Factor,
  type Registration,
} from '../authentication/webauthn.js';
import { keyKind, registrationAction, webAuthnPolicy } from '../authentication/webauthn-policy.js';
import { memberOrganizations } from '../admin/organizations.js';
import { userEvent } from '../observability/events.js';
import {
  applyUserLocale,
  chooseLocale,
  loginLocale,
  localeSelector,
  resolveUserLocale,
  validChoice,
} from './login-locale.js';
import { selectLocale, translations } from './localization.js';
import { decideDevice, deviceEnabled, findDevice } from '../oidc/device.js';
import {
  enrollOtp,
  newAuthenticator,
  otpDevices,
  verifySelectedOtp,
  setupFields,
} from '../authentication/otp.js';
import {
  endOtherSessions,
  factorProof,
  preparePassword,
  storePassword,
  userPassword,
} from '../authentication/credentials.js';
import { requestedScopes } from '../claims/scopes.js';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { Directory, type Client, type User } from '../model.js';
import { digest, equal, fail, form, GrantError, invalidGrant, now, params, random } from '../http.js';
import { Tokens, requireReady } from '../oidc/tokens.js';

interface LoginProof {
  userId: string;
  credential: string;
  sessionId?: string | undefined;
}
export interface Login extends ResponsePlan, OtpEvidence {
  pushed?: string;
  requestEvidence?: RequestEvidence;
  intentApproval?: string;
  authorizationClient?: string;
  browserFlowId?: string;
  usernameFirst?: string;
  passkeyPlan?: PasskeyPlan;
  primary?: PrimarySelection;
  selectedAccount?: SelectedAccount;
  certificate?: CertificateLogin;
  browserPolicy?: BrowserPolicy;
  requestedScope?: string;
  recent?: ActionSession;
  stepUp?: ActionSession;
  assurance?: Assurance;
  actionLevel?: number;
  reauthenticate?: string;
  rememberMe?: boolean;
  loginHint?: string | undefined;
  reauthUser?: { id: string; username: string; chooseProvider?: boolean };
  authTime?: number | null;
  sessionNotes?: Record<string, string>;
  forceConsent?: boolean;
  approval?: LoginProof & { application: string; publicId: string; scopes: Approval };

  saml?: SamlRequest;
  identityLink?: string;
  brokerLogin?: BrokerLogin;
  brokerParameters?: Record<string, string>;
  passiveBroker?: boolean;
  linkAlias?: string;
  linkRequest?: LinkRequest;
  pendingLink?: PendingLink;
  brokerReview?: BrokerReview;
  recovery?: boolean;
  emailDone?: boolean;
  address?: AddressForm;
  addressDone?: boolean;
  signup?: boolean;
  signupTerms?: string;
  deletion?: Deletion;
  terms?: { userId: string; credential: ActionProof; version?: string };
  editProfile?: {
    userId: string;
    credential: ActionProof;
    optional: boolean;
    action: 'UPDATE_PROFILE' | 'VERIFY_PROFILE';
  };
  profileDone?: boolean;
  invitation?: InviteRegistration;
  joined?: string;
  locale?: string;
  localeChoice?: string;
  ceremony?: Ceremony;
  registration?: Registration;
  registered?: string[];
  removal?: Removal;
  removeId?: string;
  cancelled?: boolean;
  proof?: string;
  used?: string[];
  startedBranches?: string[];
  factor?: Factor;
  selection?: LoginProof & {
    choices: { id: string; alias: string; name: string }[];
  };
  organizationId?: string;
  clientId: string;
  redirect: string;
  challenge?: string | undefined;
  dpopJkt?: string | undefined;
  state?: string | undefined;
  nonce?: string | undefined;
  requestedClaims?: string | undefined;
  completed?: Completed;
  scope: string;
  mode: string;
  binding: string;
  update?: { id: string; credential: string | null; optional: boolean };
  codeInput?: CodeChallenge;
  codeSetup?: CodeSetup;
  codesDone?: boolean;
  methods?: MethodSelection;
  otp?: {
    executionId?: string;
    id: string;
    credential: ActionProof;
    enroll?: string;
    optional?: boolean;
    tries: number;
    selected?: string;
  };
  passwordDone?: boolean;
  validatedPassword?: { id: string; created: number | null };
  device?: {
    id: string;
    code: string;
    name: string;
    approval?: { userId: string; credential: string; scopes: Approval };
  };
  enrolled?: boolean;
  action?: string | undefined;
}
interface Code extends Login {
  session: string;
}
async function redirect(reply: FastifyReply, tokens: Tokens, flow: Login, fields: Record<string, string>) {
  if (flow.saml)
    return samlError(
      tokens,
      reply,
      flow.saml,
      fields.error === 'login_required' || (fields.error === 'interaction_required' && flow.saml.passive)
        ? 'NoPassive'
        : 'AuthnFailed',
    );
  const client = await tokens.dir.get('client', flow.clientId);
  const encode = await prepareResponse(tokens, client, flow);
  const send = await encode(fields);
  return send(reply);
}
async function deniedPage(
  tokens: Tokens,
  reply: FastifyReply,
  flow: Pick<Login, 'locale'>,
  result: { denied: string; status: number },
) {
  reply.clearCookie('AUTH_SESSION_ID', cookieOptions(tokens, 0));
  const locale = flow.locale ?? loginLocale(tokens, reply);
  const messages = await translations(tokens.db, tokens.realm, locale, true);
  const message = Object.hasOwn(messages, result.denied)
    ? messages[result.denied]!
    : result.denied === 'federatedIdentityUnmatchedEssentialClaimMessage'
      ? 'The ID token does not match the required essential claim. Contact your administrator.'
      : result.denied === 'sessionLimitExceeded'
        ? 'There are too many sessions'
        : result.denied;
  return browserPage(
    reply.code(result.status),
    locale,
    escape(tokens.realm.displayName ?? tokens.realm.realm),
    escape(messages.accessDenied ?? 'Access denied'),
    '<p id="kc-error-message" role="alert">' + escape(message) + '</p>',
  );
}
async function denial(
  tokens: Tokens,
  reply: FastifyReply,
  client: Client,
  error: SessionDenied | FlowDenied,
) {
  await userEvent(tokens.dir, reply.request.ip, 'LOGIN_ERROR', {
    clientId: client.clientId,
    userId: error.userId,
    error: error instanceof FlowDenied ? 'access_denied' : 'generic_authentication_error',
  });
  return { denied: error.message, status: error instanceof FlowDenied ? 401 : 403 };
}
export async function loginDenied(
  tokens: Tokens,
  reply: FastifyReply,
  client: Client,
  error: SessionDenied | FlowDenied,
  flow: Pick<Login, 'locale'> = {},
) {
  return deniedPage(tokens, reply, flow, await denial(tokens, reply, client, error));
}
async function checkPrior(tokens: Tokens, flow: Login, cookie?: string) {
  const proof = flow.stepUp;
  if (!proof) return;
  if (
    !cookie ||
    !equal(digest(cookie), proof.sso) ||
    !(await liveSession(tokens.db, proof.userId, proof, tokens.realm.rememberMe))
  )
    fail(400, 'Sign in again to continue');
  const state = await authentication(tokens.db, tokens.realm.id);
  const client = await tokens.dir.get('client', flow.clientId);
  const browser = browserBinding(state, tokens.realm, client, flow);
  const current = await tokens.db('sessions').where({ id: proof.sessionId }).first('verified_levels');
  if (!flow.assurance || priorLevel(state, browser, current?.verified_levels) < (flow.assurance.prior ?? 0))
    fail(400, 'Previous authentication expired. Sign in again.');
  checkLevelPolicy(state, browser, flow.assurance);
}
function checkAuthorizationSettings(tokens: Tokens, client: Client, flow: Login) {
  if (flow.authorizationClient) {
    const rules = requestPolicies(tokens.realm, client, {
      acr: flow.browserPolicy?.acr,
      grant: grantFor(flow),
      scope: flow.requestedScope ?? flow.scope,
    });
    if (
      client.clientId !== flow.authorizationClient ||
      flowError(client, flow, flow.mode) ||
      responsePolicyError(rules, flow) ||
      !intentApprovalMatches(
        rules,
        tokens.intentBindingOrigins,
        client.clientId,
        flow.requestedClaims,
        flow.intentApproval,
      ) ||
      (flow.frontChannel?.identity && !flow.nonce) ||
      !requestMethodAllowed(client, !!flow.pushed, flow.requestEvidence) ||
      requestPolicyError(rules, !!flow.pushed, flow.requestEvidence) ||
      !allowed(flow.redirect, client.redirectUris, tokens.issuer) ||
      (!flow.pushed && (requiresPar(client) || rules.some((r) => r.executor === 'secure-par-content'))) ||
      (grantFor(flow) !== 'implicit' &&
        !flow.challenge &&
        (client.publicClient ||
          client.attributes['pkce.code.challenge.method'] ||
          rules.some((r) => r.executor === 'pkce-enforcer')))
    )
      fail(400, 'Authorization settings changed. Start sign-in again.', 'invalid_request');
  }
}

async function authorize(
  tokens: Tokens,
  reply: FastifyReply,
  flow: Login,
  user: User,
  client: Client,
  cookie: string,
  existingSession?: string,
  silent = !!flow.passiveBroker,
) {
  if (flow.certificate && !currentCertificateProof(user.id, flow.certificate.credential))
    fail(400, 'Start certificate sign-in again.');
  requireReady(tokens.dir, user);
  checkMapping(client, tokens.realm, flow.assurance);
  checkAuthorizationSettings(tokens, client, flow);
  if (flow.recent) {
    if (flow.recent.userId !== user.id) fail(400, 'Sign in again to continue');
    const current = reply.request.cookies.KEYCLOAK_IDENTITY;
    if (!current || !equal(digest(current), flow.recent.sso)) fail(400, 'Sign in again to continue');
    cookie = current;
    existingSession = flow.recent.sessionId;
  }
  const currentCookie = reply.request.cookies.KEYCLOAK_IDENTITY;
  if (flow.stepUp) {
    await checkPrior(tokens, flow, currentCookie);
    if (flow.stepUp.userId !== user.id) fail(400, 'Sign in again to continue');
    existingSession = flow.stepUp.sessionId;
    cookie = currentCookie!;
  }
  if (
    !existingSession &&
    currentCookie &&
    flow.reauthenticate === digest(currentCookie) &&
    flow.used?.length
  ) {
    const prior = await tokens
      .db('sessions')
      .where({ realm: tokens.realm.id, user_id: user.id, sso: flow.reauthenticate })
      .whereNull('offline_scope_id')
      .where('expires', '>', now())
      .first('id');
    if (prior) {
      existingSession = prior.id;
      cookie = currentCookie;
    }
  }
  if (flow.reauthUser && (!existingSession || user.id !== flow.reauthUser.id))
    fail(400, 'Sign in again to continue');
  const limits: SessionLimit[] = [];
  if (flow.identityLink) {
    const next = await nextBrokerFactor(
      tokens.dir,
      flow,
      user,
      await configuredCredentials(tokens, user.id),
      client.clientId,
      reply.request.ip,
      limits,
      reply.request,
    );
    if (next && 'denied' in next) return deniedPage(tokens, reply, flow, next);
    if (next) fail(400, 'Post login requirements changed. Start sign-in again.');
  }
  async function continuationProof() {
    const credential = flow.identityLink
      ? await tokens.db('federated_identities').where({ id: flow.identityLink, user_id: user.id }).first()
      : existingSession
        ? { id: existingSession }
        : flow.certificate
          ? { id: flow.certificate.credential }
          : flow.proof
            ? await tokens.db('credentials').where({ user_id: user.id, id: flow.proof }).first()
            : await userPassword(tokens.db, user.id);
    if (!credential) fail(400, 'Sign in again to continue');
    return { userId: user.id, credential: credential.id, sessionId: existingSession };
  }
  if (
    tokens.realm.organizationsEnabled &&
    !flow.organizationId &&
    flow.scope.split(' ').includes('organization')
  ) {
    const choices = (await memberOrganizations(tokens.dir, user.id))
      .filter((o) => o.enabled)
      .map(({ id, alias, name }) => ({ id, alias, name }));
    if (choices.length === 1) flow.organizationId = choices[0]!.id;
    if (choices.length > 1) {
      if (silent) return redirect(reply, tokens, flow, { error: 'interaction_required' });
      return loginForm(tokens, reply, {
        ...flow,
        selection: { ...(await continuationProof()), choices },
      });
    }
  }
  // Resolve application encryption keys before admitting the session and opening its transaction.
  const encryption = flow.saml ? await validateSaml(tokens, client, flow.saml) : undefined;
  if (!flow.saml && client.protocol !== 'openid-connect') fail(400, 'Invalid login protocol');
  const offline = !flow.saml && flow.scope.split(' ').includes(offlineScope);
  if (!flow.identityLink) {
    try {
      limits.push(
        ...(await browserLimits(
          tokens.dir,
          client,
          user,
          flow.scope,
          flow.used,
          !!existingSession && !flow.used?.length,
          flow.startedBranches,
          flow.assurance,
          flow,
          reply.request,
        )),
      );
    } catch (error) {
      if (error instanceof FlowDenied) return loginDenied(tokens, reply, client, error, flow);
      throw error;
    }
  }
  const cookieOnly = !!existingSession && !flow.used?.length;
  const assurance = flow.assurance;
  // A policy level belongs to this completed browser flow, never to the incoming request or to a reusable proof.
  const selectedLevel = flow.browserPolicy?.selection?.level;
  if (assurance && selectedLevel !== undefined && !flow.identityLink && flow.used?.length)
    assurance.level = Math.max(assurance.level, selectedLevel);
  const required = flow.saml?.requiredLevel ?? (assurance?.essential ? assurance.requested : 0);
  if (effectiveLevel(assurance, cookieOnly) < required) {
    await userEvent(tokens.dir, reply.request.ip, 'LOGIN_ERROR', {
      clientId: client.clientId,
      userId: user.id,
      error: 'access_denied',
    });
    return deniedPage(tokens, reply, flow, {
      denied: 'Requested authentication level was not reached',
      status: 400,
    });
  }
  if (client.consentRequired) {
    const scopes = await consentRequest(tokens.dir, user, client, flow);
    if (scopes.length) {
      if (silent) return redirect(reply, tokens, flow, { error: 'interaction_required' });
      return loginForm(tokens, reply, {
        ...flow,
        approval: {
          ...(await continuationProof()),
          application: client.name || client.clientId,
          publicId: client.clientId,
          scopes,
        },
      });
    }
  }
  const homeOnly = flow.joined && (client.publicClient || client.attributes['pkce.code.challenge.method']);
  const encode = flow.saml || homeOnly ? undefined : await prepareResponse(tokens, client, flow);
  const front = encode ? await tokens.prepareFrontChannel(client, user, flow) : undefined;
  const { pushed, sessionNotes, brokerLogin, requestedClaims, completed: executions } = flow;
  const broker = brokerLogin?.binding;
  if (flow.certificate) {
    delete flow.certificate;
    delete flow.proof;
  }
  delete flow.pushed;
  delete flow.brokerParameters;
  delete flow.requestEvidence;
  delete flow.intentApproval;
  delete flow.sessionNotes;
  delete flow.requestedClaims;
  delete flow.assurance;
  delete flow.browserPolicy;
  delete flow.stepUp;
  delete flow.completed;
  if (brokerLogin) delete brokerLogin.binding;
  let session, send: SendResponse | undefined;
  const saml = flow.saml;
  try {
    session = await tokens.create(client, user, flow.scope, {
      sso: offline ? null : digest(cookie),
      rememberMe: !!flow.rememberMe,
      organizationId: flow.organizationId,
      notes: sessionNotes,
      requestedClaims,
      completed: executions,
      assurance,
      cookieOnly,
      broker,
      pushed,
      authenticatedAt: flow.authTime,
      limits,
      existingSession,
      ...(encode
        ? {
            onAdmit: async (dir, admitted) => {
              const fields = await successFields(dir, admitted, flow);
              await front?.(dir, admitted, fields);
              send = await encode(fields);
            },
          }
        : saml
          ? {
              onAdmit: async (dir, admitted) => {
                send = await samlSuccess(
                  new Tokens(dir, tokens.issuer),
                  saml,
                  client,
                  user,
                  admitted,
                  encryption,
                  assurance?.level ?? -1,
                );
              },
            }
          : {}),
    });
  } catch (error) {
    if (saml && error instanceof MissingNameId) return samlError(tokens, reply, saml, 'InvalidNameIDPolicy');
    if (error instanceof SessionDenied) return loginDenied(tokens, reply, client, error, flow);
    throw error;
  }
  if (flow.brokerLogin?.post)
    await userEvent(tokens.dir, reply.request.ip, 'IDENTITY_PROVIDER_POST_LOGIN', {
      clientId: client.clientId,
      userId: user.id,
      sessionId: session.sign_in ?? session.id,
      details: { identity_provider: flow.brokerLogin.alias },
    });
  await userEvent(tokens.dir, reply.request.ip, 'LOGIN', {
    clientId: client.clientId,
    userId: user.id,
    sessionId: session.sign_in ?? session.id,
    details: {
      auth_method: client.protocol,
      ...(flow.brokerLogin ? { identity_provider: flow.brokerLogin.alias } : {}),
      ...(session.remember_me ? { remember_me: 'true' } : {}),
    },
  });
  if (!offline || !existingSession) loginCookies(reply, tokens, session, cookie, user.username);
  if (homeOnly && !saml) return reply.redirect(flow.redirect, 302);
  if (!send) fail(500, 'Missing authorization response');
  return send(reply);
}
// Each submitted form is a new request and can see different directory policy and profile data.
async function browserUser(tokens: Tokens, id: string) {
  const user = await validatedUser(tokens.dir, await tokens.dir.get('user', id));
  if (!user?.enabled) fail(400, 'Account disabled');
  return user;
}

async function primaryMethods(tokens: Tokens, plan: PasskeyPlan, userId?: string) {
  if (!userId || plan.afterPassword) return primarySelection(plan);
  const configured = await configuredCredentials(tokens, userId);
  if (configured.has('webauthn-passwordless')) {
    const { rpID } = webAuthnPolicy(tokens.realm, tokens.issuer, 'webauthn-passwordless');
    if (!(await userKeys(tokens.db, userId, 'webauthn-passwordless', rpID)).length)
      configured.delete('webauthn-passwordless');
  }
  return primarySelection(plan, configured);
}

async function loginForm(
  tokens: Tokens,
  reply: FastifyReply,
  flow: Login,
  error: boolean | string = false,
  codes?: string[],
) {
  const certificate = flow.certificate;
  const initial =
    (!certificate || certificate.stage === 'available') &&
    !flow.linkRequest &&
    !flow.pendingLink &&
    !flow.brokerReview &&
    !flow.address &&
    !flow.recovery &&
    !flow.signup &&
    !flow.deletion &&
    !flow.terms &&
    !flow.editProfile &&
    !flow.removal &&
    !flow.selection &&
    !flow.approval &&
    !flow.codeInput &&
    !flow.codeSetup &&
    !flow.otp &&
    !flow.update &&
    !flow.device?.approval;
  const separate = initial && flow.usernameFirst && !flow.registration && !flow.factor;
  const identified = flow.selectedAccount ?? flow.reauthUser;
  const usernameOnly = !!separate && (!identified || !!flow.reauthUser?.chooseProvider);
  const primaryPlan =
    initial && !flow.registration && !flow.factor && !usernameOnly ? flow.passkeyPlan : undefined;
  if (primaryPlan && !flow.primary) flow.primary = await primaryMethods(tokens, primaryPlan, identified?.id);
  const dedicated = !!primaryPlan && flow.primary?.selected === primaryPlan.key;
  const passwordOnly = !!separate && !usernameOnly && !dedicated;
  const inlinePasskeys =
    initial && !flow.passkeyPlan && tokens.realm.webAuthnPolicyPasswordlessPasskeysEnabled;
  const keys =
    !flow.methods?.selecting &&
    !flow.primary?.selecting &&
    (flow.registration || flow.factor || dedicated || inlinePasskeys)
      ? await keyControls(tokens, reply, flow.registration, flow.factor, dedicated, identified?.id)
      : undefined;
  if (keys) flow.ceremony = keys.ceremony;
  else delete flow.ceremony;
  const number =
    flow.codeInput && !flow.methods?.selecting ? await nextCode(tokens.db, flow.codeInput) : undefined;
  const binding = random();
  const name = escape(tokens.realm.displayName ?? tokens.realm.realm);
  const locale = flow.locale ?? loginLocale(tokens, reply);
  const messages = await translations(tokens.db, tokens.realm, locale, true);
  const label = (key: string, fallback: string) => escape(messages[key] ?? fallback);
  const policy = flow.signup
    ? signupPolicy(tokens.dir, await authentication(tokens.db, tokens.realm.id))
    : undefined;
  const terms = flow.terms || policy?.terms ? termsPage(messages, locale, !!flow.signup) : undefined;
  if (flow.terms && terms) flow.terms.version = terms.version;
  if (flow.signup && terms) flow.signupTerms = terms.version;
  else delete flow.signupTerms;
  const key = await ticket(tokens, 'login', { ...flow, binding: digest(binding) }, 300, loginOwner(flow));
  reply.setCookie('AUTH_SESSION_ID', binding, cookieOptions(tokens, 300));
  const link = (page: string) => escape(tokens.issuer + '/login-actions/' + page + '?session_code=' + key);
  const menu =
    flow.approval || flow.codeSetup || flow.certificate || flow.methods?.selecting
      ? ''
      : localeSelector(
          tokens.realm,
          reply,
          locale,
          link(flow.signup ? 'registration' : flow.recovery ? 'reset-credentials' : 'authenticate'),
          messages,
          keys?.nonce,
        );
  if (flow.deletion)
    return deletionForm(reply, locale, name, flow.deletion, link('authenticate'), label, menu);
  if (flow.terms && terms)
    return browserPage(
      reply,
      locale,
      name,
      terms.title,
      menu +
        '<form id="kc-terms-form" method="post" action="' +
        link('authenticate') +
        '">' +
        terms.fields +
        '</form>',
    );
  const primaryChoice =
    certificate?.passwordId && (certificate.stage === 'confirm' || certificate.stage === 'available')
      ? '<form id="kc-select-try-another-way-form" method="post" action="' +
        link('authenticate') +
        '"><button id="try-another-way" type="submit" name="tryAnotherWay" value="on">' +
        label('doTryAnotherWay', 'Try another way') +
        '</button></form>'
      : '';
  if (certificate?.stage === 'confirm')
    return browserPage(
      reply,
      locale,
      name,
      label('doLogIn', 'Sign in'),
      confirmCertificate(reply.request, certificate, link('authenticate'), label) + primaryChoice,
    );
  if (certificate?.stage === 'select')
    return browserPage(
      reply,
      locale,
      name,
      label('loginChooseAuthenticator', 'Select login method'),
      chooseCertificate(certificate, link('authenticate'), label),
    );
  if (flow.codeSetup) {
    if (!codes) fail(400, 'Start recovery code setup again');
    return recoveryPage(reply, locale, name, link('authenticate'), flow.codeSetup, codes, label);
  }
  if (primaryPlan && flow.primary?.selecting)
    return browserPage(
      reply,
      locale,
      name,
      label('loginChooseAuthenticator', 'Select login method'),
      primaryMenu(primaryPlan, flow.primary, link('authenticate'), label),
    );
  if (flow.methods?.selecting)
    return browserPage(
      reply,
      locale,
      name,
      label('loginChooseAuthenticator', 'Select login method'),
      methodMenu(flow.methods, link('authenticate'), label),
    );
  let title = flow.update ? label('doSubmit', 'Update password') : label('doLogIn', 'Sign in');
  let message = flow.update
    ? label('notMatchPasswordMessage', 'Enter the same password in both fields.')
    : label('invalidUserMessage', 'Invalid username or password.');
  if (usernameOnly)
    message = tokens.realm.loginWithEmailAllowed
      ? label('invalidUsernameOrEmailMessage', 'Invalid username or email.')
      : label('invalidUsernameMessage', 'Invalid username.');
  if (passwordOnly) message = label('invalidPasswordMessage', 'Invalid password.');
  const hint =
    tokens.realm.rememberMe && initial && !flow.device && !flow.reauthUser
      ? rememberedUsername(reply)
      : undefined;
  const username = flow.loginHint ?? hint ?? '';
  const selected = flow.rememberMe ?? (flow.loginHint === undefined && !!hint);
  const accountField =
    certificate?.stage === 'password'
      ? '<p id="kc-attempted-username">' + escape(certificate.username) + '</p>'
      : identified
        ? '<p id="kc-attempted-username">' + escape(identified.username) + '</p>'
        : `<label for="username">${tokens.realm.loginWithEmailAllowed ? label('usernameOrEmail', 'Username or email') : label('username', 'Username')}</label><input name="username" id="username" autocomplete="username" value="${escape(username)}" required autofocus>`;
  let fields = flow.update
    ? `<label for="password-new">${label('passwordNew', 'New password')}</label><input type="password" name="password-new" id="password-new" autocomplete="new-password" required autofocus>
     <label for="password-confirm">${label('passwordConfirm', 'Confirm password')}</label><input type="password" name="password-confirm" id="password-confirm" autocomplete="new-password" required>`
    : `${accountField}
     <label for="password">${label('password', 'Password')}</label><input type="password" name="password" id="password" autocomplete="current-password"${passwordOnly ? ' autofocus' : ''} required>`;
  if (usernameOnly) fields = accountField;
  if (dedicated && keys) {
    title = label('webauthn-login-title', 'Passkey sign-in');
    fields = (identified ? accountField : '') + keys.html;
  }
  if (separate && identified && !flow.stepUp) {
    fields +=
      '<p><a id="reset-login" href="' +
      link('restart') +
      '">' +
      label('restartLoginTooltip', 'Restart login') +
      '</a></p>';
  }
  if (flow.update) {
    fields +=
      '<label><input type="checkbox" name="logout-sessions" style="width:auto"> Sign out of other sessions</label>' +
      '<button id="kc-submit" name="login" type="submit">' +
      label('doSubmit', 'Submit') +
      '</button>';
    if (flow.update.optional)
      fields +=
        '<button id="kc-cancel" name="cancel-aia" value="true" type="submit" formnovalidate>' +
        label('doCancel', 'Cancel') +
        '</button>';
  }
  if (flow.linkRequest) {
    title = 'Link ' + escape(flow.linkRequest.name);
    fields =
      '<p>Continue to ' +
      escape(flow.linkRequest.name) +
      ' and sign in to connect your accounts.</p><button id="kc-continue" name="continue" value="true" type="submit">Continue</button><button id="kc-cancel" name="cancel-aia" value="true" type="submit">Cancel</button>';
  }
  if (
    flow.pendingLink &&
    !flow.deletion &&
    !flow.terms &&
    !flow.editProfile &&
    !flow.codeInput &&
    !flow.codeSetup &&
    !flow.otp &&
    !flow.update &&
    !flow.factor &&
    !flow.registration
  ) {
    title = 'Link your existing account';
    fields =
      '<p>Sign in to link ' +
      escape(flow.pendingLink.alias) +
      ' (' +
      escape(flow.pendingLink.username) +
      ') to your account for ' +
      escape(flow.pendingLink.email) +
      '.</p>' +
      fields;
  }
  if (flow.address) {
    title = label('updateEmailTitle', 'Update email');
    fields =
      '<label for="email">' +
      label('email', 'Email') +
      '</label><input id="email" type="email" name="email" value="' +
      escape(flow.address.email) +
      '" autocomplete="email" required autofocus>' +
      '<label><input type="checkbox" style="width:auto" name="logout-sessions" checked> Sign out of other sessions</label>' +
      '<button id="kc-submit" type="submit">' +
      label('doSubmit', 'Submit') +
      '</button>' +
      (flow.address.abandon
        ? '<button name="cancel-aia" value="true" id="kc-cancel" formnovalidate>Cancel</button>'
        : '');
  }
  if (flow.signup) {
    title = flow.invitation
      ? 'Create an account to join ' + escape(flow.invitation.organizationName)
      : label('doRegister', 'Register');
    message = label('registrationError', 'Check your account details and make sure the passwords match.');
    fields =
      registrationFields(tokens.realm, policy!.deferred, label, flow.scope, flow.invitation?.email) +
      (terms?.fields ?? '');
  }
  if (flow.brokerReview) {
    title = label('updateProfileTitle', 'Update account information');
    fields = profileForm(tokens.realm, flow.scope, label, flow.brokerReview.draft, undefined, false, true);
    message = label('invalidUserDetails', 'Check your account details.');
  }
  if (flow.editProfile) {
    title = label('updateProfileTitle', 'Update account information');
    const current = await browserUser(tokens, flow.editProfile.userId);
    const protect =
      !!current.email &&
      (tokens.realm.registrationEmailAsUsername ||
        actionEnabled(await authentication(tokens.db, tokens.realm.id), 'UPDATE_EMAIL'));
    fields = profileForm(tokens.realm, flow.scope, label, current, undefined, protect);
    fields += '<button id="kc-submit" type="submit">' + label('doSubmit', 'Submit') + '</button>';
    if (flow.editProfile.optional)
      fields +=
        '<button id="kc-cancel" name="cancel-aia" value="true" type="submit" formnovalidate>' +
        label('doCancel', 'Cancel') +
        '</button>';
    message = label('invalidUserDetails', 'Check the highlighted account details.');
  }
  if (flow.recovery) {
    title = label('emailForgotTitle', 'Forgot password?');
    fields =
      '<label for="username">' +
      (tokens.realm.loginWithEmailAllowed
        ? label('usernameOrEmail', 'Username or email')
        : label('username', 'Username')) +
      '</label><input id="username" name="username" autocomplete="username" required autofocus>';
  }
  if (flow.codeInput) {
    title = label('auth-recovery-code-header', 'Sign in with a recovery code');
    message = label('recovery-codes-error-invalid', 'Enter the requested recovery code.');
    fields =
      '<label for="recoveryCodeInput">' +
      label('auth-recovery-code-prompt', 'Recovery code #{0}').replace('{0}', String(number)) +
      '</label><input name="recoveryCodeInput" id="recoveryCodeInput" autocomplete="one-time-code" autofocus required>';
  }
  if (flow.otp) {
    title = flow.otp.enroll ? 'Set up authenticator' : 'Verify your identity';
    message = 'Enter a valid code from your authenticator app.';
    fields =
      (flow.otp.enroll
        ? await setupFields(flow.otp.enroll)
        : await otpDevices(tokens.db, flow.otp.id, flow.otp.selected)) +
      '<label for="otp">One-time code</label><input name="otp" id="otp" required inputmode="numeric" autocomplete="one-time-code" autofocus>';
  }
  if (flow.otp?.enroll) {
    fields +=
      '<label><input type="checkbox" name="logout-sessions" style="width:auto"> Sign out of other sessions</label>' +
      '<button id="saveTOTPBtn" type="submit">Save authenticator</button>';
    if (flow.otp.optional)
      fields +=
        '<button type="submit" id="cancelTOTPBtn" name="cancel-aia" value="true" formnovalidate>Cancel</button>';
  }
  if (flow.removal) {
    title = 'Remove credential';
    fields =
      '<p id="kc-delete-text">Remove <strong>' +
      escape(flow.removal.label) +
      '</strong> from your account?</p>' +
      '<button name="accept" id="kc-accept" value="true" type="submit">Confirm deletion</button>' +
      '<button name="cancel-aia" id="kc-decline" value="true" type="submit">Cancel</button>';
  }
  if (flow.selection) {
    title = label('organization.select', 'Select an organization to proceed');
    fields = flow.selection.choices
      .map(
        (o) =>
          '<button type="submit" id="organization-' +
          escape(o.alias) +
          '" name="kc.org" value="' +
          escape(o.alias) +
          '">' +
          escape(o.name) +
          '</button>',
      )
      .join('');
  }
  const scopeList = (scopes: Approval) =>
    '<ul class="consent-scopes">' +
    scopes.map(({ text }) => '<li>' + escape(text) + '</li>').join('') +
    '</ul>';
  if (flow.approval) {
    title = 'Grant Access to ' + escape(flow.approval.application);
    fields =
      '<p>' +
      label('oauthGrantInformation', 'Do you grant these access privileges?') +
      '</p>' +
      scopeList(flow.approval.scopes) +
      '<button id="kc-login" type="submit" name="accept" value="yes">' +
      label('doYes', 'Yes') +
      '</button><button id="kc-cancel" type="submit" name="cancel" value="no">' +
      label('doNo', 'No') +
      '</button>';
  }
  if (flow.device?.approval) {
    title = 'Connect device';
    fields =
      '<p>Allow <strong>' +
      escape(flow.device.name) +
      '</strong> to access your account?</p><p>Check the code shown on your device.</p><h2>' +
      escape(flow.device.code) +
      '</h2><p>Requested permissions</p>' +
      scopeList(flow.device.approval.scopes) +
      '<button type="submit" name="decision" value="deny">Decline</button>';
  }
  if (keys) {
    if (flow.registration || flow.factor) {
      title = flow.factor
        ? 'Verify your identity'
        : keys.ceremony.kind === 'webauthn'
          ? 'Register a security key'
          : 'Create a passkey';
      fields = keys.html;
      if (flow.registration?.optional)
        fields +=
          '<button id="cancelWebAuthnAIA" name="cancel-aia" value="true" type="submit" formnovalidate>' +
          label('doCancel', 'Cancel') +
          '</button>';
    } else fields = fields.replace('autocomplete="username"', 'autocomplete="username webauthn"');
  }
  if (
    initial &&
    !dedicated &&
    tokens.realm.rememberMe &&
    !flow.device &&
    !identified &&
    !flow.registration &&
    !flow.factor
  )
    fields +=
      '<label for="rememberMe"><input style="width:auto;margin:0 .5rem 0 0" type="checkbox" id="rememberMe" name="rememberMe"' +
      (selected ? ' checked' : '') +
      '>' +
      label('rememberMe', 'Remember me') +
      '</label>';
  if (typeof error === 'string') message = escape(error);
  if (
    initial &&
    !flow.registration &&
    !flow.factor &&
    !flow.action &&
    !flow.device &&
    !usernameOnly &&
    !dedicated &&
    tokens.realm.resetPasswordAllowed
  )
    fields +=
      '<p><a id="kc-reset-password" href="' +
      link('reset-credentials') +
      '">' +
      label('doForgotPassword', 'Forgot password?') +
      '</a></p>';
  const action = link(
    flow.approval
      ? 'consent'
      : flow.recovery
        ? 'reset-credentials'
        : flow.signup
          ? 'registration'
          : 'authenticate',
  );
  const changeMethod =
    (flow.methods && flow.methods.choices.length > 1) ||
    (primaryPlan && flow.primary && flow.primary.offered.length > 1)
      ? '<form id="kc-select-try-another-way-form" method="post" action="' +
        action +
        '"><button type="submit" id="try-another-way" name="tryAnotherWay" value="on">' +
        label('doTryAnotherWay', 'Try another way') +
        '</button></form>'
      : '';
  const social =
    initial &&
    !dedicated &&
    (!flow.passkeyPlan || flow.passkeyPlan.alternative) &&
    !passwordOnly &&
    !flow.action &&
    !flow.device &&
    !flow.registration &&
    !flow.factor
      ? await providerButtons(tokens, key)
      : '';
  const switchPage =
    flow.invitation || flow.pendingLink
      ? ''
      : flow.signup || flow.recovery
        ? '<p id="kc-form-options"><a href="' +
          link('authenticate') +
          '">' +
          label('backToLogin', 'Back to sign in') +
          '</a></p>'
        : initial &&
            !passwordOnly &&
            !flow.device &&
            !flow.registration &&
            !flow.factor &&
            !flow.action &&
            registrationAvailable(tokens.realm)
          ? '<p id="kc-registration">' +
            label('noAccount', 'New here?') +
            ' <a href="' +
            link('registration') +
            '">' +
            label('doRegister', 'Register') +
            '</a></p>'
          : '';
  return browserPage(
    reply,
    locale,
    name,
    title,
    `${menu}${error ? '<p role="alert">' + message + '</p>' : ''}
<form id="${dedicated ? 'webauth' : flow.approval ? 'kc-oauth-grant' : flow.codeInput ? 'kc-recovery-code-login-form' : flow.otp && !flow.otp.enroll ? 'kc-otp-login-form' : flow.address ? 'kc-update-email-form' : flow.recovery ? 'kc-reset-password-form' : flow.signup ? 'kc-register-form' : flow.brokerReview ? 'kc-idp-review-profile-form' : flow.editProfile ? 'kc-update-profile-form' : flow.update ? 'kc-passwd-update-form' : 'kc-form-login'}" method="post" action="${action}">
${fields}
${dedicated || flow.editProfile || flow.update || flow.otp?.enroll || flow.linkRequest || flow.address || flow.removal || flow.selection || flow.approval || flow.registration || flow.factor ? '' : '<button id="kc-login" name="decision" value="approve" type="submit">' + (flow.recovery ? label('doSubmit', 'Submit') : title) + '</button>'}${!dedicated && !flow.registration && !flow.factor && keys ? keys.html : ''}</form>${primaryChoice}${changeMethod}${switchPage}${social}`,
  );
}
export async function browser(
  req: FastifyRequest,
  reply: FastifyReply,
  tokens: Tokens,
  dummy: string,
  page:
    | 'auth'
    | 'device'
    | 'saml'
    | 'registrations'
    | 'authenticate'
    | 'restart'
    | 'consent'
    | 'registration'
    | 'reset-credentials'
    | 'broker-start'
    | 'broker-endpoint'
    | 'action-token' = 'auth',
  alias?: string,
  resolved?: ResolvedSaml,
) {
  let q =
    (page === 'auth' || page === 'registrations') && req.method === 'POST' ? form(req) : params(req.query);
  const { dir, db, realm } = tokens;
  const state = await authentication(db, realm.id);
  // Visiting a different form preserves the sign-in choice for Back to login.
  // Completing that other flow cannot award the selected browser flow's level.
  function completeOtherFlow(flow: Login) {
    const policy = flow.browserPolicy;
    if (!policy?.selection) return;
    delete flow.browserPolicy;
    delete flow.browserFlowId;
    delete flow.usernameFirst;
    delete flow.passkeyPlan;
    delete flow.primary;
    if (flow.assurance) {
      delete flow.assurance.policy;
      flow.assurance.requested = policy.originalLevel;
    }
  }
  async function requestActionLevel(
    user: User,
    flow: Login,
    browser: Flow,
    proof: Assurance,
    configured?: Set<string>,
  ) {
    if (!flow.action || flow.actionLevel !== undefined || !proof.policy) return;
    let target: string | undefined;
    if (flow.action === 'CONFIGURE_TOTP') target = 'otp';
    else if (flow.action === recoveryAction) target = recoveryType;
    else if (registrationAction(flow.action)) target = keyKind(flow.action);
    else if (flow.action === 'delete_credential' && flow.removeId)
      target = (await db('credentials').where({ user_id: user.id, id: flow.removeId }).first('type'))?.type;
    if (!target) return;
    flow.actionLevel = credentialLevel(
      state,
      browser,
      target,
      configured ?? (await configuredCredentials(tokens, user.id)),
    );
    proof.requested = Math.max(proof.requested, flow.actionLevel);
  }
  async function nextFactor(user: User, client: Client, flow: Login, limits?: SessionLimit[]) {
    const browser = browserBinding(state, realm, client, flow);
    const assurance = (flow.assurance ??= requestAssurance(
      client,
      realm,
      undefined,
      flow.requestedClaims,
      flow.saml?.requiredLevel,
    ));
    checkLevelPolicy(state, browser, assurance);
    const configured = await configuredCredentials(tokens, user.id);
    await requestActionLevel(user, flow, browser, assurance, configured);
    if (flow.identityLink)
      return nextBrokerFactor(dir, flow, user, configured, client.clientId, req.ip, limits, req);
    try {
      return await factors(
        {
          dir,
          user,
          scope: flow.scope,
          startedBranches: (flow.startedBranches ??= []),
          assurance,
          request: req,
          otpEvidence: flow,
        },
        state,
        browser.alias,
        configured,
        new Set(flow.used),
        limits,
      );
    } catch (error) {
      if (error instanceof FlowDenied) return denial(tokens, reply, client, error);
      throw error;
    }
  }
  async function finishLogin(user: User, client: Client, flow: Login): Promise<unknown> {
    const plan = certificatePlan(state, browserBinding(state, realm, client, flow));
    if (flow.certificate) {
      const login = flow.certificate;
      if (login.stage !== 'accepted' || user.id !== login.userId)
        fail(400, 'Start certificate sign-in again.');
      // An email action can resume a sign-in on a new request.
      if (!currentCertificateProof(user.id, login.credential)) {
        const checked = await recheckCertificate(dir, req, plan, login, flow.validatedPassword?.id);
        return withCertificateProof(login, () => finishLogin(checked, client, flow));
      }
    } else if (plan?.required) fail(400, 'Certificate authentication is required.');

    if (user.federationLink) {
      const current = await validatedUser(dir, user);
      if (!current?.enabled) fail(400, 'Account disabled');
      user = current;
    }
    if (flow.pendingLink && user.id !== flow.pendingLink.id)
      fail(400, 'Sign in to the matching local account');
    if (flow.joined) await verifyJoined(dir, flow.joined, user.id);
    flow.locale = resolveUserLocale(realm, user, flow);
    const limits: SessionLimit[] = [];
    const next = flow.recent ? undefined : await nextFactor(user, client, flow, limits);
    if (next && 'denied' in next) return deniedPage(tokens, reply, flow, next);
    if (next && flow.passiveBroker) return redirect(reply, tokens, flow, { error: 'interaction_required' });
    if (next && !next.enroll) {
      const credential =
        flow.identityLink ??
        flow.certificate?.credential ??
        flow.proof ??
        flow.validatedPassword?.id ??
        (await userPassword(db, user.id))?.id;
      if (!credential) fail(400, 'Sign in again to continue');
      if (next.choices?.length) flow.methods = { choices: next.choices, selecting: false, otpTries: 0 };
      setChallenge(flow, next.kind, user.id, credential, next.executionId ?? next.choices?.[0]?.id);
      return loginForm(tokens, reply, flow);
    }
    if (!next && flow.actionLevel && effectiveLevel(flow.assurance, !!flow.recent) < flow.actionLevel)
      fail(400, 'Sign in again to manage this credential');
    if (limits.length) {
      const cookie = req.cookies.KEYCLOAK_IDENTITY;
      const sso = cookie && digest(cookie) === flow.reauthenticate ? flow.reauthenticate : null;
      try {
        await checkSessionLimit(db, { realm: realm.id, user_id: user.id, client_id: client.id, sso }, limits);
      } catch (error) {
        if (error instanceof SessionDenied) return loginDenied(tokens, reply, client, error, flow);
        throw error;
      }
    }
    const validated = flow.validatedPassword;
    if (
      validated &&
      !flow.passwordDone &&
      actionEnabled(state, 'UPDATE_PASSWORD') &&
      !user.requiredActions.includes('UPDATE_PASSWORD') &&
      expiredPassword(realm.passwordPolicy, validated.created)
    ) {
      user = await db.transaction(async (tx) => {
        const row = await tx('entities')
          .where({ id: user.id, kind: 'user', realm: realm.id })
          .forUpdate()
          .first('data');
        if (!row || (await userPassword(tx, user.id))?.id !== validated.id)
          fail(400, 'Sign in again to update your password');
        const current: User = JSON.parse(row.data);
        if (!current.enabled) fail(400, 'Account disabled');
        if (!current.requiredActions.includes('UPDATE_PASSWORD')) {
          current.requiredActions.push('UPDATE_PASSWORD');
          await tx('entities')
            .where({ id: user.id })
            .update({ data: JSON.stringify(current) });
        }
        return current;
      });
    }
    const verifyDomain =
      !next && flow.identityLink && (await checkEnrollment(tokens, user, flow.identityLink));
    user = await applyUserLocale(tokens, reply, flow, user, client.clientId, state);
    const pending = new Set([...user.requiredActions, flow.action]);
    if (
      flow.cancelled &&
      flow.action === deleteAccountAction &&
      !user.requiredActions.includes(deleteAccountAction)
    )
      pending.delete(deleteAccountAction);
    if (flow.profileDone) {
      pending.delete('UPDATE_PROFILE');
      pending.delete('VERIFY_PROFILE');
    }
    if (needsProfile(realm, user, flow.scope) && actionEnabled(state, 'VERIFY_PROFILE'))
      pending.add('VERIFY_PROFILE');
    if ((verifyDomain || realm.verifyEmail) && !user.emailVerified) pending.add('VERIFY_EMAIL');
    if (flow.emailDone || (!user.email && pending.has('VERIFY_PROFILE'))) pending.delete('VERIFY_EMAIL');
    if (flow.addressDone) pending.delete('UPDATE_EMAIL');
    if (pending.has('UPDATE_EMAIL') && actionEnabled(state, 'UPDATE_EMAIL')) pending.delete('VERIFY_EMAIL');
    if (next?.enroll)
      pending.add(
        next.kind === recoveryType
          ? recoveryAction
          : next.kind === 'otp'
            ? 'CONFIGURE_TOTP'
            : 'webauthn-register',
      );
    if (flow.codesDone) pending.delete(recoveryAction);
    if (flow.enrolled) pending.delete('CONFIGURE_TOTP');
    if (flow.passwordDone) pending.delete('UPDATE_PASSWORD');
    for (const completed of flow.registered ?? []) pending.delete(completed);
    const action = state.actions
      .filter((a) => a.enabled && pending.has(a.alias))
      .sort((a, b) => a.priority - b.priority)[0]?.alias;
    if (action && flow.passiveBroker) return redirect(reply, tokens, flow, { error: 'interaction_required' });
    if (action === deleteAccountAction) {
      if (user.serviceAccountClientId || !(await accountDeletionRole(dir, user.id)))
        return deletionResult(tokens, reply, flow.locale ?? selectLocale(realm), false);
      const credential =
        flow.identityLink ??
        flow.proof ??
        flow.validatedPassword?.id ??
        (flow.used?.includes('password') ? (await userPassword(db, user.id))?.id : undefined);
      if (!credential || flow.recent) fail(400, 'Sign in again to delete your account.');
      return loginForm(tokens, reply, {
        ...flow,
        deletion: {
          userId: user.id,
          username: user.username,
          directoryId: user.federationLink ?? null,
          credential,
          optional: flow.action === action && !user.requiredActions.includes(action),
        },
      });
    }
    if (action === termsAction) {
      const credential =
        flow.recent ??
        flow.identityLink ??
        flow.proof ??
        flow.validatedPassword?.id ??
        flow.stepUp ??
        (await userPassword(db, user.id))?.id;
      if (!credential) fail(400, 'Sign in again to review the terms.');
      return loginForm(tokens, reply, { ...flow, terms: { userId: user.id, credential } });
    }
    if (action === 'VERIFY_PROFILE' || action === 'UPDATE_PROFILE') {
      const credential =
        flow.recent ?? flow.identityLink ?? flow.proof ?? (await userPassword(db, user.id))?.id;
      if (!credential) fail(400, 'Sign in again to update your profile');
      return loginForm(tokens, reply, {
        ...flow,
        editProfile: {
          userId: user.id,
          credential,
          action,
          optional:
            flow.action === action && action === 'UPDATE_PROFILE' && !user.requiredActions.includes(action),
        },
      });
    }
    if (action === 'VERIFY_EMAIL') {
      const resend = await issueEmail(tokens, user, client, 'verify', ['VERIFY_EMAIL'], req.ip, {
        login: flow,
      });
      return inboxPage(tokens, reply, false, resend);
    }
    if (action) {
      const password = await userPassword(db, user.id);
      const localProof = flow.recent ?? flow.stepUp ?? flow.proof ?? password?.id;
      if (action === 'idp_link' && flow.linkAlias) {
        const p = await canLink(dir, user, client, flow.scope, flow.linkAlias);
        const credential = localProof;
        if (!credential) fail(400, 'Sign in again to link this account');
        return loginForm(tokens, reply, {
          ...flow,
          linkRequest: {
            userId: user.id,
            credential,
            alias: p.alias,
            providerId: p.internalId,
            name: p.displayName || p.alias,
          },
        });
      }
      if (action === 'UPDATE_EMAIL') {
        const credential = localProof;
        if (!credential) fail(400, 'Sign in again to continue');
        return loginForm(tokens, reply, {
          ...flow,
          address: {
            userId: user.id,
            credential,
            email: user.attributes['kc.email.pending']?.[0] ?? user.email ?? '',
            abandon: flow.action === action && !user.requiredActions.includes(action),
          },
        });
      }
      if (action === 'delete_credential' && flow.removeId) {
        const proof = localProof;
        if (!proof) fail(400, 'Sign in again to continue');
        return loginForm(tokens, reply, {
          ...flow,
          removal: await removalRequest(db, user.id, flow.removeId, proof),
        });
      }
      if (action === recoveryAction) {
        const credential = flow.identityLink ?? localProof;
        if (!credential) fail(400, 'Sign in again to generate recovery codes');
        const optional =
          flow.action === action && !user.requiredActions.includes(action) && next?.kind !== recoveryType;
        const { setup, codes } = await generateCodes(db, { userId: user.id, credential }, optional);
        return loginForm(tokens, reply, { ...flow, codeSetup: setup }, false, codes);
      }
      if (registrationAction(action)) {
        const proof = flow.identityLink ?? localProof;
        if (!proof) fail(400, 'Sign in again to register a credential');
        return loginForm(tokens, reply, {
          ...flow,
          registration: {
            userId: user.id,
            credential: proof,
            action,
            optional:
              flow.action === action && !user.requiredActions.includes(action) && next?.kind !== 'webauthn',
          },
        });
      }
      if (action === 'UPDATE_PASSWORD') {
        if (!password && !flow.recent && !flow.proof) fail(400, 'Sign in again to update your password');
        return loginForm(tokens, reply, {
          ...flow,
          update: {
            id: user.id,
            credential: password?.id ?? null,
            optional: flow.action === action && !user.requiredActions.includes(action),
          },
        });
      }
      if (action === 'CONFIGURE_TOTP') {
        const credential = flow.identityLink ?? localProof;
        if (!credential) fail(400, 'Sign in again to continue');
        const proof = { id: user.id, credential };
        return loginForm(tokens, reply, {
          ...flow,
          otp: {
            ...proof,
            enroll: newAuthenticator(realm, user),
            tries: 0,
            optional:
              flow.action === action && !user.requiredActions.includes(action) && next?.kind !== 'otp',
          },
        });
      }
    }
    if (next || (pending.has(flow.action) && flow.action))
      fail(400, 'Required authentication action is unavailable');
    if (flow.device) {
      requireReady(dir, user);
      const row = flow.certificate
        ? { id: flow.certificate.credential }
        : flow.proof
          ? await db('credentials').where({ id: flow.proof, user_id: user.id }).first()
          : await userPassword(db, user.id);
      if (!row) fail(400, 'Sign in again to continue');
      flow.device.approval = {
        userId: user.id,
        credential: row.id,
        scopes: await consentRequest(dir, user, client, flow, true),
      };
      return loginForm(tokens, reply, flow);
    }
    if (flow.pendingLink) {
      requireReady(dir, user);
      if (!flow.used?.includes('password')) fail(400, 'Local sign-in required');
      const completed = await completeLink(tokens, user, flow.pendingLink, req.ip);
      flow.identityLink = completed.id;
      delete flow.pendingLink;
      return finishLogin(completed.user, client, flow);
    }
    reply.clearCookie('AUTH_SESSION_ID', cookieOptions(tokens, 0));
    return authorize(tokens, reply, flow, user, client, random());
  }
  async function acceptCertificate(flow: Login, client: Client, user: User, plan: CertificatePlan) {
    const login = flow.certificate!;
    if (flow.reauthUser && flow.reauthUser.id !== user.id) fail(400, 'Sign in to the same account.');
    if (plan.requirePassword && !flow.validatedPassword) {
      login.stage = 'password';
      return loginForm(tokens, reply, flow);
    }
    login.stage = 'accepted';
    flow.proof = login.credential;
    flow.used = ['cert', ...(flow.validatedPassword ? ['password'] : [])];
    const browser = browserBinding(state, realm, client, flow);
    flow.completed = completed(
      state,
      browser.alias,
      [browserCertificate, ...(flow.validatedPassword ? [plan.passwordProvider ?? combinedForm] : [])],
      flow.completed,
    );
    return withCertificateProof(login, () => finishLogin(user, client, flow));
  }
  async function startCertificate(
    flow: Login,
    client: Client,
    plan: CertificatePlan,
    silent: boolean,
    candidate?: Awaited<ReturnType<typeof identifyCertificate>>,
  ) {
    const { login, user, message } = candidate ?? (await identifyCertificate(dir, req, plan));
    if (!login || !user) {
      if (!plan.password)
        return deniedPage(tokens, reply, flow, { status: 400, denied: 'Invalid username or password.' });
      if (silent) return redirect(reply, tokens, flow, { error: 'login_required' });
      return loginForm(tokens, reply, flow, message ?? false);
    }
    flow.certificate = login;
    if (plan.certificateFirst && plan.auto && !(silent && plan.requirePassword)) {
      if (silent) flow.passiveBroker = true;
      return acceptCertificate(flow, client, user, plan);
    }
    if (silent) return redirect(reply, tokens, flow, { error: 'login_required' });
    return loginForm(tokens, reply, flow);
  }
  if (page === 'device') {
    const code = (req.method === 'POST' ? form(req) : q).user_code;
    if (!code) return deviceForm(reply);
    const flow: Login = {
      ...(await findDevice(tokens, code)),
      locale: loginLocale(tokens, reply),
      binding: '',
      redirect: '',
      mode: 'query',
    };
    const client = await dir.get('client', flow.clientId);
    const plan = certificatePlan(state, browserBinding(state, realm, client, flow));
    return plan ? startCertificate(flow, client, plan, false) : loginForm(tokens, reply, flow);
  }
  if (page === 'broker-endpoint' && alias) {
    const result = await brokerCallback(tokens, req, reply, alias, q);
    if ('continued' in result) return reply;
    if ('claimDenied' in result)
      return deniedPage(tokens, reply, result.flow, {
        denied: 'federatedIdentityUnmatchedEssentialClaimMessage',
        status: 502,
      });
    if ('denied' in result) return redirect(reply, tokens, result.flow, { error: result.error });
    if ('review' in result || 'link' in result) {
      if (result.flow.passiveBroker)
        return redirect(reply, tokens, result.flow, { error: 'interaction_required' });
      return loginForm(tokens, reply, result.flow);
    }
    if ('connected' in result) {
      delete result.flow.linkRequest;
      reply.clearCookie('AUTH_SESSION_ID', cookieOptions(tokens, 0));
      return authorize(tokens, reply, result.flow, result.user, result.client, random());
    }
    const binding = random();
    result.flow.binding = digest(binding);
    reply.setCookie('AUTH_SESSION_ID', binding, cookieOptions(tokens, 300));
    return finishLogin(result.user, result.client, result.flow);
  }
  if (page === 'action-token' && q.key?.startsWith('org.'))
    return acceptInvitation(tokens, req, reply, q.key);
  if (page === 'registrations' && q.token !== undefined) {
    const invite = await invitedSignup(tokens, q);
    const client = await dir.get('client', invite.clientId);
    return loginForm(tokens, reply, {
      ...invite,
      signup: true,
      locale: loginLocale(tokens, reply),
      binding: '',
      scope: await requestedScopes(dir, client, undefined),
      mode: 'query',
    });
  }
  if (page === 'action-token') return completeEmail(tokens, req, reply, finishLogin);
  if (
    page === 'broker-start' ||
    page === 'authenticate' ||
    page === 'restart' ||
    page === 'consent' ||
    page === 'registration' ||
    (page === 'reset-credentials' && (req.method === 'POST' || q.session_code !== undefined))
  ) {
    const flow: Login = await consume<Login>(tokens, 'login', q.session_code ?? '');
    if (!!flow.approval !== (page === 'consent')) fail(400, 'Invalid approval form');
    if (!req.cookies.AUTH_SESSION_ID || !equal(flow.binding, digest(req.cookies.AUTH_SESSION_ID)))
      fail(400, 'Invalid browser session');
    await checkPrior(tokens, flow, req.cookies.KEYCLOAK_IDENTITY);
    if (flow.recent)
      await checkActionSession(db, realm, state, flow.action, flow.recent, req.cookies.KEYCLOAK_IDENTITY);
    const client = await dir.get('client', flow.clientId);
    const browser = browserBinding(state, realm, client, flow);
    checkMapping(client, realm, flow.assurance);
    if (flow.assurance) checkLevelPolicy(state, browser, flow.assurance);
    if (flow.saml) await validateSaml(tokens, client, flow.saml);
    if (
      !client.enabled ||
      client.bearerOnly ||
      (flow.device
        ? !deviceEnabled(client)
        : disabledFlow(client, flow) ||
          (!flow.saml && !allowed(flow.redirect, client.redirectUris, tokens.issuer)))
    )
      fail(400, 'Invalid client');
    // Validate the pending request before recording consent or changing the account.
    checkAuthorizationSettings(tokens, client, flow);
    const plan = certificatePlan(state, browser);
    if (req.method === 'GET') {
      if (page === 'restart') {
        if (
          !flow.usernameFirst ||
          !(flow.selectedAccount || flow.reauthUser) ||
          flow.stepUp ||
          flow.certificate ||
          flow.used ||
          flow.recent ||
          flow.identityLink ||
          flow.approval ||
          flow.signup ||
          flow.recovery
        )
          fail(400, 'Start sign-in again.');
        delete flow.selectedAccount;
        delete flow.primary;
        delete flow.reauthUser;
        delete flow.reauthenticate;
        delete flow.loginHint;
        delete flow.rememberMe;
        return loginForm(tokens, reply, flow);
      }
      if (q.kc_locale !== undefined) {
        const expected = flow.signup ? 'registration' : flow.recovery ? 'reset-credentials' : 'authenticate';
        if (
          page !== expected ||
          flow.approval ||
          flow.codeSetup ||
          flow.certificate ||
          flow.methods?.selecting ||
          (flow.signup && !flow.invitation && !registrationAvailable(realm)) ||
          (flow.recovery && !realm.resetPasswordAllowed)
        )
          fail(400, 'Invalid language selection');
        const pending = flow.terms ?? flow.editProfile ?? flow.deletion;
        if (pending) {
          const user = await browserUser(tokens, pending.userId);
          if (!(await factorProof(db, user.id, pending.credential, flow.identityLink, true)))
            fail(400, 'Sign in again to continue');
          if (
            flow.terms &&
            (!user.requiredActions.includes(termsAction) || !actionEnabled(state, termsAction))
          )
            fail(400, 'The required action is no longer available.');
          if (
            flow.deletion &&
            (!actionEnabled(state, deleteAccountAction) || !(await accountDeletionRole(dir, user.id)))
          )
            return deletionResult(tokens, reply, flow.locale ?? selectLocale(realm), false);
          chooseLocale(tokens, reply, flow, q.kc_locale);
          await applyUserLocale(tokens, reply, flow, user, client.clientId, state);
        } else chooseLocale(tokens, reply, flow, q.kc_locale);
        return loginForm(tokens, reply, flow);
      }
      if (
        flow.passkeyPlan &&
        page === 'broker-start' &&
        (!flow.passkeyPlan.alternative || flow.primary?.selected === flow.passkeyPlan.key)
      )
        fail(400, 'Choose an available sign-in method.');
      if (
        flow.passkeyPlan &&
        page === 'reset-credentials' &&
        (!flow.passkeyPlan.password || flow.primary?.selected !== flow.passkeyPlan.password)
      )
        fail(400, 'Password recovery is unavailable on this form.');
      delete flow.primary;
      if (flow.selectedAccount) {
        if (page !== 'reset-credentials') fail(400, 'Restart sign-in to choose another account.');
        delete flow.selectedAccount;
        delete flow.rememberMe;
      }
      if (flow.certificate?.stage === 'available') delete flow.certificate;
      if (
        flow.certificate ||
        flow.device ||
        flow.address ||
        flow.invitation ||
        flow.pendingLink ||
        flow.brokerReview ||
        flow.identityLink ||
        flow.action ||
        flow.used ||
        flow.deletion ||
        flow.terms ||
        flow.editProfile ||
        flow.update ||
        flow.codeSetup ||
        flow.codeInput ||
        flow.otp ||
        flow.registration ||
        flow.factor ||
        flow.selection ||
        flow.removal ||
        flow.proof
      )
        fail(400, 'Sign in again to continue');
      if (page === 'broker-start' && alias) {
        if (flow.signup || flow.recovery) fail(400, 'Start sign-in again');
        delete flow.ceremony;
        return startBroker(tokens, reply, flow, alias);
      }
      if (page === 'registration' && !registrationAvailable(realm)) fail(403, 'Registration is disabled');
      if (page === 'reset-credentials' && !realm.resetPasswordAllowed)
        fail(403, 'Password recovery is disabled');
      flow.recovery = page === 'reset-credentials';
      flow.signup = page === 'registration';
      return loginForm(tokens, reply, flow);
    }
    if (!!flow.signup !== (page === 'registration') || !!flow.recovery !== (page === 'reset-credentials'))
      fail(400, 'Invalid form');
    const login = flow.certificate;
    if (login) {
      if (!plan || plan.policy !== login.policy) fail(400, 'Certificate sign-in settings changed.');
      if (login.stage === 'accepted') {
        await recheckCertificate(dir, req, plan, login, flow.validatedPassword?.id);
        return withCertificateProof(login, () => resume(flow, client, browser));
      }
      if (page !== 'authenticate') fail(400, 'Invalid certificate form');
      const data = form(req);
      if (login.stage === 'confirm' && 'cancel' in data) {
        delete flow.certificate;
        if (!plan.password)
          return deniedPage(tokens, reply, flow, { status: 400, denied: 'Invalid username or password.' });
        return loginForm(tokens, reply, flow);
      }
      if (login.stage === 'available' && !('tryAnotherWay' in data) && !('authenticationExecution' in data)) {
        delete flow.certificate;
        return resume(flow, client, browser);
      }
      const user = await recheckCertificate(dir, req, plan, login);
      if (login.stage === 'select') {
        if (!plan.password || 'tryAnotherWay' in data) fail(400, 'Choose an available sign-in method.');
        if (data.authenticationExecution === plan.password.id) login.stage = 'available';
        else if (data.authenticationExecution === plan.step.id) {
          if (plan.auto) return acceptCertificate(flow, client, user, plan);
          login.stage = 'confirm';
        } else fail(400, 'Choose an available sign-in method.');
        return loginForm(tokens, reply, flow);
      }
      if ('tryAnotherWay' in data || 'authenticationExecution' in data) {
        if (!plan.password || data.tryAnotherWay !== 'on' || 'authenticationExecution' in data)
          fail(400, 'Choose a sign-in method first.');
        login.stage = 'select';
        return loginForm(tokens, reply, flow);
      }
      if (login.stage === 'password') {
        const current = await dir.authenticate(user.username, data.password ?? '', dummy, req.ip);
        if (!current || current.user.id !== user.id) return loginForm(tokens, reply, flow, true);
        flow.validatedPassword = current.password;
      } else if (login.stage !== 'confirm' || !('login' in data))
        fail(400, 'Confirm your certificate to sign in.');
      return acceptCertificate(flow, client, user, plan);
    }
    if (plan?.required) fail(400, 'Certificate authentication is required.');
    return resume(flow, client, browser);
  }
  async function resume(flow: Login, client: Client, browser: Flow) {
    const factorUser =
      flow.codeSetup?.userId ??
      flow.codeInput?.userId ??
      flow.otp?.id ??
      flow.factor?.userId ??
      flow.registration?.userId;
    if (flow.identityLink && factorUser && !flow.methods && !flow.codeInput)
      await checkBrokerLogin(dir, flow, factorUser);
    const { data, attributes } =
      flow.signup || flow.editProfile || flow.brokerReview
        ? profileSubmission(req, realm, flow.scope, !!flow.editProfile)
        : { data: form(req), attributes: {} };
    if (flow.primary) {
      const plan = flow.passkeyPlan;
      if (!plan) fail(400, 'Start sign-in again.');
      const selected = flow.selectedAccount ?? flow.reauthUser;
      if (selected) {
        const account = await browserUser(tokens, selected.id);
        if (
          account.username !== selected.username ||
          (flow.selectedAccount && account.federationLink !== flow.selectedAccount.directoryId)
        )
          fail(400, 'Account changed. Start sign-in again.');
        const current = await primaryMethods(tokens, plan, selected.id);
        if (
          current.offered.length !== flow.primary.offered.length ||
          current.offered.some((id) => !flow.primary!.offered.includes(id))
        )
          fail(400, 'Sign-in methods changed. Start sign-in again.');
      }
      if (
        flow.primary.selecting ||
        data.tryAnotherWay !== undefined ||
        data.authenticationExecution !== undefined
      ) {
        changePrimary(flow.primary, data);
        return loginForm(tokens, reply, flow);
      }
      if (flow.primary.selected === plan.key) {
        if (!data.keyResponse || flow.ceremony?.kind !== 'webauthn-passwordless')
          fail(400, 'A passkey is required.');
      } else if (data.keyResponse || flow.primary.selected !== plan.password)
        fail(400, 'Choose an available sign-in method.');
    }
    if (flow.methods || flow.codeInput) {
      const credential = flow.codeInput?.credential ?? flow.otp?.credential ?? flow.factor?.credential;
      if (
        !factorUser ||
        typeof credential !== 'string' ||
        !credential ||
        !(await factorProof(db, factorUser, credential, flow.identityLink))
      )
        fail(400, 'Sign in again to continue');
      const user = await browserUser(tokens, factorUser);
      const next = await nextFactor(user, client, flow);
      if (next && 'denied' in next) return deniedPage(tokens, reply, flow, next);
      if (flow.methods) validateMethods(flow.methods, next?.choices);
      else if (next?.kind !== recoveryType || next.enroll || next.choices?.length)
        fail(400, 'Recovery code requirements changed. Sign in again.');
      if (
        flow.methods?.selecting ||
        data.tryAnotherWay !== undefined ||
        data.authenticationExecution !== undefined
      ) {
        switchMethod(flow, user.id, credential, data);
        const selected = flow.otp?.executionId;
        if (
          selected &&
          !flow.methods?.selecting &&
          state.flows.some((group) =>
            steps(group, true).some(({ step }) => step.id === selected && step.providerId === conditionalOtp),
          )
        ) {
          // The picker can reach a conditional form that was not first in credential order.
          flow.selectedOtp = selected;
          const selectedChallenge = await nextFactor(user, client, flow);
          if (selectedChallenge && 'denied' in selectedChallenge)
            return deniedPage(tokens, reply, flow, selectedChallenge);
          if (!selectedChallenge?.choices?.some((choice) => choice.id === selected)) {
            delete flow.otp;
            delete flow.methods;
            return finishLogin(user, client, flow);
          }
        }
        return loginForm(tokens, reply, flow);
      }
    }
    if (flow.brokerReview) {
      const review = flow.brokerReview;
      const { draft } = review;
      const retry = (message: string) => {
        review.draft = reviewRetry(realm, flow.scope, draft, data, attributes);
        return loginForm(tokens, reply, flow, message);
      };
      try {
        const changes = submittedProfile(realm, flow.scope, data, attributes, draft, true);
        const updated = { ...draft, attributes: changes.attributes };
        for (const k of ['email', 'firstName', 'lastName', 'username'] as const)
          if (typeof changes[k] === 'string') updated[k] = changes[k];
        if ((realm.verifyEmail || realm.registrationEmailAsUsername) && !updated.email)
          return retry('Enter an email address.');
        const result = await finishBrokerReview(tokens, flow, client, updated, req.ip);
        if ('link' in result) return loginForm(tokens, reply, flow);
        return finishLogin(result.user, client, flow);
      } catch (error) {
        if (error instanceof ProfileError) return retry(profileMessage(error));
        throw error;
      }
    }
    if (flow.deletion) {
      const step = flow.deletion;
      await browserUser(tokens, step.userId);
      const result = await confirmDeletion(tokens, client, step, flow.identityLink, data, req.ip);
      delete flow.deletion;
      if (result.status === 'cancelled') {
        flow.cancelled = true;
        return finishLogin(result.user, client, flow);
      }
      return deletionResult(tokens, reply, flow.locale ?? selectLocale(realm), result.status === 'deleted');
    }
    if (flow.terms) {
      const { userId, credential, version } = flow.terms;
      await browserUser(tokens, userId);
      const { user, accepted } = await db.transaction(async (tx) => {
        const current = new Directory(tx, realm);
        const row = await current.table('user').where({ id: userId }).forUpdate().first('data');
        if (!row || !(await factorProof(tx, userId, credential, flow.identityLink, true)))
          fail(400, 'Sign in again to review the terms.');
        const user: User = JSON.parse(row.data);
        if (
          !user.enabled ||
          !user.requiredActions.includes(termsAction) ||
          !actionEnabled(await authentication(tx, realm.id), termsAction)
        )
          fail(400, 'The required action is no longer available.');
        const accepted = await decideTerms(
          current,
          user,
          data,
          flow.locale ?? selectLocale(realm),
          version,
          req.ip,
          client.clientId,
        );
        return { user, accepted };
      });
      delete flow.terms;
      if (!accepted) {
        reply.clearCookie('AUTH_SESSION_ID', cookieOptions(tokens, 0));
        if (flow.device) return decideDevice(tokens, reply, client, flow.device.id, user, false, []);
        return redirect(reply, tokens, flow, {
          error: 'access_denied',
          error_description: 'termsAndConditionsDeclined',
        });
      }
      return finishLogin(user, client, flow);
    }
    if (flow.editProfile) {
      const { userId, credential, action } = flow.editProfile;
      if (!actionEnabled(state, action)) fail(400, 'Profile action is disabled');
      const user = await browserUser(tokens, userId);
      const proof = await factorProof(db, userId, credential, flow.identityLink, true);
      if (!proof) fail(400, 'Sign in again to continue');
      if ('cancel-aia' in data) {
        if (!flow.editProfile.optional || user.requiredActions.includes(action))
          fail(400, 'Complete the required profile update');
        flow.cancelled = true;
        flow.profileDone = true;
        delete flow.editProfile;
        return finishLogin(user, client, flow);
      }
      const protect =
        !!user.email && (realm.registrationEmailAsUsername || actionEnabled(state, 'UPDATE_EMAIL'));
      if (protect && data.email !== undefined && data.email !== user.email)
        fail(400, 'Use the email update action');
      let updated: User;
      try {
        const changes = submittedProfile(
          realm,
          flow.scope,
          protect ? { ...data, email: user.email! } : data,
          attributes,
          user,
        );
        updated = await dir.user(
          {
            ...changes,
            requiredActions: user.requiredActions.filter(
              (a) => a !== 'UPDATE_PROFILE' && a !== 'VERIFY_PROFILE',
            ),
          },
          user,
        );
      } catch (error) {
        if (error instanceof ProfileError || duplicate(error)) {
          await userEvent(dir, req.ip, action + '_ERROR', {
            userId,
            clientId: client.clientId,
            error: 'invalid_user_profile',
          });
          return loginForm(
            tokens,
            reply,
            flow,
            error instanceof ProfileError ? profileMessage(error) : 'Account details unavailable.',
          );
        }
        throw error;
      }
      if (updated.email !== user.email) delete flow.emailDone;
      delete flow.editProfile;
      flow.profileDone = true;
      await userEvent(dir, req.ip, action, { userId, clientId: client.clientId });
      return finishLogin(updated, client, flow);
    }
    if (flow.linkRequest) {
      const user = await checkLinkRequest(dir, client, flow.scope, flow.linkRequest);
      if (data['cancel-aia']) {
        flow.cancelled = true;
        delete flow.linkRequest;
        reply.clearCookie('AUTH_SESSION_ID', cookieOptions(tokens, 0));
        return authorize(tokens, reply, flow, user, client, random());
      }
      if (!data.continue) fail(400, 'Confirmation required');
      return startBroker(tokens, reply, flow, flow.linkRequest.alias);
    }
    if (flow.recovery) {
      completeOtherFlow(flow);
      delete flow.recovery;
      return requestReset(tokens, reply, flow, client, data.username ?? '');
    }
    if (flow.address) {
      const result = await updateAddress(tokens, client, flow.address, data, req.ip);
      if (result.waiting) return inboxPage(tokens, reply);
      if (!result.user) return loginForm(tokens, reply, flow, result.error ?? true);
      delete flow.address;
      flow.addressDone = true;
      flow.cancelled = result.cancelled;
      return finishLogin(result.user, client, flow);
    }
    if (flow.removal) {
      if (!actionEnabled(state, 'delete_credential')) fail(400, 'Removal is disabled');
      const accept = data.accept === 'true' && !data['cancel-aia'];
      const { user, type } = await removeOwnCredential(dir, flow.removal, accept);
      if (accept) {
        await userEvent(dir, req.ip, 'REMOVE_CREDENTIAL', {
          clientId: client.clientId,
          userId: user.id,
          details: { credential_type: type },
        });
        if (flow.proof === flow.removal.id) delete flow.proof;
      }
      delete flow.removal;
      flow.cancelled = !accept;
      reply.clearCookie('AUTH_SESSION_ID', cookieOptions(tokens, 0));
      return authorize(tokens, reply, flow, user, client, random());
    }
    if (flow.selection || flow.approval) {
      const { userId, credential, sessionId } = flow.selection ?? flow.approval!;
      const user = await browserUser(tokens, userId);
      const proof = flow.identityLink
        ? await db('federated_identities').where({ user_id: userId, id: flow.identityLink }).first()
        : sessionId || (await factorProof(db, userId, credential, undefined, true));
      if (!proof) fail(400, 'Sign in again to continue');
      requireReady(dir, user);
      let cookie = random();
      if (sessionId) {
        const session = await tokens.session(sessionId);
        const value = req.cookies.KEYCLOAK_IDENTITY;
        if (!session || session.user_id !== userId || !value || session.sso !== digest(value))
          fail(400, 'Sign in again to continue');
        cookie = value;
      }
      reply.clearCookie('AUTH_SESSION_ID', cookieOptions(tokens, 0));
      if (flow.selection) {
        const selected = flow.selection.choices.find((o) => o.alias === data['kc.org']);
        if (
          !realm.organizationsEnabled ||
          !selected ||
          !(await memberOrganizations(dir, userId)).some((o) => o.enabled && o.id === selected.id)
        )
          fail(400, 'Choose an active organization');
        delete flow.selection;
        flow.organizationId = selected.id;
      } else if (flow.approval) {
        if ('cancel' in data) {
          await userEvent(dir, req.ip, 'LOGIN_ERROR', {
            clientId: client.clientId,
            userId,
            error: 'rejected_by_user',
          });
          return redirect(reply, tokens, flow, { error: 'access_denied' });
        }
        if (
          !('accept' in data) ||
          !client.consentRequired ||
          flow.approval.publicId !== client.clientId ||
          flow.approval.application !== (client.name || client.clientId)
        )
          fail(400, 'Confirmation required');
        const scopes = await consentRequest(dir, user, client, flow);
        if (JSON.stringify(scopes) !== JSON.stringify(flow.approval.scopes))
          fail(400, 'Requested permissions changed. Sign in again.');
        await saveConsent(
          dir,
          user,
          client,
          scopes.map((s) => s.id),
        );
        delete flow.approval;
        delete flow.forceConsent;
      }
      return authorize(tokens, reply, flow, user, client, cookie, sessionId);
    }
    if (flow.device?.approval) {
      const { userId, credential } = flow.device.approval;
      const user = await browserUser(tokens, userId);
      if (!(await factorProof(db, user.id, credential, undefined, true)))
        fail(400, 'Sign in again to continue');
      reply.clearCookie('AUTH_SESSION_ID', cookieOptions(tokens, 0));
      const scopes = await consentRequest(dir, user, client, flow, true);
      if (
        data.decision === 'approve' &&
        (flow.device.name !== client.clientId ||
          JSON.stringify(scopes) !== JSON.stringify(flow.device.approval.scopes))
      )
        fail(400, 'Requested permissions changed. Sign in again.');
      return decideDevice(
        tokens,
        reply,
        client,
        flow.device.id,
        user,
        data.decision === 'approve',
        scopes.map((s) => s.id),
        flow.used,
        flow.completed,
        flow.assurance,
        flow,
      );
    }
    let user: User;
    const ceremony = flow.ceremony;
    delete flow.ceremony;
    if (flow.signup) {
      const { deferred } = signupPolicy(dir, state);
      let resend: string | undefined;
      const invite = flow.invitation
        ? { invitation: flow.invitation, issuer: tokens.issuer, ip: req.ip }
        : undefined;
      const completed = {
        ...flow,
        signup: false,
        ...(flow.assurance ? { assurance: { ...flow.assurance } } : {}),
      };
      delete completed.signupTerms;
      completeOtherFlow(completed);
      if (flow.invitation) completed.joined = flow.invitation.organizationId;
      delete completed.invitation;
      const created = await registerUser(
        dir,
        data,
        attributes,
        flow.scope,
        deferred,
        { locale: flow.locale ?? selectLocale(realm), version: flow.signupTerms },
        async (tx, user) => {
          resend = await issueEmail(
            new Tokens(tx, tokens.issuer, tokens.mailDelivery),
            user,
            client,
            'register',
            ['VERIFY_EMAIL', 'UPDATE_PASSWORD'],
            req.ip,
            { login: completed },
          );
        },
        invite,
      );
      if (!created || typeof created === 'string') {
        await userEvent(dir, req.ip, 'REGISTER_ERROR', {
          clientId: client.clientId,
          error: 'invalid_registration',
        });
        return loginForm(tokens, reply, flow, created ?? true);
      }
      user = created;
      completeOtherFlow(flow);
      if (flow.invitation) flow.joined = flow.invitation.organizationId;
      delete flow.invitation;
      delete flow.signup;
      delete flow.signupTerms;
      flow.used = ['password'];
      await userEvent(dir, req.ip, 'REGISTER', {
        clientId: client.clientId,
        userId: user.id,
        details: { register_method: 'form' },
      });
      if (deferred) return inboxPage(tokens, reply, false, resend);
    } else if (flow.codeSetup) {
      if (!actionEnabled(state, recoveryAction)) fail(400, 'Recovery code setup is disabled');
      const result = await saveCodes(dir, flow.codeSetup, data, flow.identityLink);
      user = result.user;
      flow.codesDone = true;
      if (result.cancelled) flow.cancelled = true;
      else {
        (flow.used ??= []).push(recoveryType);
        await userEvent(dir, req.ip, 'UPDATE_CREDENTIAL', {
          userId: user.id,
          clientId: client.clientId,
          details: { credential_type: recoveryType },
        });
      }
      delete flow.codeSetup;
    } else if (flow.codeInput) {
      const result = await redeemCode(dir, flow.codeInput, data.recoveryCodeInput ?? '', flow.identityLink);
      if (!result) {
        await userEvent(dir, req.ip, 'LOGIN_ERROR', {
          userId: flow.codeInput.userId,
          clientId: client.clientId,
          error: 'invalid_user_credentials',
        });
        if (++flow.codeInput.tries >= 3) fail(400, 'Sign in again to continue');
        return loginForm(tokens, reply, flow, true);
      }
      user = result;
      (flow.used ??= []).push(recoveryType);
      if (!flow.identityLink)
        flow.completed = completed(state, browser.alias, [recoveryProvider], flow.completed);
      finishMethod(flow);
      delete flow.codeInput;
    } else if (flow.registration) {
      if (!actionEnabled(state, flow.registration.action)) fail(400, 'Registration is disabled');
      if (!ceremony) fail(400, 'Start registration again');
      if ('cancel-aia' in data) {
        const { userId, action, credential, optional } = flow.registration;
        user = await browserUser(tokens, userId);
        if (
          !optional ||
          user.requiredActions.includes(action) ||
          !(await factorProof(db, userId, credential, flow.identityLink, true))
        )
          fail(400, 'Complete the required credential registration');
        flow.cancelled = true;
        (flow.registered ??= []).push(action);
        delete flow.registration;
        return finishLogin(user, client, flow);
      }
      user = await registerKey(
        tokens,
        ceremony,
        flow.registration,
        data.keyResponse,
        data.userLabel,
        flow.identityLink,
      );
      (flow.registered ??= []).push(flow.registration.action);
      (flow.used ??= []).push(ceremony.kind);
      delete flow.registration;
      await userEvent(dir, req.ip, 'UPDATE_CREDENTIAL', {
        userId: user.id,
        clientId: client.clientId,
        details: { credential_type: ceremony.kind },
      });
    } else if (flow.factor || data.keyResponse) {
      if (!ceremony) fail(400, 'Sign in again to continue');
      const result = await authenticateKey(
        tokens,
        ceremony,
        data.keyResponse,
        flow.factor,
        flow.identityLink,
        flow.selectedAccount?.id ?? flow.reauthUser?.id,
        !!flow.passkeyPlan && flow.primary?.selected === flow.passkeyPlan.key,
      );
      user = result.user;
      if (!flow.factor && !flow.reauthUser && !flow.selectedAccount && !flow.device)
        flow.rememberMe = realm.rememberMe && data.rememberMe?.toLowerCase() === 'on';
      (flow.used ??= []).push(ceremony.kind);
      if (!flow.identityLink && ceremony.kind === 'webauthn')
        flow.completed = completed(state, browser.alias, ['webauthn-authenticator'], flow.completed);
      if (
        flow.passkeyPlan &&
        (flow.primary || flow.factor?.kind === 'webauthn-passwordless') &&
        ceremony.kind === 'webauthn-passwordless'
      ) {
        flow.completed = completed(
          state,
          browser.alias,
          flow.usernameFirst ? [usernameForm, passwordlessProvider] : [passwordlessProvider],
          flow.completed,
        );
        delete flow.primary;
      }
      delete flow.selectedAccount;
      flow.proof ??= result.credential;
      finishMethod(flow);
      delete flow.factor;
    } else if (flow.otp) {
      const step = flow.otp;
      if (step.enroll && !actionEnabled(state, 'CONFIGURE_TOTP'))
        fail(400, 'Authenticator setup is disabled');
      user = await browserUser(tokens, step.id);
      if (!(await factorProof(db, user.id, step.credential, flow.identityLink, !!step.enroll)))
        fail(400, 'Sign in again to continue');
      if (step.enroll && 'cancel-aia' in data) {
        if (!step.optional || user.requiredActions.includes('CONFIGURE_TOTP'))
          fail(400, 'Complete authenticator setup');
        flow.cancelled = true;
        flow.enrolled = true;
        delete flow.otp;
        return finishLogin(user, client, flow);
      }
      const code = data.otp ?? data.totp ?? '';
      if (data.selectedCredentialId) step.selected = data.selectedCredentialId;
      const verified = step.enroll
        ? await enrollOtp(dir, user, {
            credential: step.credential,
            uri: step.enroll,
            code,
            label: data.userLabel ?? '',
            logout: data['logout-sessions'] === 'on',
            identityLink: flow.identityLink,
          })
        : (await verifySelectedOtp(dir, user.id, code, data.selectedCredentialId))
          ? user
          : undefined;
      if (typeof verified === 'string') return loginForm(tokens, reply, flow, verified);
      if (!verified) {
        if (++step.tries >= 3) fail(400, 'Sign in again to continue');
        return loginForm(tokens, reply, flow, true);
      }
      user = verified;
      if (step.enroll) {
        flow.enrolled = true;
        for (const type of ['UPDATE_CREDENTIAL', 'UPDATE_TOTP'])
          await userEvent(dir, req.ip, type, {
            userId: user.id,
            clientId: client.clientId,
            details: { credential_type: 'otp' },
          });
      }
      if (!flow.identityLink && !step.enroll)
        flow.completed = step.executionId
          ? { ...flow.completed, [step.executionId]: now() }
          : completed(state, browser.alias, ['auth-otp-form'], flow.completed);
      (flow.used ??= []).push('otp');
      finishMethod(flow);
      delete flow.otp;
    } else if (flow.update) {
      if (!actionEnabled(state, 'UPDATE_PASSWORD')) fail(400, 'Password changes are disabled');
      const { id, credential } = flow.update;
      if ('cancel-aia' in data) {
        const current = await dir.get('user', id);
        if (
          !flow.update.optional ||
          !current.enabled ||
          current.requiredActions.includes('UPDATE_PASSWORD') ||
          ((await userPassword(db, id))?.id ?? null) !== credential
        )
          fail(400, 'Complete the required password change');
        flow.cancelled = true;
        flow.passwordDone = true;
        delete flow.update;
        return finishLogin(current, client, flow);
      }
      const password = data['password-new'];
      if (!password?.trim() || password !== data['password-confirm'])
        return loginForm(tokens, reply, flow, true);
      const next = await preparePassword(db, await dir.get('user', id), password, realm.passwordPolicy);
      if (typeof next === 'string') return loginForm(tokens, reply, flow, next);
      user = await db.transaction(async (tx) => {
        const row = await tx('entities').where({ kind: 'user', realm: realm.id, id }).forUpdate().first();
        if (
          !row ||
          ((await userPassword(tx, id))?.id ?? null) !== credential ||
          (flow.recent && !(await liveSession(tx, id, flow.recent))) ||
          (!credential &&
            !flow.recent &&
            (!flow.proof || !(await factorProof(tx, id, flow.proof, undefined, true))))
        )
          fail(400, 'Sign in again to update your password');
        const current: User = JSON.parse(row.data);
        if (!current.enabled) fail(400, 'Account disabled');
        if (await passwordProblem(tx, password, current, realm.passwordPolicy))
          fail(400, 'Account details changed. Sign in again.');
        current.requiredActions = current.requiredActions.filter((action) => action !== 'UPDATE_PASSWORD');
        await tx('entities')
          .where({ id })
          .update({ data: JSON.stringify(current) });
        await storePassword(tx, id, next);
        // Later required actions must verify the replacement credential.
        if (flow.validatedPassword) flow.validatedPassword.id = (await userPassword(tx, id)).id;
        if (data['logout-sessions'] === 'on') await endOtherSessions(tx, dir, id, flow.recent);
        return current;
      });
      for (const type of ['UPDATE_CREDENTIAL', 'UPDATE_PASSWORD'])
        await userEvent(dir, req.ip, type, {
          userId: id,
          clientId: client.clientId,
          details: { credential_type: 'password' },
        });
      delete flow.update;
      flow.passwordDone = true;
      if (!flow.certificate) delete flow.proof;
    } else {
      const choice = flow.selectedAccount;
      const loginName = choice?.username ?? flow.reauthUser?.username ?? data.username ?? '';
      if (!choice) {
        flow.loginHint = loginName;
        flow.rememberMe =
          realm.rememberMe &&
          !flow.device &&
          !flow.pendingLink &&
          (flow.reauthUser ? !!flow.rememberMe : data.rememberMe?.toLowerCase() === 'on');
      }
      if (flow.reauthUser?.chooseProvider && !flow.pendingLink) {
        delete flow.reauthUser.chooseProvider;
        return loginForm(tokens, reply, flow);
      }
      if (flow.usernameFirst && !choice && !flow.reauthUser && !flow.pendingLink) {
        const selected = await selectAccount(dir, loginName.trim());
        if (!selected) {
          await userEvent(dir, req.ip, 'LOGIN_ERROR', { clientId: client.clientId, error: 'user_not_found' });
          return loginForm(tokens, reply, flow, true);
        }
        flow.selectedAccount = selected;
        return loginForm(tokens, reply, flow);
      }
      if (
        flow.passkeyPlan &&
        !flow.pendingLink &&
        (!flow.passkeyPlan.password || flow.primary?.selected !== flow.passkeyPlan.password)
      )
        fail(400, 'A passkey is required.');
      if (choice && !flow.primary) {
        const selected = await browserUser(tokens, choice.id);
        if (selected.username !== choice.username || selected.federationLink !== choice.directoryId)
          fail(400, 'Account changed. Start sign-in again.');
      }
      if (choice) flow.rememberMe = realm.rememberMe && !!flow.rememberMe;
      const current = await dir.authenticate(
        loginName,
        data.password ?? '',
        dummy,
        req.ip,
        undefined,
        choice?.id ?? flow.reauthUser?.id,
      );
      if (
        !current ||
        (choice && current.user.id !== choice.id) ||
        (flow.reauthUser && current.user.id !== flow.reauthUser.id) ||
        (flow.pendingLink && current.user.id !== flow.pendingLink.id)
      ) {
        await userEvent(dir, req.ip, 'LOGIN_ERROR', {
          clientId: client.clientId,
          error: 'invalid_user_credentials',
        });
        return loginForm(tokens, reply, flow, true);
      }
      user = current.user;
      delete flow.selectedAccount;
      delete flow.primary;
      flow.validatedPassword = current.password;
      if (!flow.identityLink && !flow.pendingLink)
        flow.completed = completed(
          state,
          browser.alias,
          flow.usernameFirst ? [usernameForm, passwordForm] : [combinedForm],
          flow.completed,
        );
      flow.used = ['password'];
    }
    return finishLogin(user, client, flow);
  }
  if (page === 'saml') {
    const { client, request, logout } = await samlRequest(tokens, req, alias, resolved);
    if (logout) return samlLogout(tokens, reply, client, logout);
    if (request.requiredLevel === null) return samlError(tokens, reply, request, 'NoAuthnContext');
    return begin(
      client,
      {
        saml: request,
        clientId: client.id,
        redirect: request.destination,
        locale: loginLocale(tokens, reply),
        scope: client.defaultClientScopes.join(' '),
        mode: 'saml',
        binding: '',
      },
      request.passive ? 'none' : request.force ? 'login' : undefined,
    );
  }
  const client = await dir.byName('client', q.client_id ?? '');
  if (client && !client.enabled)
    await userEvent(dir, req.ip, 'LOGIN_ERROR', { clientId: client.clientId, error: 'client_disabled' });
  if (!client?.enabled || client.protocol !== 'openid-connect' || client.bearerOnly)
    fail(400, 'Invalid client', 'unauthorized_client');
  const pushed = await pushedAuthorization(tokens, client, q);
  const signed = pushed ?? (await requestObject(tokens, client, q, 'direct'));
  const evidence = signed?.evidence;
  if (!requestMethodAllowed(client, !!pushed, evidence)) fail(400, 'Invalid Request', 'invalid_request');
  if (signed) q = signed.params;
  const plan = responsePlan(q.response_type);
  const context = {
    grant: grantFor(plan),
    scope: q.scope ?? '',
    acr: policyAcrValues(client, realm, q.acr_values, q.claims),
  };
  const policyRules = requestPolicies(realm, client, context);
  if (!q.redirect_uri || !allowed(q.redirect_uri, client.redirectUris, tokens.issuer))
    fail(400, 'Invalid redirect_uri', 'invalid_request');
  const flow: Login = {
    ...(pushed ? { pushed: pushed.hash } : {}),
    ...(evidence ? { requestEvidence: evidence } : {}),
    authorizationClient: client.clientId,
    ...(q.scope !== undefined ? { requestedScope: q.scope } : {}),
    ...plan,
    locale: loginLocale(tokens, reply, q.ui_locales),
    clientId: client.id,
    redirect: q.redirect_uri,
    scope: await requestedScopes(tokens.dir, client, q.scope),
    mode: modeFor(plan, q.response_mode),
    nonce: q.nonce,
    requestedClaims: q.claims,
    assurance: requestAssurance(client, realm, q.acr_values, q.claims),
    state: q.state,
    challenge: q.code_challenge,
    dpopJkt: q.dpop_jkt,
    loginHint: q.login_hint,
    binding: '',
    action: q.kc_action,
    forceConsent: (q.prompt ?? '').split(' ').includes('consent'),
  };
  const error = (error: string) => redirect(reply, tokens, flow, { error });
  if (!plan) return error('unsupported_response_type');
  if (flow.dpopJkt !== undefined && !/^[\w-]{43}$/.test(flow.dpopJkt)) return error('invalid_request');
  if (!responseModes.includes(flow.mode)) return error('invalid_request');
  const invalidFlow = flowError(client, plan, flow.mode);
  if (invalidFlow) return redirect(reply, tokens, flow, invalidFlow);
  if (plan.frontChannel?.identity && !flow.nonce)
    return redirect(reply, tokens, flow, {
      error: 'invalid_request',
      error_description: 'Missing parameter: nonce',
    });
  const policyError = requestPolicyError(policyRules, !!pushed, evidence);
  if (policyError) return redirect(reply, tokens, flow, policyError);
  if (!pushed && policyRules.some((rule) => rule.executor === 'secure-par-content'))
    fail(400, 'PAR request_uri not included.', 'invalid_request');
  if (!pushed && requiresPar(client))
    return redirect(reply, tokens, flow, {
      error: 'invalid_request',
      error_description: 'Pushed Authorization Request is only allowed.',
    });
  if (q.max_age !== undefined && !validAge(q.max_age)) return error('invalid_request');
  if (q.prompt?.split(' ').includes('none') && q.prompt !== 'none') return error('invalid_request');
  if (flow.action?.startsWith('idp_link:')) {
    flow.linkAlias = flow.action.slice('idp_link:'.length);
    flow.action = 'idp_link';
  }
  if (flow.action === 'idp_link' && !flow.linkAlias) return error('invalid_request');
  if (flow.action?.startsWith('delete_credential:')) {
    flow.removeId = flow.action.slice('delete_credential:'.length);
    flow.action = 'delete_credential';
    if (!flow.removeId) return error('invalid_request');
  }
  if (
    flow.action &&
    (flow.action === termsAction || flow.action === localeAction || !actionEnabled(state, flow.action))
  )
    return error('invalid_request');
  const violation = responsePolicyError(policyRules, flow);
  if (violation)
    return redirect(reply, tokens, flow, { error: 'invalid_request', error_description: violation });
  if (
    pkceError(
      client,
      q,
      policyRules.some((rule) => rule.executor === 'pkce-enforcer'),
    )
  )
    return error('invalid_request');
  const intent = await checkIntentBindings(
    policyRules,
    tokens.intentBindingOrigins,
    client.clientId,
    flow.requestedClaims,
  );
  if ('error' in intent) return redirect(reply, tokens, flow, intent);
  if (intent.approval) flow.intentApproval = intent.approval;
  if (page === 'auth') {
    const selection = selectedFlow(policyRules);
    const proof = flow.assurance!;
    flow.browserPolicy = { ...context, selection, originalLevel: proof.requested };
    if (selection) {
      const browser = browserBinding(state, realm, client, flow);
      checkLevelPolicy(state, browser, proof, true);
      proof.requested = Math.max(proof.requested, selection.level ?? 0);
    }
  }
  if (page === 'reset-credentials') {
    if (!realm.resetPasswordAllowed || flow.action || q.prompt === 'none') return error('access_denied');
    return loginForm(tokens, reply, { ...flow, recovery: true });
  }
  if (page === 'registrations' || q.prompt === 'create') {
    if (!registrationAvailable(realm) || flow.action || q.prompt === 'none') return error('access_denied');
    if (validChoice(realm, q.kc_locale)) chooseLocale(tokens, reply, flow, q.kc_locale);
    return loginForm(tokens, reply, { ...flow, signup: true });
  }
  flow.brokerParameters = await brokerParameters(dir, q);
  return begin(client, flow, q.prompt, q.max_age, q.kc_idp_hint);
  async function begin(client: Client, flow: Login, prompt?: string, maxAge?: string, hint?: string) {
    const cookie = req.cookies.KEYCLOAK_IDENTITY;
    const browser = browserBinding(state, realm, client, flow);
    async function selectSessionUser(user: User, remember: boolean) {
      flow.reauthUser = { id: user.id, username: user.username };
      flow.rememberMe = remember;
      if (
        flow.usernameFirst &&
        !flow.action &&
        (await db('federated_identities').where({ user_id: user.id }).first('id'))
      )
        flow.reauthUser.chooseProvider = true;
    }
    const assurance = (flow.assurance ??= requestAssurance(
      client,
      realm,
      undefined,
      flow.requestedClaims,
      flow.saml?.requiredLevel,
    ));
    checkLevelPolicy(state, browser, assurance);
    const enabled = steps(browser, true);
    const plan = certificatePlan(state, browser);
    // A skipped alternative leaves later SSO and identity provider executions available.
    const candidate =
      plan &&
      !plan.required &&
      ((plan.cookie && cookie && !plan.cookieFirst) ||
        (!plan.redirectFirst &&
          enabled.some(({ step }) => step.providerId === 'identity-provider-redirector')))
        ? await identifyCertificate(dir, req, plan)
        : undefined;
    const cookieEnabled = plan
      ? plan.cookie && (plan.cookieFirst || !candidate?.login)
      : enabled.some((e) => e.step.providerId === 'auth-cookie');
    if (cookieEnabled && cookie && (!flow.passkeyPlan || flow.passkeyPlan.alternative)) {
      flow.reauthenticate = digest(cookie);
      let sso = await db('sessions')
        .where({ realm: realm.id, sso: digest(cookie) })
        .where('expires', '>', now())
        .orderByRaw('coalesce(auth_time, 0) desc')
        .orderBy('last_access', 'desc')
        .first();
      if (!sso || (sso.remember_me && !realm.rememberMe)) {
        clearLoginCookies(reply, tokens, false);
        delete flow.reauthenticate;
        sso = undefined;
      }
      const requestAge = maxAge === undefined ? undefined : Number(maxAge);
      if (
        sso &&
        !flow.saml?.force &&
        !prompt?.split(' ').includes('login') &&
        maxAge !== '0' &&
        recentEnough(sso.auth_time, requestAge) &&
        (!flow.action || recentEnough(sso.auth_time, actionAge(state, realm, flow.action)))
      ) {
        let user = await validatedUser(dir, await dir.get('user', sso.user_id));
        if (user?.enabled) user = await applyUserLocale(tokens, reply, flow, user, client.clientId, state);
        if (!user?.enabled) {
          clearLoginCookies(reply, tokens, false);
          delete flow.reauthenticate;
        }
        if (
          user?.enabled &&
          needsProfile(realm, user, flow.scope) &&
          actionEnabled(state, 'VERIFY_PROFILE')
        ) {
          if (prompt === 'none') return redirect(reply, tokens, flow, { error: 'interaction_required' });
          return plan
            ? startCertificate(flow, client, plan, false, candidate)
            : loginForm(tokens, reply, flow);
        }
        const reviewTerms =
          user?.enabled &&
          user.requiredActions.length === 1 &&
          user.requiredActions[0] === termsAction &&
          actionEnabled(state, termsAction);
        if (reviewTerms && prompt === 'none')
          return redirect(reply, tokens, flow, { error: 'interaction_required' });
        if (
          user?.enabled &&
          (!user.requiredActions.length || reviewTerms) &&
          (!realm.verifyEmail || user.emailVerified)
        ) {
          await requestActionLevel(user, flow, browser, assurance);
          const previous = priorLevel(state, browser, sso.verified_levels);
          const stepUp = assurance.requested > Math.max(previous, 0);
          if (stepUp && (previous < 1 || sso.auth_time === null)) {
            if (prompt === 'none') return redirect(reply, tokens, flow, { error: 'login_required' });
            await selectSessionUser(user, !!sso.remember_me);
            return plan
              ? startCertificate(flow, client, plan, false, candidate)
              : loginForm(tokens, reply, flow);
          }
          assurance.prior = previous;
          assurance.level = previous;
          if (!stepUp) flow.authTime = sso.auth_time;
          flow.rememberMe = !!sso.remember_me;
          flow.completed = completed(
            state,
            browser.alias,
            ['auth-cookie'],
            sso.completed_executions ? JSON.parse(sso.completed_executions) : {},
          );
          if (sso.notes) flow.sessionNotes = JSON.parse(sso.notes);
          if (previous > 0 || reviewTerms) {
            flow.stepUp = {
              userId: user.id,
              sessionId: sso.id,
              realm: realm.id,
              authTime: sso.auth_time,
              sso: sso.sso,
            };
          }
          if (stepUp) {
            if (prompt === 'none') {
              const next = await nextFactor(user, client, flow);
              return redirect(reply, tokens, flow, {
                error: next && 'enroll' in next && next.enroll ? 'interaction_required' : 'login_required',
              });
            }
            return finishLogin(user, client, flow);
          }
          if (flow.action) {
            if (prompt === 'none') return redirect(reply, tokens, flow, { error: 'interaction_required' });
            flow.recent = {
              sessionId: sso.id,
              realm: realm.id,
              userId: user.id,
              authTime: sso.auth_time,
              sso: sso.sso,
              ...(requestAge !== undefined ? { maxAge: requestAge } : {}),
            };
            return finishLogin(user, client, flow);
          }
          if (reviewTerms) return finishLogin(user, client, flow);
          return authorize(tokens, reply, flow, user, client, cookie, sso.id, prompt === 'none');
        }
      }
      if (sso && (sso.remember_me || flow.usernameFirst) && flow.reauthenticate) {
        const user = await validatedUser(dir, await dir.get('user', sso.user_id));
        if (user?.enabled) await selectSessionUser(user, !!sso.remember_me);
      }
    }
    const redirector = enabled.find(({ step }) => step.providerId === 'identity-provider-redirector')?.step;
    if (
      redirector &&
      (!flow.passkeyPlan || flow.passkeyPlan.alternative) &&
      (!plan || (!plan.required && (plan.redirectFirst || !candidate?.login))) &&
      !flow.action &&
      !flow.saml?.passive
    ) {
      // An explicit empty hint lets the application choose local sign-in.
      const alias = hint ?? state.configs.find((c) => c.id === redirector.configId)?.config.defaultProvider;
      const passive = prompt === 'none';
      if (alias?.trim() && (await redirectProvider(dir, alias, passive))) {
        if (passive) flow.passiveBroker = true;
        return startBroker(tokens, reply, flow, alias);
      }
    }
    if (plan) return startCertificate(flow, client, plan, prompt === 'none', candidate);
    if (prompt === 'none') return redirect(reply, tokens, flow, { error: 'login_required' });
    return loginForm(tokens, reply, flow);
  }
}
export async function redeem(tokens: Tokens, client: Client, data: Record<string, string>) {
  if (client.bearerOnly || !client.standardFlowEnabled)
    fail(400, 'Standard flow disabled', 'unauthorized_client');
  const code: Code = await consume<Code>(tokens, 'code', data.code ?? '');
  if (
    code.clientId !== client.id ||
    code.redirect !== data.redirect_uri ||
    !allowed(code.redirect, client.redirectUris, tokens.issuer)
  )
    return invalidGrant('Invalid code');
  if (
    code.challenge &&
    (!data.code_verifier ||
      !/^[A-Za-z0-9._~-]{43,128}$/.test(data.code_verifier) ||
      !equal(digest(data.code_verifier), code.challenge))
  )
    return invalidGrant('Invalid code verifier');
  if (code.dpopJkt && !tokens.proof) fail(400, 'DPoP Proof missing', 'invalid_request');
  if (code.dpopJkt && code.dpopJkt !== tokens.proof?.jkt)
    fail(400, 'DPoP Proof public key thumbprint does not match dpop_jkt', 'invalid_request');
  const session = await tokens.session(code.session);
  if (!session) return invalidGrant('Session not active');
  try {
    const user = await validatedUser(tokens.dir, await tokens.dir.get('user', session.user_id));
    if (!user?.enabled) throw new GrantError('User disabled', 'user_disabled', session.user_id);
    requireReady(tokens.dir, user);
    if (
      needsProfile(tokens.realm, user, session.scope) &&
      actionEnabled(await authentication(tokens.db, tokens.realm.id), 'VERIFY_PROFILE')
    )
      invalidGrant('Account is not fully set up');
    return await tokens.issue(client, user, session, { nonce: code.nonce });
  } catch (error) {
    await tokens.db('sessions').where({ id: session.id }).whereNull('refresh').del();
    throw error;
  }
}
function deviceForm(reply: FastifyReply) {
  return reply.type('text/html; charset=utf-8')
    .send(`<!doctype html><html lang="en"><title>Connect a device</title>
  <main><h1>Connect a device</h1><form method="post"><label for="user_code">Enter the code shown on your device</label>
  <input id="user_code" name="user_code" required autocomplete="one-time-code"><button>Continue</button></form></main></html>`);
}
