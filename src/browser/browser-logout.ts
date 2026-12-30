import type { ResolvedSaml } from '../saml/saml-incoming.js';
import { afterFrames, receiveSamlStep, sendSamlStep } from '../saml/saml-frontchannel.js';
import type { SamlStep } from '../saml/saml-backchannel.js';
import { finishSamlLogout } from '../saml/saml.js';
import { settings, type SamlLogout } from '../saml/saml-request.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { allowed, browserPage, cookieOptions, escape } from './browser-page.js';
import { frontchannelPage, logoutFrame, type LogoutFrame } from '../sessions/frontchannel-logout.js';
import { clearLoginCookies, sessionFingerprint } from './browser-session.js';
import { userEvent } from '../observability/events.js';
import { digest, equal, fail, form, now, params, random } from '../http.js';
import { loginLocale, localeSelector, validChoice, localeCookie } from './login-locale.js';
import { selectLocale, translations } from './localization.js';
import type { Client } from '../model.js';
import { upstreamLogout, currentDestination, notifyUpstream } from '../broker/upstream-logout.js';
import { ticket } from '../sessions/tickets.js';
import type { Session, Tokens } from '../oidc/tokens.js';

type Hint = { sid: string; sub: string; iat: number };
interface Logout {
  clientId: string;
  clientKey: string | undefined;
  hint: Hint | undefined;
  redirect: string | undefined;
  state: string | undefined;
  locale: string;
}
interface Confirmation extends Logout {
  binding: string;
  identity: string;
}

interface BrowserApplications {
  participants: { id: string; clientId: string }[];
  sid: string;
  method: string;
}
type Completion = BrowserApplications &
  ({ flow: Logout } | { entity: string; clientSettings: string; logout: SamlLogout });
type ProviderReturn = Completion & {
  binding: string;
  alias: string;
  version: string;
  steps?: SamlStep[];
};

const returnCookie = (state: string) => 'KC_LOGOUT_RETURN_' + state.slice(0, 16);
const bindingCookie = 'KC_LOGOUT';
const responseFields = new Set([
  'code',
  'id_token',
  'access_token',
  'token_type',
  'expires_in',
  'state',
  'iss',
  'error',
  'error_description',
  'session_state',
  'response',
  'kc_action',
  'kc_action_status',
]);

class LogoutError extends Error {
  constructor(
    readonly event: string,
    readonly key: string,
    message: string,
    readonly parameter?: string,
  ) {
    super(message);
  }
}
function invalid(): never {
  throw new LogoutError('session_expired', 'failedLogout', 'Logout failed');
}
function invalidRedirect(): never {
  throw new LogoutError('invalid_redirect_uri', 'invalidRedirectUriMessage', 'Invalid redirect uri');
}
function invalidParameter(name: string): never {
  throw new LogoutError(
    name === 'id_token_hint' ? 'invalid_token' : 'invalid_request',
    'invalidParameterMessage',
    'Invalid parameter: {0}',
    name,
  );
}

function validateRedirect(tokens: Tokens, client: Client | undefined, uri: string | undefined) {
  if (uri === undefined) return;
  if (!client) invalidRedirect();
  const configured = client.attributes['post.logout.redirect.uris']?.split('##') ?? ['+'];
  const patterns = configured.includes('+') ? [...configured, ...client.redirectUris] : configured;
  const root = URL.parse(client.rootUrl ?? '')?.origin ?? tokens.issuer;
  if (configured[0] === '-' || !allowed(uri, patterns, root)) invalidRedirect();
  if (client.attributes['allow.oidc.params.in.redirect.uris'] !== 'true') {
    for (const name of new URL(uri).searchParams.keys()) if (responseFields.has(name)) invalidRedirect();
  }
}

function application(client: Client | undefined) {
  if (!client?.baseUrl) return;
  const url =
    URL.parse(client.baseUrl) ?? (client.rootUrl ? URL.parse(client.baseUrl, client.rootUrl) : null);
  if (url && ['https:', 'http:'].includes(url.protocol) && !url.username && !url.password) return url.href;
}

async function page(
  reply: FastifyReply,
  tokens: Tokens,
  flow: Logout,
  client: Client | undefined,
  confirmation?: { tab: string; binding: string },
  redirect?: string,
) {
  const { realm } = tokens;
  const messages = await translations(tokens.db, realm, flow.locale, true);
  const title = confirmation
    ? (messages.logoutConfirmTitle ?? 'Logging out')
    : (messages.successLogout ?? 'You are logged out');
  const target = redirect ?? application(client);
  const back = target
    ? '<p><a id="backToApplication" href="' +
      escape(target) +
      '">' +
      escape(messages.backToApplication ?? '« Back to Application') +
      '</a></p>'
    : '';
  let body = back;
  if (confirmation) {
    const { tab, binding } = confirmation;
    const query = new URLSearchParams({ client_id: flow.clientId, tab_id: tab });
    const base = tokens.issuer + '/protocol/openid-connect/logout/logout-confirm?' + query;
    const action = base + '&kc_locale=' + encodeURIComponent(flow.locale);
    const menu = localeSelector(realm, reply, flow.locale, escape(base), messages);
    body = `${menu}<div id="kc-logout-confirm"><p>${escape(messages.logoutConfirmHeader ?? 'Do you want to log out?')}</p>
<form action="${escape(action)}" method="post">
<input type="hidden" name="session_code" value="${digest(binding + ':' + tab)}">
<input name="confirmLogout" id="kc-logout" type="submit" value="${escape(messages.doLogout ?? 'Logout')}">
</form>${back}</div>`;
  }
  return browserPage(reply, flow.locale, escape(realm.displayName ?? realm.realm), escape(title), body);
}

async function browserSession(tokens: Tokens, req: FastifyRequest): Promise<Session | undefined> {
  const cookie = req.cookies.KEYCLOAK_IDENTITY;
  if (!cookie) return;
  return tokens
    .db('sessions')
    .where({ realm: tokens.realm.id, sso: digest(cookie) })
    .whereNull('offline_scope_id')
    .where('expires', '>', now())
    .orderBy('last_access', 'desc')
    .first();
}

async function hintedSession(
  tokens: Tokens,
  hint: Hint,
  clientKey: string | undefined,
): Promise<Session | undefined> {
  // A secondary client can outlive the first grant that supplied the public session ID.
  const grants = tokens
    .db('sessions')
    .where({ realm: tokens.realm.id })
    .whereNull('offline_scope_id')
    .where('expires', '>', now())
    .where((q) => q.where('sign_in', hint.sid).orWhere({ id: hint.sid, sign_in: null }));
  const active: Session | undefined = await grants.clone().first();
  if (!active) return;
  if (hint.iat + 1 < active.started) invalidParameter('id_token_hint');
  if (active.user_id === hint.sub) return active;
  if (!clientKey) invalidParameter('id_token_hint');
  const exchanged = tokens
    .db('exchanges')
    .where({ client_id: clientKey, pairwise_sub: hint.sub })
    .select('session_id');
  const matching: Session | undefined = await grants
    .where((q) => q.where({ client_id: clientKey, pairwise_sub: hint.sub }).orWhereIn('id', exchanged))
    .first();
  if (!matching || hint.iat + 1 < matching.started) invalidParameter('id_token_hint');
  return matching;
}

async function finish(
  reply: FastifyReply,
  tokens: Tokens,
  flow: Logout,
  client: Client | undefined,
  browser: Session | undefined,
) {
  const req = reply.request;
  const hinted = flow.hint && (await hintedSession(tokens, flow.hint, flow.clientKey));
  const session = hinted ?? browser;
  const frames: LogoutFrame[] = [];
  const participants: BrowserApplications['participants'] = [];
  const steps: SamlStep[] = [];
  let upstream;
  if (session) {
    const sid = session.sign_in ?? session.id;
    const inBrowser = browser || req.cookies.KEYCLOAK_SESSION === sessionFingerprint(session);
    const closed = await tokens.end(session, {
      notifyProvider: !browser,
      samlSteps: inBrowser ? steps : undefined,
      visitClient: inBrowser
        ? (participant) => {
            const frame = logoutFrame(tokens, participant, req.method, sid);
            if (frame) {
              frames.push(frame);
              participants.push({ id: participant.id, clientId: participant.clientId });
            }
          }
        : undefined,
    });
    if (closed && browser && browser.sso === session.sso) upstream = await upstreamLogout(tokens, session);
    await userEvent(tokens.dir, req.ip, 'LOGOUT', {
      clientId: flow.clientId,
      userId: session.user_id,
      sessionId: sid,
    });
  }
  if (
    browser ||
    req.cookies.KEYCLOAK_IDENTITY ||
    req.cookies.KEYCLOAK_SESSION ||
    req.cookies.KEYCLOAK_REMEMBER_ME
  )
    clearLoginCookies(reply, tokens);
  if (session && (upstream || steps.length)) {
    const end: Completion = { flow, participants, sid: session.sign_in ?? session.id, method: req.method };
    if (upstream && (await visitProvider(reply, tokens, upstream, steps, end))) return reply;
    if (await sendSamlStep(reply, tokens, steps, end)) return reply;
  }
  return complete(reply, tokens, flow, client, frames);
}

async function visitProvider(
  reply: FastifyReply,
  tokens: Tokens,
  upstream: NonNullable<Awaited<ReturnType<typeof upstreamLogout>>>,
  steps: SamlStep[],
  end: Completion,
) {
  const { alias, version, url, backchannel } = upstream;
  if (backchannel) {
    await notifyUpstream(url, end.sid);
    return false;
  }
  const ttl = tokens.realm.accessCodeLifespanUserAction;
  const binding = random();
  const pending: ProviderReturn = { ...end, binding: digest(binding), alias, version, steps };
  const state = await ticket(tokens, 'logout-return', pending, ttl);
  reply.setCookie(returnCookie(state), binding, cookieOptions(tokens, ttl));
  url.searchParams.set('state', state);
  url.searchParams.set(
    'post_logout_redirect_uri',
    tokens.issuer + '/broker/' + encodeURIComponent(alias) + '/endpoint/logout_response',
  );
  reply.redirect(url.href, 302);
  return true;
}

async function checkedClient(tokens: Tokens, flow: Logout) {
  const client = flow.clientKey ? await tokens.dir.byName('client', flow.clientId) : undefined;
  if (flow.clientKey && (!client?.enabled || client.id !== flow.clientKey)) invalid();
  validateRedirect(tokens, client, flow.redirect);
  return client;
}

async function resumeLogout(
  req: FastifyRequest,
  reply: FastifyReply,
  tokens: Tokens,
  alias: string,
  q: Record<string, string>,
) {
  const state = q.state;
  if (!state || !/^[\w-]{43}$/.test(state) || q.error !== undefined || req.cookies.KEYCLOAK_IDENTITY)
    invalid();
  const name = returnCookie(state);
  const binding = req.cookies[name];
  if (!binding) invalid();
  const where = { realm: tokens.realm.id, kind: 'logout-return', hash: digest(state) };
  const active = () => tokens.db('tickets').where(where).where('expires', '>', now());
  const row = await active().first('payload');
  if (!row) invalid();
  const pending: ProviderReturn = JSON.parse(row.payload);
  if (
    pending.alias !== alias ||
    !equal(pending.binding, digest(binding)) ||
    !(await currentDestination(tokens, alias, pending.version))
  )
    invalid();
  if ('flow' in pending) await checkedClient(tokens, pending.flow);
  else await checkedSamlClient(tokens, pending);
  if (!(await active().del())) invalid();
  reply.clearCookie(name, cookieOptions(tokens, 0));
  const { participants, sid, method } = pending;
  const end: Completion =
    'flow' in pending
      ? { flow: pending.flow, participants, sid, method }
      : {
          entity: pending.entity,
          clientSettings: pending.clientSettings,
          logout: pending.logout,
          participants,
          sid,
          method,
        };
  return finishApplications(reply, tokens, pending.steps ?? [], end);
}

async function checkedSamlClient(tokens: Tokens, end: { entity: string; clientSettings: string }) {
  const client = await tokens.dir.byName('client', end.entity);
  if (!client?.enabled || client.protocol !== 'saml' || settings(client, tokens) !== end.clientSettings)
    invalid();
  return client;
}

async function finishApplications(reply: FastifyReply, tokens: Tokens, steps: SamlStep[], end: Completion) {
  if (await sendSamlStep(reply, tokens, steps, end)) return reply;
  const frames: LogoutFrame[] = [];
  for (const participant of end.participants) {
    const app = await tokens.dir.byName('client', participant.clientId);
    if (app?.id !== participant.id || !app.enabled) continue;
    const frame = logoutFrame(tokens, app, end.method, end.sid);
    if (frame) frames.push(frame);
  }
  if ('flow' in end) return complete(reply, tokens, end.flow, await checkedClient(tokens, end.flow), frames);
  const client = await checkedSamlClient(tokens, end);
  if (frames.length) {
    const next = await afterFrames(reply, tokens, { ...end, participants: [] });
    return frontchannelPage(
      reply,
      tokens,
      selectLocale(tokens.realm, undefined, reply.request.headers['accept-language']),
      frames,
      next,
    );
  }
  return finishSamlLogout(tokens, reply, client, end.logout);
}

export async function samlLogoutReturn(
  req: FastifyRequest,
  reply: FastifyReply,
  tokens: Tokens,
  fields: Record<string, string>,
  resolved?: ResolvedSaml,
) {
  const pending = await receiveSamlStep<Completion>(req, reply, tokens, fields, resolved);
  if (!pending) return reply;
  try {
    return await finishApplications(reply, tokens, pending.remaining, pending.finish);
  } catch (error) {
    if (error instanceof LogoutError) fail(400, 'Logout destination changed');
    throw error;
  }
}

export async function samlLogout(tokens: Tokens, reply: FastifyReply, client: Client, logout: SamlLogout) {
  const session = await tokens.session(logout.sessionIndex);
  if (
    !session ||
    session.client_id !== client.id ||
    !(await tokens.db('saml_sessions').where({ session_id: session.id, subject: logout.subject }).first())
  )
    fail(400, 'Invalid SAML logout session');
  const browser = !!session.sso && session.sso === digest(reply.request.cookies.KEYCLOAK_IDENTITY ?? '');
  const steps: SamlStep[] = [];
  const participants: BrowserApplications['participants'] = [];
  const sid = session.sign_in ?? session.id;
  const method = reply.request.method;
  const closed = await tokens.end(session, {
    notifyProvider: !browser,
    initiatingSamlClient: client.id,
    samlSteps: browser ? steps : undefined,
    visitClient: browser
      ? (app) => {
          if (logoutFrame(tokens, app, method, sid))
            participants.push({ id: app.id, clientId: app.clientId });
        }
      : undefined,
  });
  if (!closed) fail(400, 'Invalid SAML logout session');
  if (browser) clearLoginCookies(reply, tokens);
  await userEvent(tokens.dir, reply.request.ip, 'LOGOUT', {
    clientId: client.clientId,
    userId: session.user_id,
    sessionId: sid,
    details: { auth_method: 'saml' },
  });
  const end: Completion = {
    participants,
    sid,
    method,
    entity: client.clientId,
    clientSettings: settings(client, tokens),
    logout,
  };
  const upstream = browser && (await upstreamLogout(tokens, session));
  if (upstream && (await visitProvider(reply, tokens, upstream, steps, end))) return reply;
  if (!steps.length && !participants.length) return finishSamlLogout(tokens, reply, client, logout);
  return finishApplications(reply, tokens, steps, end);
}

async function complete(
  reply: FastifyReply,
  tokens: Tokens,
  flow: Logout,
  client: Client | undefined,
  frames: LogoutFrame[],
) {
  const target = flow.redirect ? new URL(flow.redirect) : undefined;
  if (target && flow.state !== undefined) target.searchParams.set('state', flow.state);
  if (frames.length) return frontchannelPage(reply, tokens, flow.locale, frames, target?.href);
  if (target) {
    if (client?.attributes['logout.confirmation.enabled'] !== 'true') return reply.redirect(target.href, 302);
    return page(reply, tokens, flow, client, undefined, target.href);
  }
  return page(reply, tokens, flow, client);
}

async function startLogout(
  req: FastifyRequest,
  reply: FastifyReply,
  tokens: Tokens,
  q: Record<string, string>,
) {
  if (q.post_logout_redirect_uri !== undefined && q.client_id === undefined && q.id_token_hint === undefined)
    throw new LogoutError(
      'invalid_request',
      'missingParameterMessage',
      'Missing parameters: {0}',
      'id_token_hint',
    );
  for (const name of ['post_logout_redirect_uri', 'state', 'ui_locales', 'initiating_idp'])
    if ((q[name]?.length ?? 0) > 4000) invalidParameter(name);
  const verified = q.id_token_hint !== undefined ? await tokens.logoutHint(q.id_token_hint) : undefined;
  if (
    q.id_token_hint !== undefined &&
    (!verified || (q.client_id !== undefined && verified.client.clientId !== q.client_id))
  )
    invalidParameter('id_token_hint');
  const client =
    verified?.client ?? (q.client_id ? await tokens.dir.byName('client', q.client_id) : undefined);
  if (client && !client.enabled)
    throw new LogoutError('client_disabled', 'clientDisabledMessage', 'Client disabled.');
  validateRedirect(tokens, client, q.post_logout_redirect_uri);
  const flow: Logout = {
    clientId: client?.clientId ?? 'account',
    clientKey: client?.id,
    hint: verified?.hint,
    redirect: q.post_logout_redirect_uri,
    state: q.state,
    locale: validChoice(tokens.realm, q.kc_locale) ? q.kc_locale : loginLocale(tokens, reply, q.ui_locales),
  };
  const browser = await browserSession(tokens, req);
  const confirm = flow.hint
    ? browser && flow.hint.sid !== (browser.sign_in ?? browser.id)
    : browser || !flow.redirect;
  if (!confirm) return finish(reply, tokens, flow, client, browser);

  // Concurrent tabs share a browser binding, with a different one-time form code for each tab.
  const ttl = tokens.realm.accessCodeLifespanUserAction;
  const prior = req.cookies[bindingCookie];
  const binding = prior && /^[\w-]{43}$/.test(prior) ? prior : random();
  const pending: Confirmation = {
    ...flow,
    binding: digest(binding),
    identity: digest(req.cookies.KEYCLOAK_IDENTITY ?? ''),
  };
  const tab = await ticket(tokens, 'logout', pending, ttl);
  reply.setCookie(bindingCookie, binding, cookieOptions(tokens, ttl));
  return page(reply, tokens, flow, client, { tab, binding });
}

async function confirmLogout(
  req: FastifyRequest,
  reply: FastifyReply,
  tokens: Tokens,
  q: Record<string, string>,
) {
  const tab = q.tab_id,
    binding = req.cookies[bindingCookie];
  if (!tab || !binding || !q.client_id) invalid();
  const where = { realm: tokens.realm.id, kind: 'logout', hash: digest(tab) };
  const active = () => tokens.db('tickets').where(where).where('expires', '>', now());
  const row = await active().first('payload');
  if (!row) invalid();
  const flow: Confirmation = JSON.parse(row.payload);
  if (
    flow.clientId !== q.client_id ||
    !equal(flow.binding, digest(binding)) ||
    !equal(flow.identity, digest(req.cookies.KEYCLOAK_IDENTITY ?? ''))
  )
    invalid();
  const client = await checkedClient(tokens, flow);
  if (validChoice(tokens.realm, q.kc_locale)) {
    flow.locale = q.kc_locale;
    if (req.method === 'GET') localeCookie(tokens, reply, flow.locale);
  }
  if (req.method === 'GET') return page(reply, tokens, flow, client, { tab, binding });
  const code = form(req).session_code;
  if (!code || !equal(code, digest(binding + ':' + tab)) || !(await active().del())) invalid();
  return finish(reply, tokens, flow, client, await browserSession(tokens, req));
}

export async function logoutBrowser(
  req: FastifyRequest,
  reply: FastifyReply,
  tokens: Tokens,
  request?: Record<string, string>,
  providerAlias?: string,
) {
  const q = request ?? params(req.query);
  try {
    if (providerAlias) return await resumeLogout(req, reply, tokens, providerAlias, q);
    return request ? await startLogout(req, reply, tokens, q) : await confirmLogout(req, reply, tokens, q);
  } catch (error) {
    if (!(error instanceof LogoutError)) throw error;
    const { realm } = tokens;
    const locale = selectLocale(realm, q.kc_locale ?? q.ui_locales, req.headers['accept-language']);
    const messages = await translations(tokens.db, realm, locale, true);
    const name = escape(realm.displayName ?? realm.realm);
    reply.code(400);
    if (!request && !providerAlias && req.method === 'GET' && !(await browserSession(tokens, req)))
      return browserPage(reply, locale, name, escape(messages.successLogout ?? 'You are logged out'), '');
    await userEvent(tokens.dir, req.ip, 'LOGOUT_ERROR', { error: error.event });
    const detail = (messages[error.key] ?? error.message).replace('{0}', error.parameter ?? '');
    return browserPage(
      reply,
      locale,
      name,
      escape(messages.errorTitle ?? 'We are sorry...'),
      `<p role="alert" class="instruction">${escape(detail)}</p>`,
    );
  }
}
