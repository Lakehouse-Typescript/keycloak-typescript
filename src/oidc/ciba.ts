import type { FastifyRequest, FastifyReply } from 'fastify';
import { clientAuth, requireReady, type Tokens } from './tokens.js';
import { effective, requestedScopes } from '../claims/scopes.js';
import { missingConsent, saveConsent } from '../account/consent.js';
import { signClaims, verifyToken } from '../realm/realm-keys.js';
import { openBinding, sealBinding } from '../sessions/logout-binding.js';
import { cibaGrant, cibaEnabled, cibaMode, notificationEndpoint } from './ciba-config.js';
import { cibaRequest, cibaPolicyStamp, invalidCiba, channelExtras } from './ciba-request.js';
import type { Client, User } from '../model.js';
import { digest, fail, form, invalidGrant, now, object, random } from '../http.js';
import { cors } from '../web.js';

const bindingType = 'ciba-approval';
interface Pending {
  channel: string;
  clientId: string;
  requested: string;
  stamp: string;
  consent: string[];
  notification?: { url: string; token: string; auth_req_id: string };
}

async function send(url: string, bearer: string, body: object) {
  const response = await fetch(url, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + bearer, 'content-type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
    redirect: 'error',
  });
  await response.body?.cancel();
  return response.status;
}
function enabled(client: Client) {
  return (
    client.enabled &&
    !client.publicClient &&
    !client.bearerOnly &&
    client.protocol === 'openid-connect' &&
    client.attributes[cibaEnabled] === 'true'
  );
}
async function resolveHint(tokens: Tokens, params: Record<string, string>) {
  const { realm, dir } = tokens;
  const kind = realm.attributes?.cibaAuthRequestedUserHint ?? 'login_hint';
  const hint = params[kind];
  if (hint === undefined) invalidCiba('missing parameter : ' + kind);
  if (kind !== 'login_hint') invalidCiba('invalid_user');
  const name = hint.toLowerCase();
  let user = await dir.byName('user', name);
  if (!user && realm.loginWithEmailAllowed) {
    const matches = await dir.table('user').where({ email: name }).limit(2).select('id', 'email');
    if (matches.length === 1 && matches[0].email === name) user = await dir.get('user', matches[0].id);
  }
  if (
    !user?.enabled ||
    user.serviceAccountClientId ||
    (realm.bruteForceProtected && (await dir.status(user.id)).disabled)
  )
    invalidCiba('invalid_user');
  return user;
}
async function permissions(tokens: Tokens, client: Client, user: User, scope: string) {
  const { active } = await effective(tokens.dir, client, scope, user, null);
  return (await missingConsent(tokens.dir, user, client, active, true)).map((s) => s.id).sort();
}
function pingUrl(tokens: Tokens, client: Client) {
  const url = URL.parse(client.attributes[notificationEndpoint] ?? '');
  if (
    !url ||
    url.username ||
    url.password ||
    url.hash ||
    !['http:', 'https:'].includes(url.protocol) ||
    !tokens.ciba.notificationOrigins.has(url.origin)
  )
    invalidCiba('Client notification endpoint is not approved');
  return url.href;
}
export async function startCiba(req: FastifyRequest, reply: FastifyReply, tokens: Tokens) {
  const data = form(req);
  const client = await clientAuth(req, tokens, { ...data, grant_type: cibaGrant }, 'LOGIN');
  cors(req, reply, client);
  if (client.publicClient) fail(401, 'Public client not allowed', 'invalid_client');
  if (!enabled(client)) fail(401, 'Client not allowed OIDC CIBA Grant', 'invalid_grant');
  const { params, stamp } = await cibaRequest(tokens, client, data);
  const user = await resolveHint(tokens, params);
  if (params.scope === undefined) invalidCiba('missing parameter : scope');
  const scope = await requestedScopes(tokens.dir, client, params.scope);
  const { binding_message, client_notification_token: notification } = params;
  if (binding_message !== undefined && !/^[a-zA-Z0-9._+\/!?#-]{1,50}$/.test(binding_message))
    fail(
      400,
      'the binding_message value has to be max 50 characters in length and must contain only basic plain-text characters without spaces',
      'invalid_binding_message',
    );
  const ping = cibaMode(client, tokens.realm) === 'ping';
  if (notification !== undefined && !ping)
    invalidCiba('Client Notification token supported only for the ping mode');
  if (ping && !notification) invalidCiba('Client Notification token needs to be provided with the ping mode');
  if (notification && notification.length > 1024)
    invalidCiba('Client Notification token length is limited to 1024 characters');
  if (notification && !/^[a-zA-Z0-9._~+\/-]+=*$/.test(notification))
    invalidCiba('Invalid client notification token');
  if (params.user_code !== undefined) invalidCiba('User code not supported');
  const { realm, issuer } = tokens;
  const expires_in = Number(realm.attributes?.cibaExpiresIn ?? 120);
  const interval = Number(realm.attributes?.cibaInterval ?? 5);
  if (
    params.requested_expiry !== undefined &&
    (!/^\d+$/.test(params.requested_expiry) || !Number.isSafeInteger(Number(params.requested_expiry)))
  )
    invalidCiba('Invalid requested_expiry');
  const iat = now(),
    exp = iat + Math.min(Number(params.requested_expiry ?? expires_in), expires_in);
  const channel = tokens.ciba.channel;
  if (!channel) fail(503, 'Failed to send authentication request', 'server_error');
  const auth_req_id = random();
  const pending: Pending = {
    channel,
    clientId: client.clientId,
    requested: params.scope,
    stamp,
    consent: await permissions(tokens, client, user, scope),
    ...(notification
      ? { notification: { url: pingUrl(tokens, client), token: notification, auth_req_id } }
      : {}),
  };
  const ciba = await sealBinding(realm, bindingType, pending);
  if (!ciba) fail(503, 'Failed to protect authentication request', 'server_error');
  const bearer = await signClaims(tokens.db, realm, realm.defaultSignatureAlgorithm, {
    typ: 'Bearer',
    iss: issuer,
    aud: issuer,
    azp: client.clientId,
    sub: user.id,
    jti: random(),
    iat,
    exp,
  });
  const defaults = (await tokens.dir.list('scope'))
    .filter(
      (s) =>
        client.defaultClientScopes.includes(s.name) && s.attributes['display.on.consent.screen'] !== 'false',
    )
    .map((s) => s.name);
  const request = {
    ...channelExtras(params),
    scope: [params.scope, ...defaults].join(' '),
    binding_message,
    login_hint: user.username,
    is_consent_required: !!client.consentRequired,
    acr_values: params.acr_values ?? client.attributes['default.acr.values']?.split('##').join(' '),
  };
  let status;
  try {
    status = await send(channel, bearer, request);
  } catch {
    fail(503, 'Failed to send authentication request', 'server_error');
  }
  if (status !== 201) fail(503, 'Unexpected response from authentication device', 'server_error');
  await tokens.db('devices').insert({
    id: digest(auth_req_id),
    user_code: digest(bearer),
    realm: realm.id,
    client_id: client.id,
    user_id: user.id,
    state: 'pending',
    scope,
    expires: exp,
    available: 0,
    poll_seconds: interval,
    ciba,
  });
  return { auth_req_id, expires_in, ...(interval ? { interval } : {}) };
}

function badToken(): never {
  fail(403, 'Invalid token', 'invalid_token');
}
async function saved(tokens: Tokens, client: Client, encrypted: string) {
  const context = await openBinding<Pending>(tokens.realm, bindingType, encrypted);
  if (
    !context ||
    context.channel !== tokens.ciba.channel ||
    context.clientId !== client.clientId ||
    !!context.notification !== (cibaMode(client, tokens.realm) === 'ping') ||
    (context.notification && pingUrl(tokens, client) !== context.notification.url) ||
    context.stamp !== cibaPolicyStamp(tokens, client, context.requested)
  )
    return invalidGrant('Authentication settings changed');
  return context;
}
export async function callbackCiba(req: FastifyRequest, reply: FastifyReply, tokens: Tokens) {
  const bearer = req.headers.authorization?.match(/^Bearer ([^\s]+)$/i)?.[1];
  if (!bearer) fail(401, 'Invalid token', 'invalid_token');
  const where = { realm: tokens.realm.id, user_code: digest(bearer), state: 'pending' };
  const row = await tokens
    .db('devices')
    .where(where)
    .whereNotNull('ciba')
    .where('expires', '>', now())
    .first();
  if (!row) badToken();
  const proof = await verifyToken(tokens.realm, tokens.issuer, bearer, 'Bearer').catch(() => undefined);
  if (!proof || proof.typ !== 'Bearer' || proof.aud !== tokens.issuer || proof.sub !== row.user_id)
    badToken();
  const client = await tokens.dir.get('client', row.client_id);
  if (!enabled(client) || proof.azp !== client.clientId) invalidCiba('Invalid token recipient');
  const { status } = object(req.body);
  if (!['SUCCEED', 'CANCELLED', 'UNAUTHORIZED'].includes(String(status)) || typeof status !== 'string')
    invalidCiba('Invalid authentication status');
  const pending = await saved(tokens, client, row.ciba);
  const state = status === 'SUCCEED' ? 'approved' : 'denied';
  if (
    !(await tokens
      .db('devices')
      .where({ ...where, id: row.id })
      .where('expires', '>', now())
      .update({ state }))
  )
    badToken();
  if (pending.notification) {
    const { url, token, auth_req_id } = pending.notification;
    const response = await send(url, token, { auth_req_id }).catch(() => 0);
    if (response !== 200 && response !== 204)
      invalidCiba('Failed to send request to client notification endpoint');
  }
  return reply.code(200).send({});
}

export async function pollCiba(tokens: Tokens, client: Client, data: Record<string, string>) {
  if (client.publicClient)
    fail(401, 'Public client not allowed to use OIDC CIBA Grant', 'unauthorized_client');
  if (!enabled(client)) invalidGrant('Client not allowed OIDC CIBA Grant');
  if (!data.auth_req_id) invalidCiba('Missing parameter: auth_req_id');
  const where = { realm: tokens.realm.id, id: digest(data.auth_req_id), client_id: client.id };
  const row = await tokens.db('devices').where(where).whereNotNull('ciba').first();
  if (!row) invalidGrant('Invalid auth_req_id');
  const time = now();
  if (row.expires <= time) fail(400, 'authentication timed out', 'expired_token');
  if (
    row.poll_seconds &&
    !(await tokens
      .db('devices')
      .where(where)
      .where('available', '<=', time)
      .update({ available: time + row.poll_seconds }))
  )
    fail(400, 'too early to access', 'slow_down');
  if (row.state === 'pending')
    fail(
      400,
      "The authorization request is still pending as the end-user hasn't yet been authenticated.",
      'authorization_pending',
    );
  if (row.state !== 'approved') fail(400, 'not authorized', 'access_denied');
  const pending = await saved(tokens, client, row.ciba);
  const user = await tokens.dir.get('user', row.user_id);
  if (
    !user.enabled ||
    user.serviceAccountClientId ||
    (tokens.realm.bruteForceProtected && (await tokens.dir.status(user.id)).disabled)
  )
    invalidGrant('Invalid user');
  requireReady(tokens.dir, user);
  const scope = await requestedScopes(tokens.dir, client, pending.requested);
  const consent = await permissions(tokens, client, user, scope);
  if (scope !== row.scope || JSON.stringify(consent) !== JSON.stringify(pending.consent))
    fail(400, 'Requested scopes changed', 'invalid_scope');
  // Only the process that consumes the approved row may register consent and issue a session.
  if (
    !(await tokens
      .db('devices')
      .where({ ...where, state: 'approved' })
      .where('expires', '>', now())
      .del())
  )
    invalidGrant('Invalid auth_req_id');
  await saveConsent(tokens.dir, user, client, consent);
  return tokens.issueNew(client, user, scope);
}
