import { providerVerifier } from '../providers/provider-verifier.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { decodeJwt, decodeProtectedHeader, jwtVerify, type JWTPayload } from 'jose';
import { logoutEvent, removeSessions } from '../sessions/backchannel-logout.js';
import { brokerKey } from './broker-client.js';
import type { DB } from '../database.js';
import { userEvent } from '../observability/events.js';
import { digest, fail, form, HttpError, now, random } from '../http.js';
import { Directory } from '../model.js';
import type { Provider } from '../providers/providers.js';
import { signatureAlgorithms } from '../realm/realm-keys.js';
import type { Tokens } from '../oidc/tokens.js';

const lifetimeWithoutExpiry = 300;
const verificationFailed = 'LogoutToken verification with identity provider failed';
function invalid(message: string): never {
  fail(400, message, 'invalid_request');
}
function identifier(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}
async function verified(tokens: Tokens, p: Provider, token: string) {
  const c = p.config;
  const skew = Number(c.allowedClockSkew ?? 0);
  if (!Number.isSafeInteger(skew) || skew < 0 || !c.clientId || !c.issuer) return;
  const options = {
    issuer: c.issuer,
    audience: c.clientId,
    algorithms: signatureAlgorithms,
    clockTolerance: skew,
  };
  const verifier = providerVerifier(tokens, p);
  if (verifier) return (await jwtVerify(token, verifier, options)).payload;
}

async function validate(tokens: Tokens, encoded: string | undefined) {
  if (encoded === undefined) invalid('No logout token');
  let unverified: JWTPayload;
  try {
    decodeProtectedHeader(encoded);
    unverified = decodeJwt(encoded);
  } catch {
    invalid('The decode of the logoutToken failed');
  }
  // The unverified issuer selects from this realm's configured providers only.
  const rows = await tokens
    .db('identity_providers')
    .where({ realm: tokens.realm.id })
    .orderBy('id')
    .select('data');
  const candidates = rows
    .map((row): Provider => JSON.parse(row.data))
    .filter(
      (p) =>
        p.enabled &&
        (p.providerId === 'oidc' || p.providerId === 'keycloak-oidc') &&
        identifier(unverified.iss) &&
        p.config.issuer === unverified.iss,
    );
  if (!candidates.length) invalid('No Identity Provider has been found');
  const providers: Provider[] = [];
  let claims: JWTPayload | undefined;
  for (const p of candidates) {
    const audience = unverified.aud;
    if (
      !p.config.clientId ||
      !(Array.isArray(audience) ? audience.includes(p.config.clientId) : audience === p.config.clientId)
    )
      continue;
    try {
      const payload = await verified(tokens, p, encoded);
      if (!payload || (payload.azp !== undefined && payload.azp !== p.config.clientId)) continue;
      if (payload.iat !== undefined && payload.iat > now() + Number(p.config.allowedClockSkew ?? 0) + 1)
        continue;
      providers.push(p);
      claims = payload;
    } catch {
      // Another provider can have the same issuer but a different client or verification key.
    }
  }
  if (!claims) invalid(verificationFailed);
  const { sub, sid, events, jti, iat } = claims;
  if ((sub !== undefined && !identifier(sub)) || (sid !== undefined && !identifier(sid)) || (!sub && !sid))
    invalid('Missing sid or sub claim');
  if (!events || typeof events !== 'object' || !Object.hasOwn(events, logoutEvent))
    invalid('The LogoutToken event claim is not as expected');
  if (claims.nonce !== undefined) invalid('The LogoutToken contains a nonce claim which is not allowed');
  if (!identifier(jti)) invalid('The logoutToken jti is missing');
  if (typeof iat !== 'number') invalid("The LogoutToken doesn't contain an iat claim");
  const revoke = (events as Record<string, unknown>).revoke_offline_access;
  return { providers, sub, sid, jti, iat, exp: claims.exp, offline: revoke === true || revoke === 'true' };
}

type Logout = Awaited<ReturnType<typeof validate>>;

async function closeSessions(tx: DB, dir: Directory, p: Provider, logout: Logout, ip: string) {
  const realm = dir.realm.id;
  // A repeated subject-wide notification must never end a later sign-in.
  const hash = digest(JSON.stringify(['broker-logout', realm, p.internalId, logout.jti]));
  const payload = random();
  const expires = Math.min(
    2147483647,
    Math.ceil((logout.exp ?? logout.iat + lifetimeWithoutExpiry) + Number(p.config.allowedClockSkew ?? 0)),
  );
  if (expires <= now()) invalid(verificationFailed);
  await tx('tickets')
    .insert({ realm, kind: 'broker-logout', hash, payload, expires })
    .onConflict('hash')
    .ignore();
  if ((await tx('tickets').where({ hash }).first('payload'))?.payload !== payload) return;
  const row = await tx('identity_providers').where({ id: p.internalId, realm }).forUpdate().first('data');
  if (!row || JSON.stringify(JSON.parse(row.data)) !== JSON.stringify(p)) invalid(verificationFailed);
  // A token carrying both identifiers must match both on the same grant.
  const matches = tx('sessions').where({ realm });
  if (logout.sid) matches.where({ broker_sid: brokerKey(p, 'sid', logout.sid) });
  if (logout.sub) matches.where({ broker_sub: brokerKey(p, 'sub', logout.sub) });
  if (logout.offline) await matches.clone().whereNotNull('offline_scope_id').del();
  const online = matches.whereNull('offline_scope_id');
  const rows = await online
    .clone()
    .where('expires', '>', now())
    .forUpdate()
    .select('id', 'sign_in', 'user_id');
  if (!rows.length) return;
  await removeSessions(tx, online, dir);
  const seen = new Set<string>();
  for (const row of rows) {
    const sessionId = row.sign_in ?? row.id;
    if (seen.has(sessionId)) continue;
    seen.add(sessionId);
    await userEvent(dir, ip, 'LOGOUT', {
      userId: row.user_id,
      sessionId,
      details: { identity_provider: p.alias },
    });
  }
}

export async function brokerLogout(req: FastifyRequest, reply: FastifyReply, tokens: Tokens) {
  try {
    const logout = await validate(tokens, form(req).logout_token);
    await tokens.db.transaction(async (tx) => {
      const dir = new Directory(tx, tokens.realm, tokens.dir.logoutBatch);
      for (const provider of logout.providers) await closeSessions(tx, dir, provider, logout, req.ip);
    });
  } catch (error) {
    if (error instanceof HttpError && error.status === 400)
      await userEvent(tokens.dir, req.ip, 'LOGOUT_ERROR', { error: 'invalid_token' });
    throw error;
  }
  const delivered = await tokens.dir.logoutBatch?.send();
  return reply
    .code(delivered === false ? 504 : 200)
    .type('application/json')
    .send();
}
