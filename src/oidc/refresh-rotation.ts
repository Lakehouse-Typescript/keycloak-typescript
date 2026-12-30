import { randomUUID } from 'node:crypto';
import type { JWTPayload } from 'jose';
import type { DB } from '../database.js';
import type { Realm } from '../model.js';
import type { Session } from './tokens.js';
import { digest, invalidGrant, now } from '../http.js';

interface RotationState {
  refresh: string | null;
  previous_refresh?: string | null;
  refresh_uses?: number;
}
export interface RefreshUse {
  hash: string;
  reuseId: string;
  expires: number;
  uma: boolean;
  nonce?: string;
}

// Only call after verifying the signed token, client, session and sender binding.
// Earlier releases issued UMA refresh tokens without a family identifier.
export function refreshUse(payload: JWTPayload, token: string): RefreshUse {
  const uma = !!payload.authorization;
  const reuseId = payload.reuse_id ?? (uma ? payload.jti : randomUUID());
  if (typeof reuseId !== 'string' || !reuseId || reuseId.length > 64 || typeof payload.exp !== 'number')
    return invalidGrant();
  return {
    hash: digest(token),
    reuseId,
    expires: payload.exp,
    uma,
    ...(typeof payload.nonce === 'string' ? { nonce: payload.nonce } : {}),
  };
}
function violation(state: RotationState, previous: RefreshUse, limit: number) {
  if (state.refresh === previous.hash) return;
  if (state.previous_refresh !== previous.hash) return 'Stale token';
  if ((state.refresh_uses ?? 0) > limit) return 'Maximum allowed refresh token reuse exceeded';
}
async function detach(db: DB, session: Session) {
  const { client_id, realm, user_id } = session;
  const query = db('sessions')
    .where({ client_id, realm, user_id })
    .whereRaw('coalesce(sign_in,id) = ?', [session.sign_in ?? session.id]);
  if (session.offline_scope_id) query.whereNotNull('offline_scope_id');
  else query.whereNull('offline_scope_id');
  await query.del();
}
function family(session: Session, use: RefreshUse) {
  return { session_id: session.id, reuse_id: use.reuseId };
}
export async function checkRotation(db: DB, realm: Realm, session: Session, use: RefreshUse, renew: boolean) {
  if (!realm.revokeRefreshToken) return true;
  const state = use.uma ? await db('uma_refresh').where(family(session, use)).first() : session;
  // A signed permission grant starts its own history on its first successful renewal.
  if (!state) return true;
  const reason = violation(state, use, realm.refreshTokenMaxReuse);
  if (!reason) return true;
  if (!renew) return false;
  await detach(db, session);
  return invalidGrant(reason);
}

type Deadlines = Pick<Session, 'expires' | 'client_expires' | 'last_access'>;
export async function rotate(
  db: DB,
  realm: Realm,
  session: Session,
  previous: RefreshUse,
  next: string,
  deadlines: Deadlines,
) {
  const reason = await db.transaction(async (tx) => {
    const active = tx('sessions')
      .where({ id: session.id, realm: realm.id, client_id: session.client_id })
      .whereNotNull('refresh')
      .where('expires', '>', now());
    if (session.offline_scope_id) active.whereNotNull('offline_scope_id');
    else active.whereNull('offline_scope_id').where('client_expires', '>', now());
    // Lock the parent first so two workers cannot both start the same UMA family.
    if (tx.client.config.client === 'better-sqlite3')
      await active.clone().update({ last_access: tx.ref('last_access') });
    const parent = await active.clone().forUpdate().first();
    if (!parent) return 'Session not active';
    const key = family(session, previous);
    const row = previous.uma ? await tx('uma_refresh').where(key).forUpdate().first() : parent;
    const error = row && violation(row, previous, realm.refreshTokenMaxReuse);
    if (error) {
      await detach(tx, session);
      // Commit the client-session removal before returning the protocol error.
      return error;
    }
    const change = {
      refresh: next,
      previous_refresh: previous.hash,
      refresh_uses: row?.previous_refresh === previous.hash ? row.refresh_uses + 1 : 1,
    };
    if (previous.uma) {
      // Retain the history until every earlier signed token has expired, including after a timeout reduction.
      const expires = Math.max(previous.expires, deadlines.client_expires, row?.expires ?? 0);
      if (row)
        await tx('uma_refresh')
          .where(key)
          .update({ ...change, expires });
      else await tx('uma_refresh').insert({ ...key, ...change, expires });
      await active.update(deadlines);
    } else await active.update({ ...change, ...deadlines });
  });
  if (reason) return invalidGrant(reason);
}
