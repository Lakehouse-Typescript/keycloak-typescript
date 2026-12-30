import type { DB } from '../database.js';
import { deleteAccountAction, type Authentication } from '../browser/flows.js';
import { digest, equal, fail, now } from '../http.js';
import type { Realm } from '../model.js';
import { recoveryAction, validateWarningThreshold } from './recovery-config.js';
import { passwordAuthAge } from '../account/password-policy.js';

export const defaultActionAge = 300;
export function validAge(value: string) {
  return /^\d+$/.test(value) && Number(value) <= 2147483647;
}
export function validateActionConfig(alias: string, config: Record<string, string>) {
  if (config.max_auth_age !== undefined && !validAge(config.max_auth_age))
    fail(400, 'Invalid authentication age');
  if (alias === recoveryAction) validateWarningThreshold(config);
}
export function actionAge(state: Authentication, realm: Realm, alias: string) {
  const action = state.actions.find((a) => a.enabled && a.alias === alias);
  if (!action || alias === deleteAccountAction) return 0;
  if (alias === 'UPDATE_PASSWORD') {
    const policy = passwordAuthAge(realm.passwordPolicy);
    if (policy !== undefined) return policy;
  }
  const value = action.config.max_auth_age;
  return value === undefined ? defaultActionAge : validAge(value) ? Number(value) : 0;
}

export interface ActionSession {
  sessionId: string;
  realm: string;
  userId: string;
  authTime: number;
  sso: string;
  maxAge?: number;
}
export type ActionProof = string | ActionSession;

// A session proof only comes from a server-side login ticket. Check the current
// session again within the transaction that changes the account.
export async function liveSession(db: DB, userId: string, proof: ActionSession, rememberMe = true) {
  if (proof.userId !== userId) return false;
  return !!(await db('sessions')
    .where({
      id: proof.sessionId,
      realm: proof.realm,
      user_id: userId,
      sso: proof.sso,
      auth_time: proof.authTime,
      ...(!rememberMe ? { remember_me: false } : {}),
    })
    .whereNull('offline_scope_id')
    .where('expires', '>', now())
    .first('id'));
}
export function recentEnough(authTime: number | null, age: number | undefined) {
  return age === undefined || (age > 0 && authTime !== null && authTime + age >= now());
}
export async function checkActionSession(
  db: DB,
  realm: Realm,
  state: Authentication,
  alias: string | undefined,
  proof: ActionSession,
  cookie: string | undefined,
) {
  if (
    !alias ||
    !cookie ||
    !equal(proof.sso, digest(cookie)) ||
    proof.realm !== realm.id ||
    !recentEnough(proof.authTime, proof.maxAge) ||
    !recentEnough(proof.authTime, actionAge(state, realm, alias)) ||
    !(await liveSession(db, proof.userId, proof, realm.rememberMe))
  )
    fail(400, 'Sign in again to continue');
}
