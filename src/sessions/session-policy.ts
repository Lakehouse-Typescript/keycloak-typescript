import type { DB } from '../database.js';
import { fail } from '../http.js';
import type { Client, Realm } from '../model.js';

export const offlineScope = 'offline_access';
const idleKey = 'client.session.idle.timeout';
const maxKey = 'client.session.max.lifespan';
const offlineIdleKey = 'client.offline.session.idle.timeout';
const offlineMaxKey = 'client.offline.session.max.lifespan';
export const timeoutKeys = [idleKey, maxKey, offlineIdleKey, offlineMaxKey];

function seconds(client: Client, key: string, fallback: number) {
  const value = client.attributes[key];
  const n = Number(value);
  return value && /^\+?\d+$/.test(value) && n > 0 && n <= 2147483647 ? n : fallback;
}

type SsoSettings = Pick<
  Realm,
  | 'rememberMe'
  | 'ssoSessionIdleTimeout'
  | 'ssoSessionMaxLifespan'
  | 'ssoSessionIdleTimeoutRememberMe'
  | 'ssoSessionMaxLifespanRememberMe'
>;
export function ssoLimits(realm: SsoSettings, remember: boolean) {
  return {
    idle: Math.max(realm.ssoSessionIdleTimeout, remember ? realm.ssoSessionIdleTimeoutRememberMe : 0),
    max: Math.max(realm.ssoSessionMaxLifespan, remember ? realm.ssoSessionMaxLifespanRememberMe : 0),
  };
}
function timeoutErrors(realm: SsoSettings, idle: number, max: number) {
  const limits = ssoLimits(realm, realm.rememberMe);
  const errors = [];
  if (idle > limits.idle)
    errors.push(
      'Client session idle timeout cannot exceed realm SSO session idle timeout' +
        (realm.rememberMe ? ' and RememberMe idle timeout.' : '.'),
    );
  if (max > limits.max)
    errors.push(
      'Client session max lifespan cannot exceed realm SSO session max lifespan' +
        (realm.rememberMe ? ' and RememberMe Max span.' : '.'),
    );
  return errors;
}
export function validateRealmTimeouts(
  realm: SsoSettings & Pick<Realm, 'clientSessionIdleTimeout' | 'clientSessionMaxLifespan'>,
) {
  if (!realm.rememberMe && realm.clientSessionIdleTimeout > realm.ssoSessionIdleTimeout)
    fail(400, 'Client Session Idle Timeout cannot be greater than Realm SSO Idle Timeout.');
  const [error] = timeoutErrors(realm, realm.clientSessionIdleTimeout, realm.clientSessionMaxLifespan);
  if (error) fail(400, error);
}
export function validateTimeouts(realm: Realm, client: Client) {
  const errors = timeoutErrors(realm, seconds(client, idleKey, 0), seconds(client, maxKey, 0));
  if (errors.length) fail(400, errors.join('; '), 'invalid_input');
  const lifetime = client.attributes['access.token.lifespan'];
  if (lifetime && (!/^[+-]?\d+$/.test(lifetime) || Number(lifetime) < -1 || Number(lifetime) > 2147483647))
    fail(400, 'Invalid access token lifespan', 'invalid_input');
}

function clientLimits(realm: Realm, client: Client, offline: boolean) {
  if (!offline)
    return {
      idle: seconds(client, idleKey, realm.clientSessionIdleTimeout || Infinity),
      max: seconds(client, maxKey, realm.clientSessionMaxLifespan || Infinity),
    };
  const idle = seconds(
    client,
    offlineIdleKey,
    realm.clientOfflineSessionIdleTimeout || realm.offlineSessionIdleTimeout,
  );
  // An explicit client maximum also applies when the realm has no offline maximum.
  const max = seconds(
    client,
    offlineMaxKey,
    realm.offlineSessionMaxLifespanEnabled
      ? realm.clientOfflineSessionMaxLifespan || realm.offlineSessionMaxLifespan
      : Infinity,
  );
  return { idle, max };
}

export function sessionLimits(
  realm: Realm,
  client: Client,
  started: number,
  clientStarted: number,
  lastAccess: number,
  offline: boolean,
  remember = false,
) {
  const { idle, max } = clientLimits(realm, client, offline);
  const sso = ssoLimits(realm, remember);
  const userMax = offline
    ? realm.offlineSessionMaxLifespanEnabled
      ? realm.offlineSessionMaxLifespan
      : Infinity
    : sso.max;
  const userIdle = offline ? realm.offlineSessionIdleTimeout : sso.idle;
  const userExpires = Math.min(started + userMax, lastAccess + userIdle);
  const accessLimit = Math.min(started + userMax, clientStarted + max);
  const expires = Math.min(userExpires, lastAccess + idle, accessLimit);
  return { expires, accessLimit, userExpires };
}

export function accessDeadline(
  realm: Realm,
  client: Client,
  started: number,
  issued: number,
  limit: number,
  remember = false,
) {
  const raw = Number(client.attributes['access.token.lifespan']);
  const lifetime = Number.isInteger(raw) && raw >= -1 && raw <= 2147483647 ? raw : realm.accessTokenLifespan;
  const lifespan =
    remember && realm.ssoSessionMaxLifespanRememberMe > 0
      ? realm.ssoSessionMaxLifespanRememberMe
      : realm.ssoSessionMaxLifespan;
  const deadline = lifetime === -1 ? started + lifespan : issued + lifetime;
  return Math.min(limit, deadline);
}

// Shorter policies apply to existing grants. Increasing a limit cannot revive a timed-out grant.
export async function adjustClientSessions(db: DB, realm: Realm, client: Client) {
  for (const offline of [false, true]) {
    const { idle, max } = clientLimits(realm, client, offline);
    const base = db('sessions').where({ realm: realm.id, client_id: client.id });
    if (offline) base.whereNotNull('offline_scope_id');
    else base.whereNull('offline_scope_id');
    const column = offline ? 'expires' : 'client_expires';
    const limits: [string, number][] = [
      ['last_access', idle],
      ['client_started', max],
    ];
    if (offline) {
      limits.push(['last_access', realm.offlineSessionIdleTimeout]);
      if (realm.offlineSessionMaxLifespanEnabled) limits.push(['started', realm.offlineSessionMaxLifespan]);
    }
    for (const [start, seconds] of limits) {
      if (!Number.isFinite(seconds)) continue;
      // Compare the difference first so a large override cannot overflow SQL INTEGER.
      await base
        .clone()
        .whereRaw('?? - ?? > ?', [column, start, seconds])
        .update({ [column]: db.raw('?? + ?', [start, seconds]) });
    }
  }
}

export async function adjustRealmSessions(db: DB, previous: Realm, realm: Realm) {
  for (const remember_me of [false, true]) {
    const before = ssoLimits(previous, remember_me),
      after = ssoLimits(realm, remember_me);
    for (const [column, field] of [
      ['last_access', 'idle'],
      ['started', 'max'],
    ] as const) {
      if (after[field] >= before[field]) continue;
      const deadline = db.raw('?? + ?', [column, after[field]]);
      await db('sessions')
        .where({ realm: realm.id, remember_me })
        .whereNull('offline_scope_id')
        .where('expires', '>', deadline)
        .update({ expires: deadline });
    }
  }
  const fields = [
    'clientSessionIdleTimeout',
    'clientSessionMaxLifespan',
    'offlineSessionIdleTimeout',
    'offlineSessionMaxLifespanEnabled',
    'offlineSessionMaxLifespan',
    'clientOfflineSessionIdleTimeout',
    'clientOfflineSessionMaxLifespan',
  ] as const;
  if (fields.every((field) => previous[field] === realm[field])) return;
  const active = db('sessions').where({ realm: realm.id }).select('client_id');
  const clients = await db('entities')
    .where({ realm: realm.id, kind: 'client' })
    .whereIn('id', active)
    .select('data');
  for (const row of clients) await adjustClientSessions(db, realm, JSON.parse(row.data));
}
