import { enabledAtAdmission } from '../ldap/ldap-validation.js';
import { removeSessions } from './backchannel-logout.js';
import { fail, now } from '../http.js';
import type { DB } from '../database.js';
import type { Client, Directory } from '../model.js';
import { sessionLimits } from './session-policy.js';
import type { Session } from '../oidc/tokens.js';

export const sessionLimiter = 'user-session-limits';
const deny = 'Deny new session';
const terminate = 'Terminate oldest session';
export const limitProperties = [
  {
    name: 'userRealmLimit',
    type: 'String',
    label: 'Maximum concurrent sessions for each user within this realm.',
    defaultValue: '3',
    helpText: 'Provide a zero or negative value to disable this limit.',
  },
  {
    name: 'userClientLimit',
    type: 'String',
    label: 'Maximum concurrent sessions for each user per keycloak client.',
    defaultValue: '0',
    helpText:
      'Provide a zero or negative value to disable this limit. In case a limit for the realm is enabled, specify this value below the total realm limit.',
  },
  {
    name: 'behavior',
    type: 'List',
    label: 'Behavior when user session limit is exceeded',
    defaultValue: deny,
    options: [deny, terminate],
  },
  {
    name: 'errorMessage',
    type: 'String',
    label: 'Optional custom error message',
    helpText: 'If left empty a default error message is shown',
  },
];
export interface SessionLimit {
  realm: number;
  client: number;
  evict: boolean;
  message: string;
}
export class SessionDenied extends Error {
  constructor(
    readonly userId: string,
    message: string,
  ) {
    super(message);
  }
}
function count(value?: string) {
  if (!value?.trim()) return 0;
  const n = Number(value);
  if (!/^[+-]?\d+$/.test(value) || n < -2147483648 || n > 2147483647)
    fail(400, 'Invalid session count limit');
  return Math.max(n, 0);
}
export function sessionLimit(config?: Record<string, string>): SessionLimit {
  if (!config) fail(400, 'Configure the user session count limiter');
  if (config.behavior && config.behavior !== deny && config.behavior !== terminate)
    fail(400, 'Invalid session limit behavior');
  return {
    realm: count(config.userRealmLimit),
    client: count(config.userClientLimit),
    evict: config.behavior === terminate,
    message: config.errorMessage || 'sessionLimitExceeded',
  };
}

type Activity = Pick<
  Session,
  'id' | 'sign_in' | 'sso' | 'client_id' | 'started' | 'last_access' | 'client_expires'
>;
export function groupSignIns<T extends Activity>(rows: T[]) {
  const grouped = new Map<string, { id: string; started: number; last: number; members: T[] }>();
  for (const row of rows) {
    const key = row.sso ?? row.sign_in ?? row.id;
    const group = grouped.get(key);
    if (!group)
      grouped.set(key, {
        id: row.sign_in ?? row.id,
        started: row.started,
        last: row.last_access,
        members: [row],
      });
    else {
      group.started = Math.min(group.started, row.started);
      group.last = Math.max(group.last, row.last_access);
      group.members.push(row);
    }
  }
  return grouped;
}

// Lock one account before counting and keep admission and all removals in the same transaction.
export async function admitSession(
  tx: DB,
  next: Session,
  rules: SessionLimit[],
  context: Directory,
  client: Client,
  existing?: string,
) {
  const identity = { realm: next.realm, user_id: next.user_id };
  const account = tx('entities').where({ kind: 'user', realm: next.realm, id: next.user_id });
  if (tx.client.config.client === 'better-sqlite3') await account.clone().update({ name: tx.ref('name') });
  const user = await account.forUpdate().first('data');
  if (!user || !(await enabledAtAdmission(tx, context, JSON.parse(user.data))))
    fail(400, 'Account unavailable');
  if (existing) {
    const prior = await tx('sessions')
      .where({ ...identity, id: existing })
      .whereNotNull('sso')
      .whereNull('offline_scope_id')
      .where('expires', '>', now())
      .forUpdate()
      .first(
        'id',
        'sign_in',
        'started',
        'remember_me',
        'sso',
        'broker_sid',
        'broker_sub',
        'broker_logout',
        'verified_levels',
        'device_info',
        'ip_address',
      );
    if (!prior || (next.sso && prior.sso !== next.sso) || (prior.remember_me && !context.realm.rememberMe))
      fail(400, 'Sign in again to continue');
    // Offline grants have a separate local lifetime but retain their upstream binding.
    next.broker_sid = prior.broker_sid;
    next.broker_sub = prior.broker_sub;
    next.broker_logout = prior.broker_logout;
    next.sign_in = prior.sign_in ?? prior.id;
    next.device_info = prior.device_info;
    next.ip_address = prior.ip_address;
    if (next.sso) {
      // The SSO group shares proof times. Each application's issued level remains independent.
      if (next.verified_levels) {
        const history: Record<string, number> = JSON.parse(prior.verified_levels ?? '{}');
        const earned: Record<string, number> = JSON.parse(next.verified_levels);
        for (const [level, time] of Object.entries(earned))
          history[level] = Math.max(history[level] ?? 0, time);
        next.verified_levels = JSON.stringify(history);
        await tx('sessions')
          .where({ ...identity, sso: next.sso })
          .whereNull('offline_scope_id')
          .update({ verified_levels: next.verified_levels });
      } else next.verified_levels = prior.verified_levels;
      next.remember_me = !!prior.remember_me;
      next.started = Math.min(next.started, prior.started);
      // Repeat authorizations share the active client's absolute deadline.
      const member = await tx('sessions')
        .where({ ...identity, sso: next.sso, client_id: next.client_id })
        .whereNull('offline_scope_id')
        .where('expires', '>', now())
        .where('client_expires', '>', now())
        .orderBy('client_started')
        .forUpdate()
        .first('client_started');
      if (member) next.client_started = member.client_started;
      const deadlines = sessionLimits(
        context.realm,
        client,
        next.started,
        next.client_started,
        next.last_access,
        false,
        next.remember_me,
      );
      next.expires = deadlines.userExpires;
      next.client_expires = deadlines.expires;
    }
  }
  if (!rules.some((r) => r.realm || r.client)) {
    await tx('sessions').insert(next);
    return [];
  }
  const removed = decide(await online(tx, identity).forUpdate(), next, rules);
  const ids = [...removed].flatMap((g) => g.members.map((row) => row.id));
  for (let i = 0; i < ids.length; i += 250)
    await removeSessions(
      tx,
      tx('sessions')
        .where(identity)
        .whereNull('offline_scope_id')
        .whereIn('id', ids.slice(i, i + 250)),
      context,
      { notifyProvider: true },
    );
  await tx('sessions').insert(next);
  return [...removed].map((g) => g.id);
}

type Admission = Pick<Session, 'realm' | 'user_id' | 'client_id' | 'sso'>;
function online(db: DB, identity: Pick<Session, 'realm' | 'user_id'>) {
  return db('sessions')
    .where(identity)
    .whereNull('offline_scope_id')
    .where('expires', '>', now())
    .select<Activity[]>('id', 'sign_in', 'sso', 'client_id', 'started', 'last_access', 'client_expires');
}
// Check denial before collecting consent or running required actions. Final admission rechecks under lock.
export async function checkSessionLimit(db: DB, next: Admission, rules: SessionLimit[]) {
  if (!rules.some((r) => !r.evict && (r.realm || r.client))) return;
  decide(await online(db, { realm: next.realm, user_id: next.user_id }), next, rules);
}
function decide(rows: Activity[], next: Admission, rules: SessionLimit[]) {
  const grouped = groupSignIns(rows);
  const current = next.sso ? grouped.get(next.sso) : undefined;
  const active = [...grouped.values()].sort(
    (a, b) => a.last - b.last || a.started - b.started || a.id.localeCompare(b.id),
  );
  const attached = (group: (typeof active)[number]) =>
    group.members.some((r) => r.client_id === next.client_id && r.client_expires > now());
  const removed = new Set<(typeof active)[number]>();
  for (const rule of rules) {
    const remaining = active.filter((g) => !removed.has(g));
    const client = remaining.filter(attached);
    const realmExcess = !current && rule.realm ? Math.max(0, remaining.length + 1 - rule.realm) : 0;
    const clientExcess =
      rule.client && !(current && attached(current)) ? Math.max(0, client.length + 1 - rule.client) : 0;
    if (!realmExcess && !clientExcess) continue;
    if (!rule.evict) throw new SessionDenied(next.user_id, rule.message);
    // Satisfy the client quota first. Each discarded sign-in also frees a realm slot.
    for (const group of client.slice(0, clientExcess)) removed.add(group);
    if (realmExcess > clientExcess)
      for (const group of remaining.filter((g) => !removed.has(g)).slice(0, realmExcess - clientExcess))
        removed.add(group);
  }
  return removed;
}
