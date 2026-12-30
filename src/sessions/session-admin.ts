import { removeSessions } from './backchannel-logout.js';
import { groupSignIns } from './session-count.js';
import { Directory } from '../model.js';
import type { Session } from '../oidc/tokens.js';
import { userEvent } from '../observability/events.js';
import { now, pagination } from '../http.js';

export function liveSessions(dir: Directory, filter: Record<string, string>, offline: boolean) {
  const query = dir
    .db('sessions')
    .where({ realm: dir.realm.id, transient_grant: false, ...filter })
    .where('expires', '>', now());
  return offline ? query.whereNotNull('offline_scope_id') : query.whereNull('offline_scope_id');
}
export async function sessionCount(dir: Directory, client_id: string, offline: boolean) {
  const row = await liveSessions(dir, { client_id }, offline)
    .select(dir.db.raw('count(distinct coalesce(sign_in,id)) as total'))
    .first();
  return { count: Number(row?.total ?? 0) };
}
export async function sessions(
  dir: Directory,
  filter: Record<string, string>,
  offline = false,
  q?: Record<string, string>,
) {
  const key = dir.db.raw('coalesce(sign_in,id)');
  const selected = liveSessions(dir, filter, offline)
    .select(dir.db.raw('coalesce(sign_in,id) as selected_id'))
    .groupBy(key)
    .orderByRaw('min(started) desc, selected_id asc');
  if (q) {
    const { start, limit } = pagination(q, 100);
    selected.offset(start).limit(limit);
  }
  // A derived table keeps pagination on whole sign-ins, including on MySQL.
  const rows = await liveSessions(dir, filter.user_id ? { user_id: filter.user_id } : {}, offline)
    .whereRaw('coalesce(sign_in,id) in (select selected_id from (?) as selected)', [selected])
    .select(
      'id',
      'user_id',
      'client_id',
      'started',
      'last_access',
      'ip_address',
      'sso',
      'sign_in',
      'client_expires',
      'remember_me',
    );
  if (!rows.length) return [];
  const ids = new Set<string>(rows.flatMap((r) => [r.client_id, r.user_id]));
  const names = new Map(
    (
      await dir
        .db('entities')
        .where({ realm: dir.realm.id })
        .whereIn('id', [...ids])
        .select('id', 'name')
    ).map((row) => [row.id, row.name]),
  );
  return [...groupSignIns(rows).values()]
    .sort((a, b) => b.started - a.started || a.id.localeCompare(b.id))
    .map(({ id, members, started, last }) => {
      const row = members[0]!;
      return {
        id,
        username: names.get(row.user_id),
        userId: row.user_id,
        ipAddress: row.ip_address ?? undefined,
        start: started * 1000,
        lastAccess: last * 1000,
        clients: Object.fromEntries(
          members
            .filter((m) => offline || m.client_expires > now())
            .map((m) => [m.client_id, names.get(m.client_id)]),
        ),
        rememberMe: !!row.remember_me,
        transientUser: false,
      };
    });
}
export async function removeSignIn(dir: Directory, id: string, offline: boolean, userId?: string) {
  const remove = async (db: typeof dir.db) => {
    const identity = { realm: dir.realm.id, ...(userId ? { user_id: userId } : {}) };
    const base = db('sessions').where(identity);
    if (offline) base.whereNotNull('offline_scope_id');
    else base.whereNull('offline_scope_id');
    const member = await base.clone().where({ id }).first('sign_in');
    const group = member?.sign_in ?? id;
    const selection = base.where((q) => q.where({ id: group }).orWhere({ sign_in: group }));
    const count = await removeSessions(db, selection, dir, { notifyProvider: true });
    // Keycloak drops the associated online session silently after notifying the offline clients.
    if (offline && count)
      await db('sessions')
        .where(identity)
        .whereNull('offline_scope_id')
        .where((q) => q.where({ id: group }).orWhere({ sign_in: group }))
        .del();
    return count;
  };
  return dir.db.isTransaction ? remove(dir.db) : dir.db.transaction(remove);
}
export async function logoutAccountSessions(
  dir: Directory,
  session: Session,
  ip: string,
  id: string | undefined,
  includeCurrent: boolean,
) {
  const userId = session.user_id,
    current = session.sign_in ?? session.id;
  await dir.db.transaction(async (tx) => {
    const identity = { realm: dir.realm.id, user_id: userId };
    const selected = tx('sessions').where(identity).where('expires', '>', now());
    if (id) selected.whereRaw('coalesce(sign_in,id) = ?', [id]);
    else if (!includeCurrent)
      selected.where((q) => {
        q.whereRaw('coalesce(sign_in,id) <> ?', [current]);
        if (session.offline_scope_id) q.orWhereNull('offline_scope_id');
        else q.orWhereNotNull('offline_scope_id');
      });
    const closed = new Set<string>();
    await removeSessions(tx, selected, dir, { notifyProvider: true, visitSession: (sid) => closed.add(sid) });
    // An offline session with the same public ID is a separate session in the account API.
    // Its explicit removal also ends the corresponding online sign-in.
    if (!id && !includeCurrent && !session.offline_scope_id && closed.has(current))
      await tx('sessions')
        .where(identity)
        .whereNull('offline_scope_id')
        .whereRaw('coalesce(sign_in,id) = ?', [current])
        .del();
    const audit = new Directory(tx, dir.realm);
    for (const sessionId of closed) await userEvent(audit, ip, 'LOGOUT', { userId, sessionId });
  });
}
export async function clientSessionStats(dir: Directory) {
  const rows = await dir
    .db('sessions as s')
    .join('entities as c', 's.client_id', 'c.id')
    .where({
      's.realm': dir.realm.id,
      's.transient_grant': false,
      'c.realm': dir.realm.id,
      'c.kind': 'client',
    })
    .where('s.expires', '>', now())
    .groupBy('c.id', 'c.name')
    .select(
      'c.id',
      'c.name',
      dir.db.raw(
        'count(distinct case when s.offline_scope_id is null then coalesce(s.sign_in,s.id) end) as online, count(distinct case when s.offline_scope_id is not null then coalesce(s.sign_in,s.id) end) as offline',
      ),
    );
  return rows.map((row) => ({
    id: row.id,
    clientId: row.name,
    active: String(row.online),
    offline: String(row.offline),
  }));
}
