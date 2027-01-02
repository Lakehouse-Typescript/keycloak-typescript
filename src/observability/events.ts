import { requestMetrics } from './metrics.js';
import { signal } from '../workflows/state.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { randomUUID } from 'node:crypto';
import { noContent } from '../admin/admin-helpers.js';
import { fail, object } from '../http.js';
import type { Data, Directory, Realm } from '../model.js';
import type { DB } from '../database.js';
import { eventSettings } from './event-settings.js';
export { type EventSettings, eventSettings } from './event-settings.js';

export interface Actor {
  realmId: string;
  userId: string;
  clientId: string;
  ipAddress: string;
}
interface UserEvent {
  clientId?: string | undefined;
  userId?: string | undefined;
  sessionId?: string | undefined;
  error?: string | undefined;
  details?: Record<string, string>;
}
async function append(
  db: DB,
  realm: Realm,
  admin: boolean,
  type: string,
  actor: Partial<Actor>,
  fields: Data,
) {
  const time = Date.now();
  await db('event_log').insert({
    realm: realm.id,
    admin,
    event_type: type,
    occurred: time,
    actor_realm: actor.realmId ?? null,
    client_id: actor.clientId ?? null,
    user_id: actor.userId ?? null,
    ip: actor.ipAddress ?? null,
    resource_type: fields.resourceType ?? null,
    resource_path: fields.resourcePath ?? null,
    data: JSON.stringify({ id: randomUUID(), realmId: realm.id, time, ...fields }),
  });
}
export async function userEvent(dir: Directory, ipAddress: string, type: string, event: UserEvent) {
  const { realm, db } = dir;
  if (type === 'LOGIN' && event.userId) await signal(dir, 'user-authenticated', event.userId, event.clientId);
  if (type === 'CLIENT_LOGIN' && event.clientId) {
    const client = await dir.byName('client', event.clientId);
    if (client) await signal(dir, 'client-authenticated', client.id);
  }
  if (type === 'REMOVE_FEDERATED_IDENTITY' && event.userId)
    await signal(dir, 'user-federated-identity-removed', event.userId, event.details?.identity_provider);
  const metrics = requestMetrics();
  if (metrics?.enabled(type)) {
    const count = () => metrics.record(realm.realm, type, event);
    if (!event.error && 'executionPromise' in db) void db.executionPromise.then(count, () => {});
    else count();
  }
  if (!realm.eventsEnabled || (realm.enabledEventTypes.length && !realm.enabledEventTypes.includes(type)))
    return;
  const actor: Partial<Actor> = { ipAddress };
  if (event.clientId) actor.clientId = event.clientId;
  if (event.userId) actor.userId = event.userId;
  await append(db, realm, false, type, actor, { type, ipAddress, ...event });
}
const resources = new Map(
  Object.entries({
    workflows: 'WORKFLOW',
    users: 'USER',
    groups: 'GROUP',
    clients: 'CLIENT',
    'clients-initial-access': 'CLIENT_INITIAL_ACCESS_MODEL',
    components: 'COMPONENT',
    roles: 'REALM_ROLE',
    'roles-by-id': 'REALM_ROLE',
    'client-scopes': 'CLIENT_SCOPE',
    'client-templates': 'CLIENT_SCOPE',
    organizations: 'ORGANIZATION',
    sessions: 'USER_SESSION',
  }),
);
function resourceType(parts: string[]) {
  if (parts[0] === 'users' && parts[1] === 'profile') return 'USER_PROFILE';
  if (parts[0] === 'users' && parts[2] === 'federated-identity') return 'FEDERATED_IDENTITY';
  if (parts[0] === 'identity-provider')
    return parts[3] === 'mappers' ? 'IDENTITY_PROVIDER_MAPPER' : 'IDENTITY_PROVIDER';
  if (parts.includes('role-mappings'))
    return parts.includes('clients') ? 'CLIENT_ROLE_MAPPING' : 'REALM_ROLE_MAPPING';
  if (parts[0] === 'organizations' && parts.includes('groups')) return 'ORGANIZATION_GROUP';
  if (parts[0] === 'organizations' && parts.includes('invitations')) return 'ORGANIZATION_MEMBERSHIP';
  if (parts[0] === 'organizations' && parts.includes('members')) return 'ORGANIZATION_MEMBERSHIP';
  if (parts[0] === 'clients' && parts[2] === 'roles') return 'CLIENT_ROLE';
  if (parts[0] === 'users' && parts[2] === 'groups') return 'GROUP_MEMBERSHIP';
  if (parts.includes('protocol-mappers')) return 'PROTOCOL_MAPPER';
  return resources.get(parts[0] ?? '') ?? 'REALM';
}
const publicFields = new Set([
  'username',
  'firstName',
  'lastName',
  'email',
  'emailVerified',
  'enabled',
  'name',
  'alias',
  'clientId',
  'protocol',
  'publicClient',
  'directAccessGrantsEnabled',
  'serviceAccountsEnabled',
  'realm',
  'displayName',
  'eventsEnabled',
  'adminEventsEnabled',
  'adminEventsDetailsEnabled',
  'eventsExpiration',
]);
function representation(body: unknown) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return;
  const safe = Object.entries(body).filter(
    ([k, v]) => publicFields.has(k) && ['string', 'boolean', 'number'].includes(typeof v),
  );
  return safe.length ? JSON.stringify(Object.fromEntries(safe)) : undefined;
}
export interface AdminChange {
  details?: { previous_enabled: string; updated_enabled: string };
  clearedFailure?: boolean;
}
export async function adminEvent(
  db: DB,
  realm: Realm,
  authDetails: Actor,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  change: AdminChange = {},
) {
  if (!realm.adminEventsEnabled || req.method === 'GET' || reply.statusCode >= 400) return;
  if (parts.length === 1 && ['admin-events', 'events'].includes(parts[0]!)) return;
  const location = reply.getHeader('location');
  const created = reply.statusCode === 201 && typeof location === 'string';
  const path = created ? new URL(location).pathname.split('/').slice(4).map(decodeURIComponent) : parts;
  const operationType =
    parts[0] === 'users' && parts[2] === 'consents'
      ? 'ACTION'
      : req.method === 'DELETE'
        ? 'DELETE'
        : created ||
            (parts[0] === 'users' && parts[2] === 'vc' && req.method === 'POST') ||
            parts.includes('role-mappings') ||
            (parts[2] === 'federated-identity' && req.method === 'POST')
          ? 'CREATE'
          : req.method === 'POST' || parts.includes('reset-password') || parts[2]?.endsWith('-email')
            ? 'ACTION'
            : 'UPDATE';
  if (change.clearedFailure)
    await append(db, realm, true, 'DELETE', authDetails, {
      authDetails,
      operationType: 'DELETE',
      resourceType: 'USER_LOGIN_FAILURE',
      resourcePath: path.join('/'),
    });
  await append(db, realm, true, operationType, authDetails, {
    details: change.details,
    authDetails,
    operationType,
    resourceType: resourceType(parts),
    resourcePath: path.join('/'),
    representation: realm.adminEventsDetailsEnabled ? representation(req.body) : undefined,
  });
}
function date(value: string, end: boolean) {
  if (/^\d+$/.test(value) && Number.isSafeInteger(Number(value))) return Number(value);
  if (/^\d{4}-\d\d-\d\d$/.test(value)) {
    const ms = Date.parse(value + 'T00:00:00Z');
    if (Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === value)
      return ms + (end ? 86399999 : 0);
  }
  fail(400, 'Invalid date filter');
}
function limit(value: string | undefined, fallback: number) {
  const n = Number(value ?? fallback);
  if (!Number.isSafeInteger(n) || n < 0 || n > 2147483647) fail(400, 'Invalid pagination');
  return n;
}
export async function eventRoutes(dir: Directory, req: FastifyRequest, reply: FastifyReply, parts: string[]) {
  const { db, realm } = dir;
  const admin = parts[0] === 'admin-events';
  if (!admin && parts.length === 2 && parts[1] === 'config') {
    if (req.method === 'GET') return eventSettings({}, realm);
    if (req.method === 'PUT') {
      const row = await db('realms').where({ id: realm.id }).forUpdate().first();
      const current = JSON.parse(row.settings);
      const config = eventSettings(object(req.body), current);
      delete current.eventsExpiration;
      await db('realms')
        .where({ id: realm.id })
        .update({ settings: JSON.stringify({ ...current, ...config }) });
      return noContent(reply);
    }
  }
  if (parts.length !== 1) fail(404, 'Unknown events endpoint');
  const query = db('event_log').where({ realm: realm.id, admin });
  if (req.method === 'DELETE') {
    await query.delete();
    return noContent(reply);
  }
  if (req.method !== 'GET') fail(405, 'Method not allowed');
  const q = new URL(req.url, 'http://localhost').searchParams;
  const direction = q.get('direction') ?? 'desc';
  if (direction !== 'asc' && direction !== 'desc') fail(400, 'Invalid sort direction');
  const filters = admin
    ? { authClient: 'client_id', authRealm: 'actor_realm', authIpAddress: 'ip', authUser: 'user_id' }
    : { client: 'client_id', user: 'user_id', ipAddress: 'ip' };
  for (const [key, column] of Object.entries(filters)) if (q.has(key)) query.where(column, q.get(key)!);
  const eventTypes = q.getAll(admin ? 'operationTypes' : 'type');
  if (eventTypes.length) query.whereIn('event_type', eventTypes);
  if (admin && q.has('resourceTypes')) query.whereIn('resource_type', q.getAll('resourceTypes'));
  if (admin && q.has('resourcePath')) {
    const path = q.get('resourcePath')!.replace(/[!%_]/g, '!$&').replaceAll('*', '%');
    query.whereRaw("resource_path like ? escape '!'", [path]);
  }
  if (q.has('dateFrom')) query.where('occurred', '>=', date(q.get('dateFrom')!, false));
  if (q.has('dateTo')) query.where('occurred', '<=', date(q.get('dateTo')!, true));
  if (realm.eventsExpiration) query.where('occurred', '>=', Date.now() - realm.eventsExpiration * 1000);
  const rows = await query
    .orderBy('occurred', direction)
    .orderBy('sequence', direction)
    .offset(limit(q.get('first') ?? undefined, 0))
    .limit(limit(q.get('max') ?? undefined, 100))
    .select('data');
  return rows.map((row) => JSON.parse(row.data));
}
export async function purgeEvents(db: DB) {
  for (const row of await db('realms').select('id', 'settings')) {
    const { eventsExpiration } = JSON.parse(row.settings);
    if (eventsExpiration > 0)
      await db('event_log')
        .where({ realm: row.id })
        .where('occurred', '<', Date.now() - eventsExpiration * 1000)
        .del();
  }
}
