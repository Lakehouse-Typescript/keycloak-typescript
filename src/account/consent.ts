import { removeSessions } from '../sessions/backchannel-logout.js';
import { liveSessions } from '../sessions/session-admin.js';
import { randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { DB } from '../database.js';
import { userEvent } from '../observability/events.js';
import { fail, found, now, object, params, string } from '../http.js';
import { selectLocale, translations } from '../browser/localization.js';
import type { Client, Directory, User } from '../model.js';
import type { Parameter } from '../claims/parameterized-scopes.js';
import { effective, type ClientScope } from '../claims/scopes.js';

interface RecordOfConsent {
  id: string;
  client_id: string;
  created: number;
  updated: number;
  scopes: string[];
}
const builtin: Record<string, string> = {
  offlineAccessScopeConsentText: 'Offline Access',
  profileScopeConsentText: 'User profile',
  emailScopeConsentText: 'Email address',
  phoneScopeConsentText: 'Phone number',
  addressScopeConsentText: 'Postal address',
  rolesScopeConsentText: 'User roles',
  organizationScopeConsentText: 'Organization',
  samlRoleListScopeConsentText: 'My Roles',
};
type Permission = Pick<ClientScope, 'id' | 'name' | 'description' | 'protocol' | 'attributes'>;
// One scope can have several approvals. Keep the backing foreign key and bind each approval to its value.
function entryKey(id: string, p: Parameter) {
  return JSON.stringify([id, p]);
}
function unpack(key: string): [string, Parameter?] {
  return key.startsWith('[') ? JSON.parse(key) : [key];
}
function grouped(keys: Iterable<string>) {
  const result = new Map<string, Parameter[]>();
  for (const key of keys) {
    const [id, parameter] = unpack(key);
    const list = result.get(id) ?? [];
    if (parameter) list.push(parameter);
    result.set(id, list);
  }
  return result;
}
function clientPermission(client: Client): Permission {
  return {
    id: client.id,
    name: client.clientId,
    protocol: client.protocol,
    ...(client.description ? { description: client.description } : {}),
    attributes: {
      ...client.attributes,
      'consent.screen.text': client.attributes['consent.screen.text'] || client.name || client.clientId,
    },
  };
}
function displayed(scope: Permission) {
  return (scope.attributes['display.on.consent.screen'] ?? 'true').toLowerCase() === 'true';
}
function describe(scope: Permission, messages: Record<string, string>, brief = true) {
  const name = scope.attributes['consent.screen.text'] || scope.name;
  const match = /^\$\{([^}]+)\}$/.exec(name);
  const displayText = match
    ? (messages[match[1]!] ?? (Object.hasOwn(builtin, match[1]!) ? builtin[match[1]!] : undefined) ?? name)
    : name;
  return {
    id: scope.id,
    name,
    displayText,
    displayTest: displayText,
    ...(brief ? {} : { protocol: scope.protocol, description: scope.description }),
  };
}
async function findRecords(db: DB, userId: string, clientId?: string) {
  const query = db('user_consents').where({ user_id: userId });
  if (clientId) query.where({ client_id: clientId });
  const rows = await query.orderBy('created');
  const groups = new Map<string, RecordOfConsent>();
  for (const row of rows)
    groups.set(row.id, { ...row, created: Number(row.created), updated: Number(row.updated), scopes: [] });
  if (groups.size) {
    const links = await db('consent_scopes').whereIn('consent_id', [...groups.keys()]);
    for (const link of links) {
      const keys = groups.get(link.consent_id)!.scopes;
      if (link.parameters) for (const p of JSON.parse(link.parameters)) keys.push(entryKey(link.scope_id, p));
      else keys.push(link.scope_id);
    }
  }
  return [...groups.values()];
}
async function lockUser(tx: DB, dir: Directory, userId: string) {
  found(
    await tx('entities').where({ id: userId, realm: dir.realm.id, kind: 'user' }).forUpdate().first(),
    'User',
  );
}
export async function saveConsent(
  dir: Directory,
  user: User,
  client: Client,
  ids: string[],
  replace = false,
) {
  return dir.db.transaction(async (tx) => {
    await lockUser(tx, dir, user.id);
    const [previous] = await findRecords(tx, user.id, client.id);
    const before = new Set(previous?.scopes);
    const next = new Set(replace ? ids : [...before, ...ids]);
    const id = previous?.id ?? randomUUID(),
      time = Date.now();
    const removed = [...before].filter((v) => !next.has(v)),
      added = [...next].filter((v) => !before.has(v));
    if (!previous)
      await tx('user_consents').insert({
        id,
        user_id: user.id,
        client_id: client.id,
        created: time,
        updated: time,
      });
    else if (removed.length || added.length)
      await tx('user_consents')
        .where({ id })
        .update({ updated: Math.max(time, previous.updated + 1) });
    if (removed.length || added.length) {
      const changed = new Set(grouped([...removed, ...added]).keys());
      await tx('consent_scopes')
        .where({ consent_id: id })
        .whereIn('scope_id', [...changed])
        .del();
      const rows = [...grouped(next)]
        .filter(([scopeId]) => changed.has(scopeId))
        .map(([scope_id, values]) => ({
          consent_id: id,
          scope_id,
          parameters: values.length ? JSON.stringify(values) : null,
        }));
      if (rows.length) await tx('consent_scopes').insert(rows);
    }
    return { created: !previous, record: (await findRecords(tx, user.id, client.id))[0]! };
  });
}
async function endApplication(db: DB, dir: Directory, userId: string, clientId: string) {
  await db('devices').where({ user_id: userId, client_id: clientId, state: 'approved' }).del();
  await db('exchanges')
    .where({ client_id: clientId })
    .whereIn('session_id', db('sessions').select('id').where({ user_id: userId }))
    .del();
  await removeSessions(db, db('sessions').where({ user_id: userId, client_id: clientId }), dir);
}
export async function revokeConsent(dir: Directory, user: User, client: Client) {
  return dir.db.transaction(async (tx) => {
    await lockUser(tx, dir, user.id);
    const removed = await tx('user_consents').where({ user_id: user.id, client_id: client.id }).del();
    if (removed) {
      await endApplication(tx, dir, user.id, client.id);
      return true;
    }
    return !!(await tx('sessions')
      .where({ user_id: user.id, client_id: client.id })
      .whereNotNull('offline_scope_id')
      .del());
  });
}
export async function missingConsent(
  dir: Directory,
  user: User,
  client: Client,
  active: ClientScope[],
  force = false,
) {
  const displayedScopes: Permission[] = active
    .filter(displayed)
    .flatMap((s) => (s.parameters ? s.parameters.map((p) => ({ ...s, id: entryKey(s.id, p) })) : [s]));
  if (client.attributes['display.on.consent.screen'] === 'true')
    displayedScopes.push(clientPermission(client));
  const granted = force ? undefined : (await findRecords(dir.db, user.id, client.id))[0];
  return displayedScopes.filter((scope) => !granted?.scopes.includes(scope.id));
}
export async function consentRequest(
  dir: Directory,
  user: User,
  client: Client,
  flow: { scope: string; organizationId?: string; locale?: string; forceConsent?: boolean },
  force = flow.forceConsent ?? false,
) {
  const scope = client.protocol === 'saml' ? client.defaultClientScopes.join(' ') : flow.scope;
  const { active } = await effective(dir, client, scope, user, flow.organizationId ?? null);
  const missing = await missingConsent(dir, user, client, active, force);
  if (!missing.length) return [];
  const messages = await translations(dir.db, dir.realm, flow.locale ?? selectLocale(dir.realm), true);
  return missing
    .map((s) => {
      const [, parameter] = unpack(s.id);
      const label = describe(s, messages).displayText;
      const text = parameter
        ? label.includes('{0}')
          ? label.replaceAll('{0}', () => parameter.value)
          : label + ': ' + parameter.value
        : label;
      return { id: s.id, name: s.name, text };
    })
    .sort((a, b) => a.id.localeCompare(b.id));
}
export type Approval = Awaited<ReturnType<typeof consentRequest>>;
export async function adminConsents(dir: Directory, user: User) {
  const records = await findRecords(dir.db, user.id);
  const offline = new Set<string>(await liveSessions(dir, { user_id: user.id }, true).pluck('client_id'));
  const grants = new Map(records.map((record) => [record.client_id, record]));
  const clients = new Set([...grants.keys(), ...offline]);
  if (!clients.size) return [];
  const ids = new Set([...clients, ...records.flatMap((record) => [...grouped(record.scopes).keys()])]);
  const rows = await dir
    .db('entities')
    .where({ realm: dir.realm.id })
    .whereIn('id', [...ids])
    .select('id', 'name');
  const names = new Map(rows.map((row) => [row.id, row.name]));
  return [...clients]
    .filter((id) => names.has(id))
    .map((id) => {
      const record = grants.get(id);
      return {
        clientId: names.get(id),
        createdDate: record?.created,
        lastUpdatedDate: record?.updated,
        grantedClientScopes: (record?.scopes ?? [])
          .map((key) => {
            const [scope, p] = unpack(key);
            const name = names.get(scope);
            return p && name ? name + ':' + p.value : name;
          })
          .filter(Boolean)
          .sort(),
        additionalGrants: offline.has(id) ? [{ client: id, key: 'Offline Token' }] : [],
      };
    });
}
function representation(
  client: Client,
  record: RecordOfConsent,
  scopes: ClientScope[],
  messages: Record<string, string>,
  brief = true,
) {
  const granted = grouped(record.scopes);
  const grantedScopes = [...scopes, clientPermission(client)].flatMap((s) => {
    const values = granted.get(s.id);
    if (!values) return [];
    const item = describe(s, messages, brief);
    if (!values.length) return [item];
    return values.map((p) => {
      const displayText = item.displayText.replaceAll('{0}', () => p.value);
      return { ...item, displayText, displayTest: displayText };
    });
  });
  return { createdDate: record.created, lastUpdatedDate: record.updated, grantedScopes };
}
export function effectiveUrl(client: Client) {
  if (!client.baseUrl) return;
  try {
    const url = new URL(client.baseUrl, client.rootUrl || undefined);
    if (['https:', 'http:'].includes(url.protocol)) return url.href;
  } catch {}
}
export async function applications(
  dir: Directory,
  user: User,
  req: FastifyRequest,
  reply: FastifyReply,
  path: string,
  roles: Set<string>,
) {
  const can = (...names: string[]) => {
    if (!roles.has('manage-account') && !names.some((name) => roles.has(name)))
      fail(403, 'Account access required', 'insufficient_scope');
  };
  const get = req.method === 'GET',
    q = params(req.query);
  const locale = selectLocale(
    dir.realm,
    user.attributes.locale?.[0],
    req.headers['accept-language'],
    req.cookies.KEYCLOAK_LOCALE,
  );
  const labels = () => translations(dir.db, dir.realm, locale, true, 'account');
  if (path === 'applications' && get) {
    can('view-applications');
    const live = new Set(
      await liveSessions(dir, { user_id: user.id }, false)
        .where('client_expires', '>', now())
        .pluck('client_id'),
    );
    const offline = new Set(await liveSessions(dir, { user_id: user.id }, true).pluck('client_id'));
    const records = new Map((await findRecords(dir.db, user.id)).map((r) => [r.client_id, r]));
    const scopes = await dir.list('scope'),
      messages = await labels();
    return (await dir.list('client'))
      .filter(
        (c) =>
          !c.bearerOnly &&
          (live.has(c.id) || offline.has(c.id) || records.has(c.id) || c.alwaysDisplayInConsole) &&
          (!q.name || c.name?.toLowerCase().includes(q.name.toLowerCase())),
      )
      .map((c) => {
        const record = records.get(c.id);
        return {
          clientId: c.clientId,
          clientName: c.name,
          description: c.description,
          rootUrl: c.rootUrl,
          baseUrl: c.baseUrl,
          effectiveUrl: effectiveUrl(c),
          userConsentRequired: !!c.consentRequired,
          inUse: live.has(c.id),
          offlineAccess: offline.has(c.id),
          ...(record
            ? {
                consent: representation(c, record, scopes, messages),
                logoUri: c.attributes.logoUri,
                policyUri: c.attributes.policyUri,
                tosUri: c.attributes.tosUri,
              }
            : {}),
        };
      });
  }
  const match = /^applications\/(.+)\/(consent|sessions)$/.exec(path);
  if (!match) fail(404, 'Unknown application endpoint');
  const sessions = match[2] === 'sessions';
  if (sessions) can();
  else if (get) can('view-consent', 'manage-consent');
  else can('manage-consent');
  const client = await dir.byName('client', match[1]!);
  if (sessions && req.method === 'DELETE') {
    if (client) {
      const ended = await dir.db.transaction(async (tx) => {
        await lockUser(tx, dir, user.id);
        const ids = await tx('sessions').where({ user_id: user.id, client_id: client.id }).pluck('id');
        await endApplication(tx, dir, user.id, client.id);
        return ids;
      });
      for (const sessionId of ended)
        await userEvent(dir, req.ip, 'LOGOUT', {
          userId: user.id,
          clientId: client.clientId,
          sessionId,
          details: { revoked_client: client.clientId },
        });
    }
    return reply.code(204).send();
  }
  if (!client || sessions) fail(404, 'Application not found');
  const event = { clientId: client.clientId, userId: user.id };
  if (req.method === 'DELETE') {
    await revokeConsent(dir, user, client);
    await userEvent(dir, req.ip, 'REVOKE_GRANT', { ...event, details: { revoked_client: client.clientId } });
    return reply.code(204).send();
  }
  const scopes = await dir.list('scope');
  if (get) {
    const [record] = await findRecords(dir.db, user.id, client.id);
    if (!record) return reply.code(204).send();
    return representation(client, record, scopes, await labels(), q.briefRepresentation !== 'false');
  }
  if (req.method === 'POST' || req.method === 'PUT') {
    const { grantedScopes } = object(req.body);
    if (!Array.isArray(grantedScopes)) fail(400, 'Expected granted scopes');
    const available = new Map<string, Permission>(scopes.map((s) => [s.id, s]));
    if (client.consentRequired) available.set(client.id, clientPermission(client));
    const requested = grantedScopes.map((raw) => {
      const scope = available.get(string(object(raw).id, 'scope id'));
      if (!scope || scope.attributes['is.parameterized.scope'] === 'true') fail(400, 'Invalid consent scope');
      return scope;
    });
    const { record, created } = await saveConsent(
      dir,
      user,
      client,
      requested.map((s) => s.id),
      true,
    );
    await userEvent(dir, req.ip, created ? 'GRANT_CONSENT' : 'UPDATE_CONSENT', {
      ...event,
      details: { granted_client: client.clientId, scope: requested.map((s) => s.name).join(' ') },
    });
    return representation(client, record, scopes, await labels());
  }
  fail(405, 'Unsupported application operation');
}
