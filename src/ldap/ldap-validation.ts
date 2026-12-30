import { setTimeout as delay } from 'node:timers/promises';
import { OrFilter, type Entry } from 'ldapts';
import { connection, accountEnabled, directoryId, idFilter, mappedValues, search } from './ldap-client.js';
import {
  attributeMapper,
  accountControl,
  idAttribute,
  directoryProfile,
  fixedAttributes,
  providers,
  value,
  type Provider,
} from './ldap-config.js';
import { validMailbox } from '../mail/mail.js';
import { digest, fail, string } from '../http.js';
import type { DB } from '../database.js';
import { Directory, type User } from '../model.js';

export class ConcurrentDirectoryImport extends Error {}

// Retry the enclosing read because SQLite snapshots and paging offsets outlive nested savepoints.
export async function retryDirectoryRead<T>(read: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await read();
    } catch (error) {
      const busy =
        error instanceof Error &&
        'code' in error &&
        (error.code === 'SQLITE_BUSY' || error.code === 'SQLITE_BUSY_SNAPSHOT');
      if (!busy && !(error instanceof ConcurrentDirectoryImport)) throw error;
      if (attempt >= 3) fail(503, 'Directory lookup is busy');
      await delay(10 * 2 ** attempt);
    }
  }
}

type Projection = {
  provider: string;
  uuid: string;
  dn: string;
  trustEmail: boolean;
  control?: boolean;
  fixed: Map<string, string>;
  profile: ReturnType<typeof directoryProfile>;
  fields: Map<string, string[]>;
};
type Status = Projection | 'missing' | 'disabled';
type Linked = { user: User; uuid: string };
const validated = new WeakMap<Directory, Map<string, Projection>>();

// The session lock protects the stored account. Recheck its link and current policy against
// the directory identity already validated for this request, without another network round trip.
export async function enabledAtAdmission(tx: DB, dir: Directory, stored: User) {
  const current = validated.get(dir)?.get(stored.id);
  if (!stored.federationLink) return !current && stored.enabled;
  if (
    !current ||
    current.provider !== stored.federationLink ||
    current.uuid !== stored.attributes.LDAP_ID?.[0]
  )
    return false;
  const row = await tx('ldap_providers').where({ realm: dir.realm.id, id: current.provider }).first('data');
  if (!row) return false;
  const p: Provider = JSON.parse(row.data);
  if (value(p, 'enabled', 'true') !== 'true') return false;
  const override = fixedAttributes(p).get('enabled');
  if (override !== undefined) return override.toLowerCase() === 'true';
  return accountControl(p, true) ? current.control === true : stored.enabled;
}

// Java's attribute stream can change before the next import updates the profile's attribute map.
const projections = new WeakMap<object, Projection>();
// Merge the validated directory fields into the latest locked copy of the user's local data.
export async function profileAtAdmission(tx: DB, dir: Directory, stored: User) {
  if (!(await enabledAtAdmission(tx, dir, stored))) return;
  const current = validated.get(dir)?.get(stored.id);
  return current ? project(stored, current) : stored;
}
export function directoryFields(user?: object) {
  return user ? projections.get(user)?.profile : undefined;
}
export function attributeOverride(user: User, key: string) {
  return projections.get(user)?.fixed.get(key);
}

function project(user: User, current: Projection): User {
  const result: User = { ...user, attributes: { ...user.attributes, LDAP_ENTRY_DN: [current.dn] } };
  for (const [key, items] of current.fields) {
    const first = key === 'email' ? items[0]?.toLowerCase() : items[0];
    if (key === 'username') {
      const name = string(first, 'LDAP username').toLowerCase();
      if (/[\p{Cc}]/u.test(name) || name.startsWith('service-account-'))
        fail(400, 'Invalid directory username');
      result.username = name;
    } else if (key === 'email' || key === 'firstName' || key === 'lastName') {
      if (first) result[key] = first;
      else delete result[key];
      if (key === 'email' && first !== user.email) {
        if (first && !validMailbox(first)) fail(400, 'Invalid directory email');
        result.emailVerified = !!first && current.trustEmail;
      }
    } else if (items.length) result.attributes[key] = [...items];
    else delete result.attributes[key];
  }
  if (current.control !== undefined) result.enabled = current.control;
  projections.set(result, current);
  if (current.fixed.size) {
    for (const key of ['enabled', 'emailVerified'] as const) {
      const override = current.fixed.get(key);
      if (override !== undefined) result[key] = override.toLowerCase() === 'true';
    }
  }
  return result;
}

// A complete, successful lookup by the original ID is the only evidence of absence.
async function check(dir: Directory, p: Provider, candidates: Linked[]) {
  const state = new Map<string, Status>();
  if (value(p, 'enabled', 'true') !== 'true') {
    for (const { user } of candidates) state.set(user.id, 'disabled');
    return state;
  }
  const attr = idAttribute(p);
  const control = accountControl(p, true);
  const fixed = fixedAttributes(p);
  const profile = directoryProfile(p);
  const live = p.mappers.filter(
    (m) => m.providerId === attributeMapper && value(m, 'always.read.value.from.ldap') === 'true',
  );
  const attributes = [
    ...new Set([
      attr,
      ...(control ? ['userAccountControl'] : []),
      ...live.map((m) => value(m, 'ldap.attribute')),
    ]),
  ];
  try {
    await connection(dir, p, async (client) => {
      const limit = Math.min(64, Number(value(p, 'batchSizeForSync', '1000')));
      for (let offset = 0; offset < candidates.length; offset += limit) {
        const part = candidates.slice(offset, offset + limit);
        const expected = new Set(part.map((item) => item.uuid));
        const filters = [...expected].map((uuid) => idFilter(p, uuid));
        // Keep sizeLimit unset so LDAP size-limit errors propagate instead of looking like a complete result.
        const result = await client.search(value(p, 'usersDn'), {
          ...search(p, filters.length === 1 ? filters[0] : new OrFilter({ filters })),
          attributes,
        });
        const seen = new Map<string, Entry>();
        if (
          result.searchReferences.length ||
          result.searchEntries.some((entry) => {
            const id = directoryId(p, entry);
            if (!expected.has(id) || seen.has(id)) return true;
            seen.set(id, entry);
            return false;
          })
        )
          continue;
        for (const { user, uuid } of part) {
          const entry = seen.get(uuid);
          if (!entry) {
            state.set(user.id, 'missing');
            continue;
          }
          const fields = new Map<string, string[]>();
          for (const mapper of live)
            fields.set(value(mapper, 'user.model.attribute'), mappedValues(p, entry, mapper));
          state.set(user.id, {
            provider: p.id,
            uuid,
            dn: entry.dn,
            fixed,
            profile,
            fields,
            ...(control ? { control: accountEnabled(entry) } : {}),
            trustEmail: value(p, 'trustEmail') === 'true',
          });
        }
      }
    });
  } catch {
    // A partial response cannot authorize cleanup, including earlier misses in this batch.
    state.clear();
  }
  return state;
}

// A move changes directory metadata immediately. Merge into the locked row so local edits survive.
async function recordMove(dir: Directory, user: User, current: Projection) {
  const previous = user.attributes.LDAP_ENTRY_DN?.[0];
  if (current.dn === previous) return;
  await dir.db.transaction(async (tx) => {
    const key = { realm: dir.realm.id, kind: 'user', id: user.id };
    const row = await tx('entities').where(key).forUpdate().first('data');
    if (!row) return;
    const stored: User = JSON.parse(row.data);
    if (
      stored.federationLink !== current.provider ||
      stored.attributes.LDAP_ID?.[0] !== current.uuid ||
      stored.attributes.LDAP_ENTRY_DN?.[0] !== previous
    )
      return;
    stored.attributes.LDAP_ENTRY_DN = [current.dn];
    await tx('entities')
      .where(key)
      .update({ data: JSON.stringify(stored) });
  });
}

async function removeMissing(dir: Directory, p: Provider, missing: Linked[]) {
  if (!missing.length || value(p, 'removeInvalidUsersEnabled', 'true') !== 'true') return new Set<string>();
  const clean = () =>
    dir.db.transaction(async (tx) => {
      const removed = new Set<string>();
      const stale: string[] = [];
      const current = await tx('ldap_providers')
        .where({ realm: dir.realm.id, id: p.id })
        .forUpdate()
        .first('data');
      if (current?.data !== JSON.stringify(p)) return removed;
      const scoped = new Directory(tx, dir.realm, dir.logoutBatch, dir.sectorOrigins, dir.updater, dir.ldap);
      // Recheck misses under the provider lock before removing any sessions or account state.
      const confirmed = await check(scoped, p, missing);
      for (const { user, uuid } of missing) {
        if (confirmed.get(user.id) !== 'missing') continue;
        const row = await scoped.table('user').where({ id: user.id }).forUpdate().first('data');
        if (!row) {
          // A competing server already removed this entry after the page was read.
          removed.add(user.id);
          continue;
        }
        const stored: User = JSON.parse(row.data);
        if (
          stored.federationLink !== p.id ||
          stored.attributes.LDAP_ID?.[0] !== uuid ||
          stored.serviceAccountClientId
        )
          continue;
        const link = await tx('ldap_links')
          .where({ user_id: user.id, provider: p.id, external_id: digest(uuid) })
          .forUpdate()
          .first();
        if (!link) continue;
        await scoped.logout(user.id);
        stale.push(user.id);
        removed.add(user.id);
      }
      await scoped.deleteUsers(stale);
      return removed;
    });
  return dir.db.isTransaction ? clean() : retryDirectoryRead(clean);
}

export async function validateImports(dir: Directory, users: User[]) {
  if (!users.some((user) => user.federationLink)) return users;
  const cache = validated.get(dir) ?? new Map<string, Projection>();
  validated.set(dir, cache);
  const pending = new Map<string, User>();
  for (const user of users) {
    const prior = cache.get(user.id);
    if (
      user.federationLink &&
      (prior?.provider !== user.federationLink || prior.uuid !== user.attributes.LDAP_ID?.[0])
    ) {
      cache.delete(user.id);
      pending.set(user.id, user);
    }
  }
  const configs = pending.size ? await providers(dir) : [];
  const deleted = new Set<string>();
  const ids = [...pending.keys()];
  for (let offset = 0; offset < ids.length; offset += 300) {
    const links = await dir
      .db('ldap_links')
      .whereIn('user_id', ids.slice(offset, offset + 300))
      .select('user_id', 'provider', 'external_id');
    for (const p of configs) {
      const candidates: Linked[] = [];
      for (const link of links) {
        const user = pending.get(link.user_id);
        const uuid = user?.attributes.LDAP_ID?.[0];
        if (
          user &&
          uuid &&
          link.provider === p.id &&
          user.federationLink === p.id &&
          link.external_id === digest(uuid)
        )
          candidates.push({ user, uuid });
      }
      if (!candidates.length) continue;
      const state = await check(dir, p, candidates);
      const missing: Linked[] = [];
      for (const candidate of candidates) {
        const { user } = candidate;
        const status = state.get(user.id);
        if (typeof status === 'object') {
          await recordMove(dir, user, status);
          cache.set(user.id, status);
        }
        if (status === 'missing') missing.push(candidate);
      }
      for (const id of await removeMissing(dir, p, missing)) deleted.add(id);
    }
  }
  return users.flatMap((user) => {
    if (!user.federationLink) return [user];
    const current = cache.get(user.id);
    if (current) return [project(user, current)];
    if (deleted.has(user.id)) return [];
    return [{ ...user, enabled: false }];
  });
}

export async function validatedUser(dir: Directory, user: User) {
  if (!user.federationLink) return user;
  return (await validateImports(dir, [user]))[0];
}
