import { validateImports, ConcurrentDirectoryImport } from './ldap-validation.js';
import {
  connection,
  equal,
  accountEnabled,
  directoryId,
  idFilter,
  pages,
  search,
  values,
} from './ldap-client.js';
import { refreshGroups } from './ldap-groups.js';
import { refreshRoles } from './ldap-roles.js';
import { importMemberships } from './ldap-membership.js';
import { randomUUID } from 'node:crypto';
import { type Client, type Filter, OrFilter, GreaterThanEqualsFilter, type Entry } from 'ldapts';
import {
  attributeMapper,
  groupMapper,
  roleMapper,
  accountControl,
  binaryMapper,
  usernameAttribute,
  fixedAttributes,
  fixedAttributeMapper,
  fullNameMapper,
  provider,
  providers,
  schedule,
  unsynced,
  value,
  type Provider,
} from './ldap-config.js';
import { duplicate, type DB } from '../database.js';
import { digest, fail, HttpError, string } from '../http.js';
import { validMailbox } from '../mail/mail.js';
import { Directory, type User, type Data } from '../model.js';
function identity(p: Provider, entry: Entry) {
  const id = string(directoryId(p, entry), 'LDAP identifier', 512);
  const username = string(values(entry, usernameAttribute(p))[0], 'LDAP username').toLowerCase();
  if (/[\p{Cc}]/u.test(username) || username.startsWith('service-account-'))
    fail(400, 'Invalid directory username');
  const mapped: Record<string, string[]> = Object.create(null);
  // Import composite names first. A dedicated field mapper takes precedence.
  const fixed = fixedAttributes(p);
  for (const [key, item] of fixed) {
    if (key !== 'enabled' && key !== 'emailVerified') mapped[key] = [item];
  }
  for (const mapper of p.mappers) {
    if (mapper.providerId !== fullNameMapper) continue;
    const name = values(entry, value(mapper, 'ldap.full.name.attribute'))[0]?.trim();
    if (!name) continue;
    const lastSpace = name.lastIndexOf(' ');
    if (lastSpace >= 0) mapped.firstName = [name.slice(0, lastSpace)];
    mapped.lastName = [name.slice(lastSpace + 1)];
  }
  for (const mapper of p.mappers) {
    if (mapper.providerId !== attributeMapper || binaryMapper(mapper)) continue;
    const target = value(mapper, 'user.model.attribute');
    const data = values(entry, value(mapper, 'ldap.attribute'));
    mapped[target] = data;
  }
  const email = mapped.email?.[0]?.toLowerCase();
  if (email && !validMailbox(email)) fail(400, 'Invalid directory email');
  const attributes: Record<string, string[]> = { LDAP_ENTRY_DN: [entry.dn], LDAP_ID: [id] };
  for (const [key, list] of Object.entries(mapped))
    if (list.length && !['username', 'firstName', 'lastName', 'email'].includes(key)) attributes[key] = list;
  return {
    id,
    username,
    email,
    ...(mapped.firstName ? { firstName: mapped.firstName[0] } : {}),
    ...(mapped.lastName ? { lastName: mapped.lastName[0] } : {}),
    enabled:
      fixed.get('enabled')?.toLowerCase() ?? (accountControl(p) ? String(accountEnabled(entry)) : undefined),
    verified: fixed.get('emailVerified')?.toLowerCase(),
    attributes,
  };
}
type Identity = ReturnType<typeof identity>;
function mappedKeys(p: Provider) {
  return [
    'LDAP_ID',
    'LDAP_ENTRY_DN',
    ...p.mappers
      .filter((m) => m.providerId === attributeMapper || m.providerId === fixedAttributeMapper)
      .map((m) => value(m, 'user.model.attribute')),
  ];
}
// A form may echo the current LDAP values. Keep the synchronized snapshot on disk.
export async function forLocalStorage(dir: Directory, user: User): Promise<User> {
  const existing = await dir.get('user', user.id);
  const p = (await providers(dir)).find((item) => item.id === existing.federationLink);
  if (!p || user.federationLink !== existing.federationLink) fail(400, 'error-user-attribute-read-only');
  if (unsynced(p)) {
    // Local profile changes must never retarget a link or replace its directory metadata.
    const attributes = { ...user.attributes };
    const liveBinary = p.mappers.filter(binaryMapper).map((m) => value(m, 'user.model.attribute'));
    for (const key of ['LDAP_ID', 'LDAP_ENTRY_DN', 'createTimestamp', 'modifyTimestamp', ...liveBinary]) {
      if (existing.attributes[key]) attributes[key] = existing.attributes[key];
      else delete attributes[key];
    }
    return { ...user, attributes };
  }
  const fixed = fixedAttributes(p);
  if (fixed.size) {
    user = { ...user, attributes: { ...user.attributes } };
    for (const [key, item] of fixed) {
      if (key === 'enabled' || key === 'emailVerified') {
        if (user[key] === (item.toLowerCase() === 'true')) user[key] = existing[key];
      } else if (Object.hasOwn(existing.attributes, key)) user.attributes[key] = existing.attributes[key]!;
      else delete user.attributes[key];
    }
  }
  const properties = (['username', 'email', 'firstName', 'lastName'] as const).filter(
    (key) => user[key] !== existing[key],
  );
  const attributes = mappedKeys(p).filter(
    (key) => JSON.stringify(user.attributes[key]) !== JSON.stringify(existing.attributes[key]),
  );
  if (!properties.length && !attributes.length) return user;
  const [live] = await validateImports(dir, [existing]);
  if (
    !live ||
    properties.some((key) => user[key] !== live[key]) ||
    attributes.some((key) => JSON.stringify(user.attributes[key]) !== JSON.stringify(live.attributes[key]))
  )
    fail(400, 'error-user-attribute-read-only');
  const stored = { ...user, attributes: { ...user.attributes } };
  stored.username = existing.username;
  for (const key of properties) {
    if (key === 'username') continue;
    if (existing[key] === undefined) delete stored[key];
    else stored[key] = existing[key];
  }
  if (user.email !== existing.email) {
    stored.emailVerified = existing.emailVerified;
    if (existing.attributes['kc.email.pending'])
      stored.attributes['kc.email.pending'] = existing.attributes['kc.email.pending'];
  }
  for (const key of attributes) {
    if (existing.attributes[key]) stored.attributes[key] = existing.attributes[key];
    else delete stored.attributes[key];
  }
  if (live.attributes.LDAP_ENTRY_DN) stored.attributes.LDAP_ENTRY_DN = live.attributes.LDAP_ENTRY_DN;
  return stored;
}

async function importEntry(
  dir: Directory,
  p: Provider,
  data: Identity,
  entry: Entry,
  client?: Client,
  newOnly = false,
) {
  // A locking read also sees a winner committed since MySQL's initial snapshot.
  if (
    newOnly &&
    (await dir.table('user').where({ container: dir.realm.id, name: data.username }).forShare().first('id'))
  )
    throw new ConcurrentDirectoryImport();
  const external_id = digest(data.id);
  const link = await dir.db('ldap_links').where({ provider: p.id, external_id }).first('user_id');
  if (link && newOnly) fail(400, 'Directory identity already imported');
  const old: User | undefined = link ? await dir.get('user', link.user_id) : undefined;
  if (old && (old.federationLink !== p.id || old.attributes.LDAP_ID?.[0] !== data.id))
    fail(400, 'Directory identity conflict');
  const attrs = { ...old?.attributes };
  for (const k of mappedKeys(p)) delete attrs[k];
  Object.assign(attrs, data.attributes);
  const emailVerified =
    data.verified !== undefined
      ? data.verified === 'true'
      : !!data.email &&
        (value(p, 'trustEmail') === 'true' || (old?.email === data.email && old.emailVerified));
  const firstName = 'firstName' in data ? data.firstName : old?.firstName;
  const lastName = 'lastName' in data ? data.lastName : old?.lastName;
  const fields = {
    username: data.username,
    firstName: firstName ?? '',
    lastName: lastName ?? '',
    enabled: data.enabled === undefined ? (old?.enabled ?? true) : data.enabled === 'true',
    email: data.email ?? '',
    emailVerified,
    attributes: attrs,
  };
  if (!old) {
    if (!newOnly && (await dir.byName('user', data.username))) fail(400, 'Directory username conflict');
    const user = await dir.user(fields, undefined, undefined, p.id);
    await dir.db('ldap_links').insert({ user_id: user.id, provider: p.id, external_id });
    await dir.db('credentials').insert({
      id: randomUUID(),
      user_id: user.id,
      type: 'ldap-password',
      secret: '',
      created: Date.now(),
      position: 0,
    });
    await importMemberships(dir, p, user, entry, client);
    return { user, added: true };
  }
  const user: User = { ...old, ...fields };
  if (!data.email) delete user.email;
  if (!firstName) delete user.firstName;
  if (!lastName) delete user.lastName;
  if (old.email !== user.email) delete user.attributes['kc.email.pending'];
  await dir
    .table('user')
    .where({ id: old.id })
    .update({ data: JSON.stringify(user), email: user.email ?? null, name: user.username });
  return { user, added: false };
}

// Discovery only adds new identities. Explicit synchronization owns updates and renames.
export async function importSearchResult(
  dir: Directory,
  p: Provider,
  entry: Entry,
  client: Client,
  known: ReadonlySet<string>,
) {
  try {
    const data = identity(p, entry);
    if (known.has(data.username)) return;
    return await dir.db.transaction(async (tx) => {
      const scoped = new Directory(tx, dir.realm, dir.logoutBatch, dir.sectorOrigins, undefined, dir.ldap);
      const result = await importEntry(scoped, p, data, entry, client, true);
      return result.user;
    });
  } catch (error) {
    if (!(error instanceof HttpError && error.status === 400) && !duplicate(error)) throw error;
  }
}

function changedSince(p: Provider, since: number) {
  // AD timestamps have one-second precision. Include changes in the starting second.
  const start = value(p, 'vendor') === 'ad' ? Math.floor(since / 1000) * 1000 : since;
  const cutoff = new Date(start).toISOString().replace(/[-:T]/g, '');
  const attributes = ['createTimestamp', 'modifyTimestamp'].map((name) => {
    const mapper = p.mappers.find(
      (m) => m.providerId === attributeMapper && value(m, 'user.model.attribute') === name,
    );
    return mapper ? value(mapper, 'ldap.attribute') : name;
  });
  return new OrFilter({
    filters: attributes.map((attribute) => new GreaterThanEqualsFilter({ attribute, value: cutoff })),
  });
}
export async function synchronize(dir: Directory, p: Provider, action?: string, lease?: number) {
  if (!['triggerFullSync', 'triggerChangedUsersSync'].includes(action ?? '')) fail(400, 'Unknown action');
  const row = await dir.db('ldap_providers').where({ realm: dir.realm.id, id: p.id }).forUpdate().first();
  if (!row || row.data !== JSON.stringify(p) || (lease !== undefined && Number(row.next_due) !== lease))
    fail(400, 'Directory configuration changed');
  const start = Date.now();
  const result = { ignored: false, added: 0, updated: 0, removed: 0, failed: 0, status: '' };
  const query = search(
    p,
    action === 'triggerChangedUsersSync' && row.last_sync
      ? changedSince(p, Number(row.last_sync))
      : undefined,
  );
  const renew = async (batch: DB) => {
    if (lease !== undefined) {
      const next = Math.max(Date.now() + 120000, lease + 1);
      const changed = await batch('ldap_providers')
        .where({ id: p.id, realm: dir.realm.id, next_due: lease })
        .update({ next_due: next });
      if (!changed) fail(400, 'Directory sync ownership changed');
      lease = next;
    }
  };
  const definitions = p.mappers.filter((m) => m.providerId === groupMapper || m.providerId === roleMapper);
  try {
    await connection(dir, p, async (client) => {
      // Definitions change independently of user timestamps. Apply them as one
      // unit before importing users, even for an empty incremental search.
      if (definitions.length)
        await dir.db.transaction(async (batch) => {
          await renew(batch);
          const target = new Directory(
            batch,
            dir.realm,
            dir.logoutBatch,
            dir.sectorOrigins,
            dir.updater,
            dir.ldap,
          );
          for (const mapper of definitions) {
            if (mapper.providerId === groupMapper) await refreshGroups(target, client, p, mapper);
            else await refreshRoles(target, p, mapper, client);
          }
        });
      const dn = value(p, 'usersDn');
      for await (const page of pages(client, p, dn, query)) {
        if (page.searchReferences.length) fail(400, 'Incomplete LDAP user search');
        await dir.db.transaction(async (batch) => {
          await renew(batch);
          for (const entry of page.searchEntries) {
            try {
              const item = identity(p, entry);
              const { added } = await batch.transaction((tx) =>
                importEntry(
                  new Directory(tx, dir.realm, dir.logoutBatch, dir.sectorOrigins, undefined, dir.ldap),
                  p,
                  item,
                  entry,
                  client,
                ),
              );
              if (added) result.added++;
              else result.updated++;
            } catch (e) {
              if (!(e instanceof HttpError) && !duplicate(e)) throw e;
              result.failed++;
            }
          }
        });
      }
    });
  } catch {
    fail(400, 'Directory synchronization failed');
  }
  const commit = dir.db('ldap_providers').where({ id: p.id, realm: dir.realm.id });
  if (lease !== undefined) commit.where({ next_due: lease });
  const saved = await commit.update({
    last_sync: start,
    ...schedule(
      p,
      Date.now(),
      action === 'triggerChangedUsersSync' && row.next_full ? Number(row.next_full) : undefined,
    ),
  });
  if (!saved) fail(400, 'Directory sync ownership changed');
  result.status =
    result.added +
    ' imported users, ' +
    result.updated +
    ' updated users' +
    (result.failed ? ', ' + result.failed + ' users failed sync! See server log for more details' : '');
  return result;
}

type DirectoryLogin = {
  user: User;
  bound: boolean;
  refresh?: (credentialId: string) => Promise<User | undefined>;
};

async function refreshRediscovered(
  dir: Directory,
  p: Provider,
  userId: string,
  credentialId: string,
  data: Identity,
  entry: Entry,
) {
  try {
    return await dir.db.transaction(async (tx) => {
      const row = await tx('ldap_providers')
        .where({ realm: dir.realm.id, id: p.id })
        .forUpdate()
        .first('data');
      if (row?.data !== JSON.stringify(p)) return;
      const scoped = new Directory(tx, dir.realm, dir.logoutBatch, dir.sectorOrigins, undefined, dir.ldap);
      const account = await scoped.table('user').where({ id: userId }).forUpdate().first('id');
      if (!account) return;
      const link = await tx('ldap_links')
        .where({ user_id: userId, provider: p.id, external_id: digest(data.id) })
        .first('user_id');
      if (!link || !(await tx('credentials').where({ user_id: userId, id: credentialId }).first('id')))
        return;
      return (await importEntry(scoped, p, data, entry)).user;
    });
  } catch (error) {
    if (duplicate(error) || (error instanceof HttpError && error.status === 400)) return;
    throw error;
  }
}

export async function directoryLogin(
  dir: Directory,
  name: string,
  password: string,
  local?: User,
): Promise<DirectoryLogin | null | undefined> {
  if (!password || password.length > 4096 || !name || name.length > 255 || !dir.ldap?.endpoints.size) return;
  for (const p of await providers(dir)) {
    if (local && local.federationLink !== p.id) continue;
    if (
      local &&
      !local.enabled &&
      !accountControl(p, true) &&
      fixedAttributes(p).get('enabled')?.toLowerCase() !== 'true'
    )
      continue;
    if (value(p, 'enabled', 'true') !== 'true') continue;
    const username = usernameAttribute(p);
    const email = p.mappers.find(
      (m) => m.providerId === attributeMapper && value(m, 'user.model.attribute') === 'email',
    );
    const filters: Filter[] = [equal(username, name)];
    if (dir.realm.loginWithEmailAllowed && email) filters.push(equal(value(email, 'ldap.attribute'), name));
    const linked = local?.attributes.LDAP_ID?.[0];
    if (local && !linked) return;
    try {
      const filter = linked ? idFilter(p, linked) : new OrFilter({ filters });
      const { searchEntries, searchReferences } = await connection(dir, p, (client) =>
        client.search(value(p, 'usersDn'), { ...search(p, filter), sizeLimit: 2 }),
      );
      if (searchReferences.length) return;
      if (!searchEntries.length) {
        if (local && !(await validateImports(dir, [local])).length) return null;
        continue;
      }
      if (searchEntries.length !== 1) return;
      const entry = searchEntries[0]!;
      const user = identity(p, entry);
      // In UNSYNCED mode, the local login name can differ from the directory entry.
      const account = local && unsynced(p) ? local : user;
      if (
        (linked && user.id !== linked) ||
        (account.username !== name && !(dir.realm.loginWithEmailAllowed && account.email === name))
      )
        return;
      if (!local && unsynced(p)) {
        // An exact directory lookup can rediscover a user after a local rename. Reimport
        // only after the currently selected credential succeeds, preserving the original ID.
        const key = { provider: p.id, external_id: digest(user.id) };
        const previous = await dir.db('ldap_links').where(key).first('user_id');
        if (previous) {
          const prior = await dir.get('user', previous.user_id);
          if (
            !prior.enabled &&
            !accountControl(p, true) &&
            fixedAttributes(p).get('enabled')?.toLowerCase() !== 'true'
          )
            return;
          if (prior.federationLink !== p.id || prior.attributes.LDAP_ID?.[0] !== user.id) return;
          if (dir.realm.bruteForceProtected && (await dir.status(prior.id)).disabled) return;
          const hasLocal = await dir
            .db('credentials')
            .where({ user_id: prior.id, type: 'password' })
            .first('id');
          if (!hasLocal) await connection(dir, p, async () => true, { dn: entry.dn, password });
          return {
            user: prior,
            bound: !hasLocal,
            refresh: (credentialId) => refreshRediscovered(dir, p, prior.id, credentialId, user, entry),
          };
        }
      }
      await connection(dir, p, async () => true, { dn: entry.dn, password });
      return await dir.db.transaction(async (tx) => {
        const current = await tx('ldap_providers')
          .where({ realm: dir.realm.id, id: p.id })
          .forUpdate()
          .first('data');
        if (!current || current.data !== JSON.stringify(p)) return;
        const link = await tx('ldap_links')
          .where({ provider: p.id, external_id: digest(user.id) })
          .first();
        // Signing in with an existing link leaves synchronized attributes unchanged.
        if (local) return link?.user_id === local.id ? { user: local, bound: true } : undefined;
        if (link) return;
        const imported = await importEntry(
          new Directory(tx, dir.realm, dir.logoutBatch, dir.sectorOrigins, undefined, dir.ldap),
          p,
          user,
          entry,
        );
        return { user: imported.user, bound: true };
      });
    } catch {
      return;
    }
  }
}

export async function detachDirectory(dir: Directory, p: Provider, remove: boolean) {
  const ids = (await dir.db('ldap_links').where({ provider: p.id }).select('user_id')).map(
    (r) => r.user_id as string,
  );
  for (const id of ids) {
    const user = await dir.get('user', id);
    if (user.federationLink !== p.id) fail(400, 'Directory identity conflict');
    await dir.logout(id);
    if (!remove) {
      delete user.federationLink;
      for (const k of mappedKeys(p)) delete user.attributes[k];
      await dir.db('credentials').where({ user_id: id, type: 'ldap-password' }).del();
      await dir
        .table('user')
        .where({ id })
        .update({ data: JSON.stringify(user) });
    }
  }
  if (remove) await dir.deleteUsers(ids);
  else await dir.db('ldap_links').where({ provider: p.id }).del();
}

async function directoryCapabilities(client: Client) {
  const types = {
    supportedControl: 'CONTROL',
    supportedExtension: 'EXTENSION',
    supportedFeatures: 'FEATURE',
  };
  const { searchEntries } = await client.search('', {
    scope: 'base',
    attributes: Object.keys(types),
    filter: '(objectClass=*)',
  });
  if (searchEntries.length !== 1) fail(400, 'Expected one directory root entry');
  return Object.entries(types).flatMap(([attribute, type]) =>
    [...new Set(values(searchEntries[0]!, attribute))].map((oid) => ({ oid, type })),
  );
}

export async function testDirectory(dir: Directory, data: Data, capabilities = false) {
  if (capabilities && data.action !== 'queryServerCapabilities') return [];
  if (!capabilities && !['testConnection', 'testAuthentication'].includes(String(data.action)))
    fail(400, 'Invalid LDAP test action');
  const stored = (await providers(dir)).find((p) => p.id === data.componentId);
  const config: Record<string, string[]> = { usersDn: ['dc=test'], enabled: ['true'] };
  for (const k of [
    'connectionUrl',
    'startTls',
    'bindDn',
    'bindCredential',
    'authType',
    'connectionTimeout',
    'readTimeout',
  ]) {
    if (data[k] !== undefined && data[k] !== null) config[k] = [String(data[k])];
  }
  if (data.action === 'testConnection') {
    config.authType = ['none'];
    delete config.bindCredential;
  }
  const p = provider(dir.realm.id, { providerId: 'ldap', name: 'Test', config }, stored);
  try {
    if (capabilities) return await connection(dir, p, directoryCapabilities);
    await connection(dir, p, async (client) => {
      if (value(p, 'authType') === 'none')
        await client.search('', { scope: 'base', attributes: ['1.1'], filter: '(objectClass=*)' });
    });
  } catch {
    fail(400, 'LDAP connection test failed');
  }
}
