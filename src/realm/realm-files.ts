import { credentialRecords } from '../oidc/verifiable-credentials.js';
import { exportOrganizations } from '../admin/organization-transfer.js';
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  writeFile,
  lstat,
  stat as fileStat,
} from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import type { DB } from '../database.js';
import { Directory, realmByName, type Data, type User } from '../model.js';
import { byContainer, exportRealm } from './realm-export.js';
import { importRealm, type ImportSettings } from './realm-import.js';
import { exportCredential } from './realm-file-credentials.js';
import { fail, found, object, string } from '../http.js';

export type UserExportStrategy = 'skip' | 'realm_file' | 'same_file' | 'different_files';
export type RealmLocation = { file: string; dir?: never } | { dir: string; file?: never };
export type RealmExport = RealmLocation & {
  realm?: string;
  users?: UserExportStrategy;
  usersPerFile?: number;
};
export type RealmImport = RealmLocation & { override?: boolean; realm?: string };
export interface RealmFileResult {
  realms: string[];
  skipped: string[];
  users: number;
}

async function read(path: string) {
  if (!(await lstat(path)).isFile()) fail(400, 'Expected a regular JSON file');
  const raw = await readFile(path, 'utf8');
  try {
    return JSON.parse(raw.replace(/^\uFEFF/, ''), (key, value) => {
      if (key === '__proto__') throw Error();
      return value;
    }) as unknown;
  } catch {
    return fail(400, 'Invalid realm JSON in ' + basename(path));
  }
}
function array(value: unknown) {
  if (value == null) return [];
  if (!Array.isArray(value)) fail(400, 'Expected a list of users');
  return value.map(object);
}
function realmName(value: unknown) {
  const name = string(value, 'realm');
  if (!/^[\w.-]+$/.test(name) || name === '.' || name === '..') fail(400, 'Invalid realm name');
  return name;
}
function shard(name: string, realm: string) {
  if (!name.startsWith(realm + '-')) return;
  return /^(federated-)?users-(\d+)\.json$/.exec(name.slice(realm.length + 1));
}
async function* users(rep: Data, paths: string[]) {
  for (const batch of [undefined, ...paths]) {
    const data = batch ? object(await read(batch)) : rep;
    if (data.realm !== rep.realm) {
      // team-federated-users-0.json can belong to team or team-federated.
      if (batch && typeof data.realm === 'string' && shard(basename(batch), data.realm)) continue;
      fail(400, 'Realm mismatch in user file');
    }
    if (array(data.federatedUsers).length)
      fail(400, 'External directory records require directory synchronization');
    if (batch && data.users === undefined && data.federatedUsers === undefined)
      fail(400, 'Missing users in user file');
    yield* array(data.users);
  }
}
async function inputs(options: RealmImport, startup: boolean) {
  const files = new Map<string, { rep: Data; paths: string[] }>();
  const add = (item: unknown, file?: string) => {
    const rep = object(item);
    const name = realmName(rep.realm);
    if (file && file !== name + '-realm.json') fail(400, 'File name and realm name must match');
    if (options.realm && name !== options.realm) return;
    if (files.has(name)) fail(400, 'Duplicate realm in import');
    files.set(name, { rep, paths: [] });
  };
  if (options.file !== undefined) {
    const parsed = await read(options.file);
    for (const item of Array.isArray(parsed) ? parsed : [parsed]) add(item);
  } else {
    const names = await readdir(options.dir).catch((err: NodeJS.ErrnoException) => {
      if (startup && err.code === 'ENOENT') return [];
      throw err;
    });
    for (const file of names.sort()) {
      if (!file.endsWith('.json') || /-(federated-)?users-\d+\.json$/.test(file)) continue;
      if (!startup && !file.endsWith('-realm.json')) continue;
      if (options.realm && file !== options.realm + '-realm.json') continue;
      const data = await read(join(options.dir, file));
      if (startup && !file.endsWith('-realm.json')) {
        for (const item of Array.isArray(data) ? data : [data]) add(item);
      } else add(data, file);
    }
    for (const [realm, entry] of files) {
      const shards = names.filter((n) => shard(n, realm));
      shards.sort((a, b) => Number(shard(a, realm)![2]) - Number(shard(b, realm)![2]));
      entry.paths = shards.map((n) => join(options.dir, n));
    }
  }
  if (options.realm && !files.size) fail(404, 'Requested realm was not found');
  return files;
}

export async function readRealms(db: DB, options: RealmImport, settings: ImportSettings, startup = false) {
  const files = await inputs(options, startup);
  const result: RealmFileResult = { realms: [], skipped: [], users: 0 };
  const sorted = [...files.keys()].sort((a, b) =>
    a === 'master' ? -1 : b === 'master' ? 1 : a.localeCompare(b),
  );
  // One transaction covers replacement, late user pages and dependent policy restoration.
  await db.transaction(async (tx) => {
    for (const name of sorted) {
      const { rep, paths } = files.get(name)!;
      const old = await tx('realms').where({ name }).forUpdate().first('id');
      if (old) {
        if (startup || options.override === false) {
          result.skipped.push(name);
          continue;
        }
        await tx('realms').where({ id: old.id }).del();
      }
      const dir = await importRealm(tx, rep, settings, users(rep, paths));
      result.users += Number((await dir.table('user').count({ n: 'id' }).first())?.n ?? 0);
      result.realms.push(name);
    }
  });
  return result;
}

async function* userPages(dir: Directory, rep: Data, size: number) {
  const clients = new Map((await dir.list('client')).map((c) => [c.id, c.clientId]));
  const scopes = new Map((await dir.list('scope')).map((s) => [s.id, s.name]));
  const roles = new Map((await dir.list('role')).map((r) => [r.id, r]));
  const groups = new Map((await dir.list('group')).map((g) => [g.id, g.path]));
  let cursor = '';
  let batch: Data[] = [];
  for (;;) {
    const rows = await dir
      .table('user')
      .where('id', '>', cursor)
      .orderBy('id')
      .limit(250)
      .select('id', 'data');
    if (!rows.length) break;
    cursor = rows.at(-1)!.id;
    const ids = rows.map((r) => r.id);
    const links = await dir.db('links').whereIn('source', ids).select('source', 'target');
    const credentials = await dir
      .db('credentials as c')
      .leftJoin('webauthn_keys as k', 'k.credential_id', 'c.id')
      .select('c.*', 'k.external_id', 'k.rp_id', 'k.public_key', 'k.counter', 'k.aaguid', 'k.transports')
      .whereIn('c.user_id', ids)
      .orderBy(['position', 'created', 'id']);
    const identities = await dir
      .db('federated_identities as f')
      .join('identity_providers as p', 'p.id', 'f.provider_id')
      .whereIn('f.user_id', ids)
      .where('p.realm', dir.realm.id)
      .select('f.user_id', 'p.alias', 'f.subject', 'f.username');
    const vc = await credentialRecords(dir, ids);
    const consents = await dir.db('user_consents').whereIn('user_id', ids);
    const assignments = consents.length
      ? await dir
          .db('consent_scopes')
          .whereIn('consent_id', dir.db('user_consents').whereIn('user_id', ids).select('id'))
      : [];
    for (const row of rows) {
      const user: User = JSON.parse(row.data);
      if (user.federationLink) fail(400, 'External directory users require directory synchronization');
      const targets = links.filter((l) => l.source === row.id).map((l) => l.target);
      const direct = byContainer(
        targets.flatMap((id) => roles.get(id) ?? []),
        clients,
      );
      const clientConsents = consents
        .filter((c) => c.user_id === row.id)
        .map((c) => ({
          clientId: clients.get(c.client_id),
          createdDate: Number(c.created),
          lastUpdatedDate: Number(c.updated),
          grantedClientScopes: assignments
            .filter((a) => a.consent_id === c.id && !a.parameters)
            .flatMap((a) => scopes.get(a.scope_id) ?? []),
        }));
      batch.push({
        ...user,
        ...vc(user.id),
        realmRoles: direct.realm,
        clientRoles: direct.client,
        groups: targets.flatMap((id) => groups.get(id) ?? []),
        credentials: credentials.filter((c) => c.user_id === row.id).map((c) => exportCredential(rep, c)),
        federatedIdentities: identities
          .filter((i) => i.user_id === row.id)
          .map((i) => ({ identityProvider: i.alias, userId: i.subject, userName: i.username })),
        ...(clientConsents.length ? { clientConsents } : {}),
      });
      if (batch.length === size) {
        yield batch;
        batch = [];
      }
    }
  }
  if (batch.length) yield batch;
}

async function publish(
  staged: string,
  destination: string,
  files: string[],
  obsolete: string[],
  sqlite?: string,
) {
  const source = sqlite ? await fileStat(sqlite) : undefined;
  const prior = await mkdtemp(join(staged, 'old-'));
  const moved: string[] = [],
    installed: string[] = [];
  try {
    for (const name of [...files, ...obsolete]) {
      const path = join(destination, name);
      const stat = await lstat(path).catch((e: NodeJS.ErrnoException) => {
        if (e.code !== 'ENOENT') throw e;
        return undefined;
      });
      if (!stat) continue;
      if (!stat.isFile()) fail(400, 'Expected a regular export file');
      if (source && source.dev === stat.dev && source.ino === stat.ino)
        fail(400, 'Choose an export file separate from the database');
      await rename(path, join(prior, name));
      moved.push(name);
    }
    for (const name of files) {
      await rename(join(staged, name), join(destination, name));
      installed.push(name);
    }
  } catch (error) {
    for (const name of installed) await rm(join(destination, name));
    for (const name of moved) await rename(join(prior, name), join(destination, name));
    throw error;
  }
}
export async function writeRealms(db: DB, options: RealmExport, sqlite?: string) {
  if (options.file !== undefined && (options.users !== undefined || options.usersPerFile !== undefined))
    fail(400, 'Use a directory to select a user export layout');
  const file = options.file !== undefined ? resolve(options.file) : undefined;
  const directory = file ? dirname(file) : resolve(options.dir!);
  const mode = file ? 'realm_file' : (options.users ?? 'different_files');
  const size = options.usersPerFile ?? 50;
  if (!Number.isSafeInteger(size) || size < 1 || size > 2147483647)
    fail(400, 'users-per-file must be a positive integer');
  if (!['skip', 'realm_file', 'same_file', 'different_files'].includes(mode))
    fail(400, 'Unknown user export strategy');
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const staged = await mkdtemp(join(directory, '.keycloak-'));
  const files: string[] = [];
  const result: RealmFileResult = { realms: [], skipped: [], users: 0 };
  async function write(name: string, data: unknown) {
    await writeFile(join(staged, name), JSON.stringify(data, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
    files.push(name);
  }
  try {
    await db.transaction(async (tx) => {
      const realms: string[] = options.realm
        ? [realmName(options.realm)]
        : await tx('realms').orderBy('name').pluck('name');
      const all: Data[] = [];
      for (const name of realms) {
        const dir = new Directory(tx, found(await realmByName(tx, name), 'Realm'));
        const rep = await exportRealm(dir, true, true, true);
        const organizations = await exportOrganizations(dir, mode !== 'skip');
        if (organizations.length) rep.organizations = organizations;
        result.realms.push(name);
        const inline: Data[] = [];
        let index = 0;
        if (mode !== 'skip') {
          for await (const batch of userPages(dir, rep, mode === 'different_files' ? size : 250)) {
            result.users += batch.length;
            if (mode === 'different_files')
              await write(name + '-users-' + index++ + '.json', { realm: name, users: batch });
            else inline.push(...batch);
          }
          if (mode === 'same_file' && inline.length)
            await write(name + '-users-0.json', { realm: name, users: inline });
          if (mode === 'realm_file' && inline.length) rep.users = inline;
        }
        if (file) all.push(rep);
        else await write(name + '-realm.json', rep);
      }
      if (file) await write(basename(file), options.realm ? all[0] : all);
    });
    const obsolete: string[] = [];
    const outgoing = new Set(files);
    for (const name of file ? [] : await readdir(directory)) {
      if (!result.realms.some((r) => shard(name, r))) continue;
      const replacing = outgoing.has(name);
      if (replacing && !/-federated-users-\d+\.json$/.test(name)) continue;
      const data = object(await read(join(directory, name)));
      if (
        typeof data.realm !== 'string' ||
        !shard(name, data.realm) ||
        (!Array.isArray(data.users) && !Array.isArray(data.federatedUsers))
      )
        fail(400, 'Unrelated file in export directory');
      if (replacing) {
        if (!name.startsWith(data.realm + '-users-')) fail(400, 'Conflicting user file in export directory');
      } else if (result.realms.includes(data.realm)) obsolete.push(name);
    }
    await publish(staged, directory, files, obsolete, sqlite);
    return result;
  } finally {
    await rm(staged, { recursive: true, force: true });
  }
}
