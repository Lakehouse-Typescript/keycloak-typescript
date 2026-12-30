import { randomUUID } from 'node:crypto';
import type { Client as LdapClient, Entry } from 'ldapts';
import { connection, loadMemberships, nameAttr, values } from './ldap-client.js';
import { value, type Component, type Provider } from './ldap-config.js';
import { fail, HttpError, string } from '../http.js';
import type { Directory, Client, Role } from '../model.js';

interface Target {
  id: string;
  client?: Client;
}

export async function roleTarget(dir: Directory, m: Component): Promise<Target | undefined> {
  if (value(m, 'use.realm.roles.mapping', 'true') === 'true') return { id: dir.realm.id };
  const client = await dir.byName('client', value(m, 'client.id'));
  if (client) return { id: client.id, client };
}

// A sync and a first sign-in can discover the same name concurrently.
// The unique container/name key chooses one ID and preserves local composites.
export async function projectRoles(dir: Directory, m: Component, target: Target, entries: Entry[]) {
  const names = entries.map((entry) => string(values(entry, nameAttr(m))[0], 'LDAP role name'));
  const distinct = [...new Set(names)].sort();
  const roles: Role[] = [];
  let added = 0;
  for (let start = 0; start < distinct.length; start += 100) {
    const batch = distinct.slice(start, start + 100);
    const select = () =>
      dir.table('role').where({ container: target.id }).whereIn('name', batch).select('name', 'data');
    const existing = await select();
    const known = new Map<string, Role>(existing.map((r) => [r.name, JSON.parse(r.data)]));
    const missing = batch.filter((name) => !known.has(name));
    if (missing.length) {
      const candidates = missing.map((name) => {
        const role: Role = {
          id: randomUUID(),
          name,
          containerId: target.id,
          clientRole: !!target.client,
          composite: false,
        };
        return {
          id: role.id,
          realm: dir.realm.id,
          kind: 'role',
          container: target.id,
          name,
          data: JSON.stringify(role),
        };
      });
      await dir.db('entities').insert(candidates).onConflict(['realm', 'kind', 'container', 'name']).ignore();
      // Use a current read even inside a repeatable-read transaction.
      for (const row of await select().forUpdate()) known.set(row.name, JSON.parse(row.data));
      for (const role of candidates) if (known.get(role.name)?.id === role.id) added++;
    }
    for (const name of batch) {
      const role = known.get(name);
      if (!role) fail(400, 'LDAP role could not be resolved');
      roles.push(role);
    }
  }
  return { roles, added, updated: names.length - added };
}

export async function refreshRoles(dir: Directory, p: Provider, m: Component, client?: LdapClient) {
  const target = await roleTarget(dir, m);
  if (!target) return { added: 0, updated: 0 };
  const read = (bound: LdapClient) => loadMemberships(bound, p, m);
  const entries = client ? await read(client) : await connection(dir, p, read);
  const { added, updated } = await projectRoles(dir, m, target, entries);
  return { added, updated };
}

export async function syncRoles(dir: Directory, p: Provider, m: Component, direction?: string) {
  const counts = { ignored: false, added: 0, updated: 0, removed: 0, failed: 0 };
  if (direction === 'keycloakToFed')
    return { ...counts, status: '0 roles imported to LDAP, 0 roles already existed in LDAP' };
  if (direction !== 'fedToKeycloak') fail(400, 'Unknown sync direction');
  try {
    Object.assign(counts, await refreshRoles(dir, p, m));
  } catch (e) {
    if (e instanceof HttpError) throw e;
    fail(400, 'Directory role synchronization failed');
  }
  return {
    ...counts,
    status: counts.added + ' imported roles, ' + counts.updated + ' roles already exists in Keycloak',
  };
}
