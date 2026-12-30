import type { DB } from '../database.js';
import { endpoint, value, type LdapAccess, type Provider } from './ldap-config.js';
import { synchronize } from './ldap.js';
import { Directory, realmByName } from '../model.js';

export async function runDirectories(db: DB, access: LdapAccess, onError?: (error: unknown) => void) {
  if (!access.endpoints.size) return 0;
  const tasks = await db('ldap_providers')
    .where('next_due', '<=', Date.now())
    .orderBy('next_due')
    .select('id', 'realm', 'data', 'next_due', 'next_full');
  let completed = 0;
  for (const task of tasks) {
    const provider: Provider = JSON.parse(task.data);
    if (!access.endpoints.has(endpoint(value(provider, 'connectionUrl')))) continue;
    const source = await db('realms').where({ id: task.realm }).first('name');
    const realm = source && (await realmByName(db, source.name));
    if (!realm?.enabled || realm.id !== task.realm) continue;
    // Commit the claim before contacting LDAP. Each page renews the lease and
    // a stopped worker leaves a finite delay before another node can resume.
    const now = Date.now();
    const lease = now + 120000;
    const claimed = await db('ldap_providers')
      .where({ id: task.id, realm: task.realm, next_due: task.next_due })
      .update({ next_due: lease });
    if (!claimed) continue;
    const action =
      task.next_full && Number(task.next_full) <= now ? 'triggerFullSync' : 'triggerChangedUsersSync';
    try {
      await synchronize(
        new Directory(db, realm, undefined, undefined, undefined, access),
        provider,
        action,
        lease,
      );
      completed++;
    } catch {
      onError?.(Error('Scheduled LDAP synchronization failed for provider ' + task.id));
    }
  }
  return completed;
}
