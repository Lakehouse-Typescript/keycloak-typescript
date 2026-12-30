import { discover } from '../ldap/ldap-search.js';
import { validatedUser } from '../ldap/ldap-validation.js';
import type { Directory, User } from '../model.js';

export interface SelectedAccount {
  id: string;
  username: string;
  directoryId?: string;
}

// Selecting a username identifies the next password form. It never establishes
// a session, a verified credential or an authentication level.
export async function selectAccount(dir: Directory, login: string): Promise<SelectedAccount | undefined> {
  const name = login.toLowerCase();
  if (!name || name.length > 255) return;
  const fields = dir.realm.loginWithEmailAllowed ? ['username', 'email'] : ['username'];
  for (const field of fields) {
    const column = field === 'username' ? 'name' : 'email';
    const rows = await dir
      .table('user')
      .where({ [column]: name })
      .select('data')
      .limit(2);
    if (rows.length > 1) return;
    let user: User | undefined;
    if (rows[0]) user = JSON.parse(rows[0].data);
    else if (dir.ldap?.endpoints.size) {
      const matches = await discover(dir, { exact: true, attributes: new Map([[field, name]]) }, 2, []);
      if (matches.length > 1) return;
      user = matches[0];
    }
    if (!user) continue;
    const current = await validatedUser(dir, user);
    if (
      !current?.enabled ||
      current.serviceAccountClientId ||
      (field === 'username' ? current.username : current.email)?.toLowerCase() !== name ||
      (dir.realm.bruteForceProtected && (await dir.status(current.id)).disabled)
    )
      return;
    return {
      id: current.id,
      username: current.username,
      ...(current.federationLink ? { directoryId: current.federationLink } : {}),
    };
  }
}
