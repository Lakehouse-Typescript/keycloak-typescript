import { duplicate } from '../database.js';
import { userEvent } from '../observability/events.js';
import { actionEnabled, authentication } from '../browser/flows.js';
import { fail } from '../http.js';
import { profileAtAdmission } from '../ldap/ldap-validation.js';
import { validMailbox } from '../mail/mail.js';
import { Directory, type Data, type Realm, type User } from '../model.js';
import {
  ProfileError,
  profileInput,
  properties,
  sameProfileValues,
  valuesOf,
  visibleUser,
} from './user-profile.js';

function profileChanges(realm: Realm, before: User, after: User, scope: string) {
  // Only account-visible fields belong in self-service history.
  const previous = visibleUser(realm, before, 'user', scope);
  const updated = visibleUser(realm, after, 'user', scope);
  const details: Record<string, string> = { context: 'ACCOUNT' };
  const fields = new Set([
    ...properties,
    ...Object.keys(previous.attributes),
    ...Object.keys(updated.attributes),
  ]);
  for (const name of fields) {
    const old = valuesOf(before, name),
      next = valuesOf(after, name);
    if (sameProfileValues(old, next)) continue;
    if ((old.length && !valuesOf(previous, name).length) || (next.length && !valuesOf(updated, name).length))
      continue;
    const key = name === 'firstName' ? 'first_name' : name === 'lastName' ? 'last_name' : name;
    if (old.length) details['previous_' + key] = old.join('::');
    if (next.length) details['updated_' + key] = next.join('::');
  }
  return details;
}

async function checkConflicts(dir: Directory, user: User, update: Data) {
  const errors = [];
  for (const field of ['email', 'username'] as const) {
    const raw = update[field];
    if (typeof raw !== 'string' || !raw) continue;
    const value = raw.toLowerCase();
    if (value === user[field]) continue;
    const column = field === 'username' ? 'name' : 'email';
    const other = await dir
      .table('user')
      .whereNot({ id: user.id })
      .where((q) => {
        q.where(column, value);
        if (dir.realm.loginWithEmailAllowed) q.orWhere(column === 'name' ? 'email' : 'name', value);
      })
      .first('id');
    if (other) {
      const label = dir.realm.profile.attributes.find((f) => f.name === field)?.displayName || field;
      errors.push({ field, errorMessage: field + 'ExistsMessage', params: [label] });
    }
  }
  if (errors.length) throw new ProfileError(errors, true, 409);
}

export async function updateAccountProfile(
  dir: Directory,
  owner: User,
  body: Data,
  scope: string,
  sessionId: string,
  ip: string,
) {
  const { realm } = dir;
  let submitted: Data | undefined;
  try {
    await dir.db.transaction(async (tx) => {
      const current = new Directory(tx, realm, dir.logoutBatch, dir.sectorOrigins, dir.updater, dir.ldap);
      const table = () => current.table('user').where({ id: owner.id });
      if (tx.client.config.client === 'better-sqlite3') await table().update({ name: tx.ref('name') });
      const row = await table().forUpdate().first('data');
      const user = row ? await profileAtAdmission(tx, dir, JSON.parse(row.data)) : undefined;
      if (!user?.enabled || user.serviceAccountClientId || user.federationLink !== owner.federationLink)
        fail(401, 'Account unavailable', 'invalid_token');
      const emailAction = actionEnabled(await authentication(tx, realm.id), 'UPDATE_EMAIL');
      const update = profileInput(realm, 'user', body, user, scope, 'replace', emailAction);
      if (
        update.email !== undefined &&
        (typeof update.email !== 'string' || (update.email !== '' && !validMailbox(update.email)))
      )
        fail(400, 'Invalid email');
      await checkConflicts(current, user, update);
      submitted = update;
      const saved = await current.user(update, user);
      await userEvent(current, ip, 'UPDATE_PROFILE', {
        clientId: 'account',
        userId: user.id,
        sessionId,
        details: profileChanges(realm, user, saved, scope),
      });
    });
  } catch (error) {
    // A concurrent write can win the unique constraint after validation.
    if (submitted && duplicate(error)) await checkConflicts(dir, owner, submitted);
    throw error;
  }
}
