import { recoveryData } from './recovery-record.js';
import { isWebAuthn, webAuthnRecord } from './webauthn-record.js';
import { passwordRecord, passwordHash, verifyPassword } from '../account/password-hash.js';
import { currentCertificateProof } from '../certificates/x509-proof.js';
import { removeSessions, type LogoutContext } from '../sessions/backchannel-logout.js';
import { liveSession, type ActionProof } from './action-age.js';
import { recoveryType } from './recovery-config.js';
import { randomUUID } from 'node:crypto';
import { passwordProblem, reusePolicy, passwordHashPolicy } from '../account/password-policy.js';
import type { Realm, User } from '../model.js';
import type { DB } from '../database.js';
import { digest, fail, string } from '../http.js';
import { unsynced, value, type Provider } from '../ldap/ldap-config.js';

// A broker factor is bound to the same verified identity link throughout enrollment and sign-in.
export async function factorProof(
  db: DB,
  userId: string,
  credential: ActionProof,
  identityLink?: string,
  allowKey = false,
) {
  if (typeof credential !== 'string') return allowKey && !identityLink && liveSession(db, userId, credential);
  if (identityLink)
    return (
      credential === identityLink &&
      !!(await db('federated_identities').where({ id: identityLink, user_id: userId }).first('id'))
    );
  if (credential.startsWith('x509:')) return currentCertificateProof(userId, credential);
  const proof = db('credentials')
    .where({ id: credential, user_id: userId })
    .whereNot({ type: 'password-history' });
  if (!allowKey) proof.whereIn('type', ['password', 'ldap-password', 'webauthn-passwordless']);
  return !!(await proof.first('id'));
}
export async function endOtherSessions(db: DB, context: LogoutContext, userId: string, proof?: ActionProof) {
  const sessions = db('sessions').where({ user_id: userId });
  if (proof && typeof proof !== 'string')
    sessions.where((q) => q.whereNull('sso').orWhereNot({ sso: proof.sso }));
  await removeSessions(db, sessions, context, { notifyProvider: true });
}
export interface PasswordReplacement {
  encoded: string;
  previous: string | null;
  policy: string;
  directory?: string;
}

function history(db: DB, userId: string) {
  return db('credentials')
    .where({ user_id: userId, type: 'password-history' })
    .orderBy('created', 'desc')
    .orderBy('position', 'desc')
    .orderBy('id', 'desc');
}

// A linked account can own a local password only when its provider allows local changes.
async function localPasswordAllowed(db: DB, user: User) {
  if (!user.federationLink) return true;
  const uuid = user.attributes.LDAP_ID?.[0];
  if (!uuid) return false;
  const row = await db('ldap_links as l')
    .join('ldap_providers as p', 'p.id', 'l.provider')
    .join('entities as u', 'u.id', 'l.user_id')
    .where({ 'l.user_id': user.id, 'l.provider': user.federationLink, 'l.external_id': digest(uuid) })
    .where('p.realm', db.ref('u.realm'))
    .first('p.data');
  if (!row) return false;
  const provider: Provider = JSON.parse(row.data);
  return unsynced(provider) && value(provider, 'enabled', 'true') === 'true';
}

// Check one password hash at a time to keep memory use independent of history length.
export async function preparePassword(
  db: DB,
  user: User,
  raw: unknown,
  policy: string,
): Promise<PasswordReplacement | string> {
  if (!(await localPasswordAllowed(db, user))) return 'Directory passwords are read only';
  const value = string(raw, 'password', 4096);
  const problem = await passwordProblem(db, value, user, policy);
  if (problem) return problem;
  const current = await userPassword(db, user.id);
  const { enabled, previous, cutoff } = reusePolicy(policy);
  const reused = 'Choose a password you have not used recently.';
  if (enabled && current?.type === 'password' && (await verifyPassword(current.secret, value))) return reused;
  if (previous || cutoff !== undefined) {
    const records = history(db, user.id).select('created', 'secret');
    if (cutoff === undefined) records.limit(previous);
    for (const [index, record] of (await records).entries()) {
      if (index >= previous && (cutoff === undefined || Number(record.created) <= cutoff)) break;
      if (await verifyPassword(record.secret, value)) return reused;
    }
  }
  return {
    encoded: await passwordHash(value, passwordHashPolicy(policy)),
    previous: current?.id ?? null,
    policy,
    ...(user.federationLink ? { directory: user.federationLink } : {}),
  };
}
export async function adminPassword(db: DB, user: User, raw: unknown, policy: string) {
  const next = await preparePassword(db, user, raw, policy);
  if (typeof next === 'string') fail(400, next);
  return next;
}
// Removal can leave gaps. Serialize enrollment and reordering for the account and append after its last position.
export async function nextCredentialPosition(db: DB, userId: string) {
  const last = await db('credentials')
    .where({ user_id: userId })
    .orderBy('position', 'desc')
    .forUpdate()
    .first('position');
  return last ? Number(last.position) + 1 : 0;
}
export async function storePassword(
  db: DB,
  userId: string,
  change: PasswordReplacement | string,
  created = Date.now(),
) {
  const identity = { user_id: userId, type: 'password' };
  const row = await db('entities').where({ id: userId, kind: 'user' }).forUpdate().first('data');
  if (!row) fail(400, 'Account unavailable');
  const user: User = JSON.parse(row.data);
  const marker = await db('credentials')
    .where({ user_id: userId, type: 'ldap-password' })
    .forUpdate()
    .first('id');
  if (user.federationLink || marker || (typeof change !== 'string' && change.directory)) {
    if (
      !marker ||
      !user.federationLink ||
      typeof change === 'string' ||
      change.directory !== user.federationLink ||
      !(await localPasswordAllowed(db, user))
    )
      fail(400, 'Directory passwords are read only');
  }
  const current = await db('credentials').where(identity).forUpdate().first();
  // The string form is used by the migration from the original user record.
  if ((current?.id ?? marker?.id ?? null) !== (typeof change === 'string' ? null : change.previous))
    fail(400, 'Password changed. Please start again.');
  const position = current?.position ?? (await nextCredentialPosition(db, userId));
  if (typeof change !== 'string') {
    const { previous, cutoff } = reusePolicy(change.policy);
    let replaced: string | undefined;
    if (current && (previous > 0 || cutoff !== undefined)) {
      replaced = randomUUID();
      await db('credentials').insert({
        id: replaced,
        user_id: userId,
        type: 'password-history',
        secret: current.secret,
        created: current.created,
        position: await nextCredentialPosition(db, userId),
      });
    }
    const stale = (await history(db, userId).forUpdate().select('id', 'created'))
      .slice(previous)
      .filter((c) => c.id !== replaced && (cutoff === undefined || Number(c.created) < cutoff))
      .map((c) => c.id);
    for (let i = 0; i < stale.length; i += 250)
      await db('credentials')
        .where({ user_id: userId, type: 'password-history' })
        .whereIn('id', stale.slice(i, i + 250))
        .del();
  }
  // Keep a stable public ID but rotate the private row ID that binds outstanding forms.
  if (current) await db('credentials').where(identity).del();
  else if (marker) {
    // Invalidate outstanding forms from the prior sign-in method while retaining the directory link.
    await db('credentials').where({ id: marker.id, user_id: userId }).update({ id: randomUUID() });
  }
  await db('credentials').insert({
    ...identity,
    id: randomUUID(),
    ...(current ? { password_id: current.password_id ?? current.id } : {}),
    secret: typeof change === 'string' ? change : change.encoded,
    created,
    position,
    label: current?.label ?? null,
  });
}
// A policy refresh changes only the hash. A simultaneous reset rotates the ID and always wins.
export async function refreshPassword(
  db: DB,
  realm: Pick<Realm, 'id' | 'passwordPolicy'>,
  verified: { id: string; user_id: string; secret: string },
  encoded: string,
) {
  return db.transaction(async (tx) => {
    const row = await tx('realms').where({ id: realm.id }).forUpdate().first('settings');
    if (!row || (JSON.parse(row.settings).passwordPolicy ?? '') !== realm.passwordPolicy) return false;
    const updated = await tx('credentials')
      .where({ id: verified.id, user_id: verified.user_id, type: 'password', secret: verified.secret })
      .update({ secret: encoded });
    return updated === 1;
  });
}
export function publicCredential(db: DB, userId: string, id: string) {
  return db('credentials')
    .where({ user_id: userId })
    .whereNot({ type: 'ldap-password' })
    .where((q) => q.where({ password_id: id }).orWhere({ id, password_id: null }));
}
export function userPassword(db: DB, userId: string) {
  return db('credentials')
    .where({ user_id: userId })
    .whereIn('type', ['password', 'ldap-password'])
    .orderByRaw('case when type = ? then 0 else 1 end', ['password'])
    .first();
}
export function storedLabel(value: unknown) {
  if (value == null) return null;
  if (typeof value !== 'string' || value.length > 255 || value.includes('\0'))
    fail(400, 'Invalid credential label');
  return value;
}
export interface CredentialSummary {
  id?: string;
  type: string;
  createdDate: number;
  federationLink?: string;
  credentialData?: string;
  userLabel?: string;
}
export async function credentials(db: DB, userId: string, types?: string[]): Promise<CredentialSummary[]> {
  const query = db('credentials')
    .leftJoin('webauthn_keys as k', 'k.credential_id', 'credentials.id')
    .where({ user_id: userId });
  if (types) query.whereIn('type', types.includes('password') ? [...types, 'ldap-password'] : types);
  const rows = await query
    .orderByRaw('case when type = ? then 1 else 0 end', ['ldap-password'])
    .orderBy(['position', 'created', 'id'])
    .select(
      'id',
      'password_id',
      'type',
      'label',
      'created',
      'recovery_remaining',
      'otp_data',
      'k.rp_id',
      'k.external_id',
      'k.public_key',
      'k.counter',
      'k.aaguid',
      'k.transports',
      db.raw(
        "case when type in ('password','password-history','webauthn','webauthn-passwordless') then secret end as encoded",
      ),
    );
  const link = rows.some((r) => r.type === 'ldap-password')
    ? await db('ldap_links').where({ user_id: userId }).first('provider')
    : undefined;
  return rows.map((r) =>
    r.type === 'ldap-password'
      ? { type: 'password', createdDate: Number(r.created), federationLink: link?.provider }
      : {
          id: r.password_id ?? r.id,
          type: r.type,
          createdDate: Number(r.created),
          ...(['password', 'password-history'].includes(r.type)
            ? { credentialData: passwordRecord(r.encoded).credentialData }
            : {}),
          ...(isWebAuthn(r.type) && r.external_id ? { credentialData: webAuthnRecord(r, r.encoded) } : {}),
          ...(r.type === 'otp' && r.otp_data ? { credentialData: r.otp_data } : {}),
          ...(r.type === recoveryType
            ? {
                credentialData: recoveryData(r.recovery_remaining),
              }
            : {}),
          ...(r.label != null ? { userLabel: r.label } : {}),
        },
  );
}
export async function moveCredential(db: DB, userId: string, id: string, previous?: string) {
  await db('entities').where({ id: userId, kind: 'user' }).forUpdate().first('id');
  const rows = await db('credentials')
    .where({ user_id: userId })
    .orderBy(['position', 'created', 'id'])
    .forUpdate()
    .select('id', 'password_id');
  const current = rows.findIndex((c) => (c.password_id ?? c.id) === id);
  if (current < 0) fail(404, 'Credential not found');
  const [moving] = rows.splice(current, 1);
  const index = previous ? rows.findIndex((c) => (c.password_id ?? c.id) === previous) : -1;
  if (previous && index < 0) fail(404, 'Previous credential not found');
  rows.splice(index + 1, 0, moving!);
  for (const [position, credential] of rows.entries()) {
    await db('credentials').where({ id: credential.id, user_id: userId }).update({ position });
  }
}

export interface Removal {
  userId: string;
  id: string;
  proof: ActionProof;
  label: string;
}
export async function removalRequest(db: DB, userId: string, id: string, proof: ActionProof) {
  const row = await db('credentials').where({ user_id: userId, id }).first();
  if (!row || !['otp', 'webauthn', 'webauthn-passwordless', recoveryType].includes(row.type))
    fail(400, 'This credential cannot be removed');
  return { userId, id, proof, label: row.label || row.type } as Removal;
}
export async function removeOwnCredential(
  dir: import('../model.js').Directory,
  request: Removal,
  accept: boolean,
) {
  return dir.db.transaction(async (tx) => {
    const { userId, id, proof } = request;
    const row = await tx('entities')
      .where({ realm: dir.realm.id, kind: 'user', id: userId })
      .forUpdate()
      .first();
    if (!row) fail(400, 'Sign in to continue');
    const user: import('../model.js').User = JSON.parse(row.data);
    if (!user.enabled || user.serviceAccountClientId || user.requiredActions.length)
      fail(400, 'Sign in to continue');
    const stored = await tx('credentials').where({ user_id: userId }).forUpdate().select('id', 'type');
    const target = stored.find((c) => c.id === id);
    if (
      !(typeof proof === 'string'
        ? stored.some((c) => c.id === proof) || currentCertificateProof(userId, proof)
        : await liveSession(tx, userId, proof)) ||
      !target ||
      !['otp', 'webauthn', 'webauthn-passwordless', recoveryType].includes(target.type)
    )
      fail(400, 'This credential cannot be removed');
    if (accept) {
      if (
        !stored.some(
          (c) => c.id !== id && ['password', 'ldap-password', 'webauthn-passwordless'].includes(c.type),
        )
      )
        fail(400, 'Keep a sign-in method for this account');
      await tx('credentials').where({ user_id: userId, id }).delete();
      await endOtherSessions(tx, dir, userId, proof);
    }
    return { user, type: target.type as string };
  });
}
