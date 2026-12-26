import { enrollmentProof } from './enrollment-proof.js';
import type { ActionProof } from './action-age.js';
import { createHash, randomInt, randomUUID } from 'node:crypto';
import { endOtherSessions, factorProof, nextCredentialPosition } from './credentials.js';
import { recoveryAction, recoveryCount, recoveryType } from './recovery-config.js';
import { digest, equal, fail, string } from './http.js';
import type { DB } from './database.js';
import type { Directory, User } from './model.js';

interface Proof {
  userId: string;
  credential: ActionProof;
}
export interface CodeSetup extends Proof {
  previous: string | null;
  created: number;
  fingerprint: string;
  optional: boolean;
}
export interface CodeChallenge extends Proof {
  current?: { id: string; remaining: number };
  tries: number;
}
const alphabet = 'ABCDEFGHIJKLMNPQRSTUVWXYZ123456789';
const sets = (db: DB, userId: string) => db('credentials').where({ user_id: userId, type: recoveryType });
const encode = (id: string, code: string) =>
  createHash('sha512')
    .update(id + '\0' + code)
    .digest('base64url');

export async function generateCodes(db: DB, proof: Proof, optional: boolean) {
  const previous = await sets(db, proof.userId).first('id');
  const unique = new Set<string>();
  while (unique.size < recoveryCount)
    unique.add(Array.from({ length: 12 }, () => alphabet[randomInt(alphabet.length)]).join(''));
  const codes = [...unique];
  const setup: CodeSetup = {
    ...proof,
    previous: previous?.id ?? null,
    created: Date.now(),
    fingerprint: digest(codes.join(',')),
    optional,
  };
  return { codes, setup };
}

async function account(tx: DB, dir: Directory, proof: Proof, link?: string, enroll = false) {
  const row = await tx('entities')
    .where({ realm: dir.realm.id, kind: 'user', id: proof.userId })
    .forUpdate()
    .first('data');
  if (
    !row ||
    !(await (enroll
      ? enrollmentProof(tx, proof.userId, proof.credential, link, recoveryAction)
      : factorProof(tx, proof.userId, proof.credential, link, true)))
  )
    fail(400, 'Sign in again to continue');
  const user: User = JSON.parse(row.data);
  if (!user.enabled || user.serviceAccountClientId) fail(400, 'Account unavailable');
  return user;
}
export async function saveCodes(
  dir: Directory,
  setup: CodeSetup,
  data: Record<string, string>,
  link?: string,
) {
  return dir.db.transaction(async (tx) => {
    const user = await account(tx, dir, setup, link, true);
    const existing = await sets(tx, user.id).forUpdate().first('id', 'position');
    if ((existing?.id ?? null) !== setup.previous) fail(400, 'Recovery codes changed. Start setup again.');
    if ('cancel-aia' in data) {
      if (!setup.optional || user.requiredActions.includes(recoveryAction))
        fail(400, 'Complete recovery code setup');
      return { user, cancelled: true };
    }
    const raw = data.generatedRecoveryAuthnCodes;
    if (
      !raw ||
      !equal(digest(raw), setup.fingerprint) ||
      data.generatedAt !== String(setup.created) ||
      data.kcRecoveryCodesConfirmationCheck !== 'on'
    )
      fail(400, 'Confirm the recovery codes shown during setup');
    const id = randomUUID();
    const hashes = raw.split(',').map((code) => encode(id, code));
    const position = existing?.position ?? (await nextCredentialPosition(tx, user.id));
    if (existing) await sets(tx, user.id).where({ id: existing.id }).del();
    await tx('credentials').insert({
      id,
      user_id: user.id,
      type: recoveryType,
      created: setup.created,
      position,
      label: data.userLabel ? string(data.userLabel, 'label') : 'Recovery codes',
      secret: JSON.stringify(hashes),
      recovery_remaining: recoveryCount,
    });
    user.requiredActions = user.requiredActions.filter((a) => a !== recoveryAction);
    await tx('entities')
      .where({ id: user.id })
      .update({ data: JSON.stringify(user) });
    if (data['logout-sessions'] === 'on') await endOtherSessions(tx, dir, user.id, setup.credential);
    return { user, cancelled: false };
  });
}
export async function nextCode(db: DB, step: CodeChallenge) {
  const row = await sets(db, step.userId).first('id', 'recovery_remaining');
  if (
    !row ||
    (step.current && (row.id !== step.current.id || row.recovery_remaining !== step.current.remaining))
  )
    fail(400, 'Recovery codes changed. Sign in again.');
  step.current = { id: row.id, remaining: row.recovery_remaining };
  return recoveryCount - row.recovery_remaining + 1;
}
export async function redeemCode(dir: Directory, step: CodeChallenge, input: string, link?: string) {
  return dir.db.transaction(async (tx) => {
    const user = await account(tx, dir, step, link);
    const current = step.current;
    if (!current) fail(400, 'Start sign-in again');
    const record = sets(tx, user.id).where({ id: current.id, recovery_remaining: current.remaining });
    const row = await record.clone().forUpdate().first('secret');
    if (!row) fail(400, 'Recovery codes changed. Sign in again.');
    const hashes: string[] = JSON.parse(row.secret);
    if (hashes.length !== current.remaining || !hashes[0]) fail(400, 'Recovery codes unavailable');
    const code = input.replaceAll('-', '');
    if (!/^[A-Z1-9]{12}$/.test(code) || !equal(hashes[0], encode(current.id, code))) return;
    hashes.shift();
    // The position and set ID must still match when the transaction consumes this code.
    const changed = hashes.length
      ? await record.update({ secret: JSON.stringify(hashes), recovery_remaining: hashes.length })
      : await record.del();
    if (changed !== 1) fail(400, 'Recovery codes changed. Sign in again.');
    if (!hashes.length && !user.requiredActions.includes(recoveryAction)) {
      user.requiredActions.push(recoveryAction);
      await tx('entities')
        .where({ id: user.id })
        .update({ data: JSON.stringify(user) });
    }
    return user;
  });
}
