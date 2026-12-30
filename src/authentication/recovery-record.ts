import { createHash } from 'node:crypto';
import { equal, fail, object } from '../http.js';
import type { Data } from '../model.js';
import { recoveryCount } from './recovery-config.js';

const prefix = 'sha512:';
export function recoveryDigest(code: string) {
  return prefix + createHash('sha512').update(code).digest('base64');
}
export function matchesRecoveryCode(encoded: string, id: string, code: string) {
  // Existing local sets bind the digest to their original credential ID.
  const expected = encoded.startsWith(prefix)
    ? recoveryDigest(code)
    : createHash('sha512')
        .update(id + '\0' + code)
        .digest('base64url');
  return equal(encoded, expected);
}

export function recoveryData(remainingCodes: number) {
  return JSON.stringify({ algorithm: 'SHA-512', totalCodes: recoveryCount, remainingCodes });
}

function valid(value: unknown): value is string {
  if (typeof value !== 'string' || value.length !== 88) return false;
  const bytes = Buffer.from(value, 'base64');
  return bytes.length === 64 && bytes.toString('base64') === value;
}
export function restoreRecovery(data: Data, secret: Data) {
  const codes = secret.codes;
  if (
    data.algorithm !== 'SHA-512' ||
    data.hashIterations != null ||
    data.totalCodes !== recoveryCount ||
    !Array.isArray(codes) ||
    codes.length < 1 ||
    codes.length > recoveryCount ||
    data.remainingCodes !== codes.length
  )
    fail(400, 'Invalid recovery code set');
  const hashes = codes.map((entry, index) => {
    const { number, encodedHashedValue } = object(entry);
    if (number !== recoveryCount - codes.length + index + 1 || !valid(encodedHashedValue))
      fail(400, 'Invalid recovery code record');
    return prefix + encodedHashedValue;
  });
  if (new Set(hashes).size !== hashes.length) fail(400, 'Duplicate recovery code');
  return { secret: JSON.stringify(hashes), recovery_remaining: hashes.length };
}
export function exportRecovery(secret: string, remaining: number) {
  const hashes: unknown = JSON.parse(secret);
  if (!Array.isArray(hashes) || hashes.length !== remaining || remaining < 1 || remaining > recoveryCount)
    fail(400, 'Invalid recovery code set');
  const codes = hashes.map((hash, index) => {
    if (typeof hash !== 'string' || !hash.startsWith(prefix))
      fail(400, 'Regenerate legacy recovery codes before offline export');
    const encodedHashedValue = hash.slice(prefix.length);
    if (!valid(encodedHashedValue)) fail(400, 'Invalid recovery code digest');
    return { number: recoveryCount - remaining + index + 1, encodedHashedValue };
  });
  return { credentialData: recoveryData(remaining), secretData: JSON.stringify({ codes }) };
}
