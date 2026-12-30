import { storedLabel } from '../authentication/credentials.js';
import { importPassword, passwordRecord, integer } from '../account/password-hash.js';
import { restoreRecovery, exportRecovery } from '../authentication/recovery-record.js';
import { recoveryType } from '../authentication/recovery-config.js';
import {
  isWebAuthn,
  importWebAuthn,
  exportWebAuthn,
  type KeyRow,
} from '../authentication/webauthn-record.js';
import { randomUUID } from 'node:crypto';
import { HOTP, TOTP, URI, Secret } from 'otpauth';
import type { Data, Directory, User } from '../model.js';
import { fail, object, string } from '../http.js';
import { otpData } from '../authentication/otp-data.js';

function parse(value: unknown) {
  try {
    return object(JSON.parse(string(value, 'credential record', 16384)));
  } catch {
    return fail(400, 'Invalid credential record');
  }
}
function otp(dir: Directory, user: User, data: Data, secret: Data) {
  const algorithm = string(data.algorithm, 'OTP algorithm');
  if (
    !['HmacSHA1', 'HmacSHA256', 'HmacSHA512'].includes(algorithm) ||
    !['totp', 'hotp'].includes(String(data.subType))
  )
    fail(400, 'Unsupported OTP parameters');
  const key = string(secret.value, 'OTP key', 1024);
  if (data.secretEncoding != null && String(data.secretEncoding).toUpperCase() !== 'BASE32')
    fail(400, 'Unsupported OTP encoding');
  const options = {
    issuer: dir.realm.realm,
    label: user.username,
    algorithm: algorithm.slice(4),
    digits: integer(data.digits, 6, 8),
    secret: data.secretEncoding == null ? Secret.fromUTF8(key) : Secret.fromBase32(key),
  };
  const uri = (
    data.subType === 'hotp'
      ? new HOTP({ ...options, counter: integer(data.counter, 0, Number.MAX_SAFE_INTEGER) })
      : new TOTP({ ...options, period: integer(data.period, 1, 86400) })
  ).toString();
  return { secret: uri, otp_data: JSON.stringify(otpData(uri, dir.realm)) };
}
export async function restoreCredentials(dir: Directory, user: User, records: Data[], hostname?: string) {
  let position = 0;
  let hasPassword = false;
  let hasRecovery = false;
  for (const record of records) {
    const type = string(record.type, 'credential type');
    if (
      user.serviceAccountClientId ||
      (!isWebAuthn(type) && !['password', 'password-history', 'otp', recoveryType].includes(type))
    )
      fail(400, 'Unsupported credential type in realm file');
    if (type === 'password' && hasPassword) fail(400, 'Duplicate password');
    hasPassword ||= type === 'password';
    if (type === recoveryType && hasRecovery) fail(400, 'Duplicate recovery code set');
    hasRecovery ||= type === recoveryType;
    const data = parse(record.credentialData),
      secret = parse(record.secretData);
    const key = isWebAuthn(type) ? importWebAuthn(dir.realm, type, data, hostname) : undefined;
    if (key && Object.keys(secret).length) fail(400, 'Unexpected WebAuthn secret data');
    const fields = key
      ? {
          secret: JSON.stringify({
            attestationStatementFormat: string(
              data.attestationStatementFormat ?? 'none',
              'attestation format',
              64,
            ),
          }),
        }
      : type === 'otp'
        ? otp(dir, user, data, secret)
        : type === recoveryType
          ? restoreRecovery(data, secret)
          : { secret: importPassword(data, secret) };
    const id = key && record.id != null ? string(record.id, 'credential ID', 64) : randomUUID();
    if (key && !/^[a-zA-Z0-9_.-]+$/.test(id)) fail(400, 'Invalid WebAuthn credential ID');
    await dir.db('credentials').insert({
      id,
      type,
      user_id: user.id,
      position: position++,
      created: integer(record.createdDate ?? Date.now(), 0, Number.MAX_SAFE_INTEGER),
      label: storedLabel(record.userLabel),
      ...fields,
    });
    if (key) await dir.db('webauthn_keys').insert({ credential_id: id, ...key });
  }
}
export function exportCredential(
  realm: Data,
  row: KeyRow & {
    type: string;
    secret: string;
    created: string | number;
    label: string | null;
    otp_data: string | null;
    recovery_remaining: number | null;
    id: string;
    password_id?: string;
  },
) {
  const base = {
    id: row.password_id ?? row.id,
    type: row.type,
    createdDate: Number(row.created),
    ...(row.label != null ? { userLabel: row.label } : {}),
  };
  if (row.type === recoveryType)
    return { ...base, ...exportRecovery(row.secret, Number(row.recovery_remaining)) };
  if (isWebAuthn(row.type)) return { ...base, ...exportWebAuthn(realm, row.type, row, row.secret) };
  if (row.type === 'password' || row.type === 'password-history')
    return { ...base, ...passwordRecord(row.secret) };
  if (row.type === 'otp')
    return {
      ...base,
      credentialData: JSON.stringify({ ...parse(row.otp_data), secretEncoding: 'BASE32' }),
      secretData: JSON.stringify({ value: URI.parse(row.secret).secret.base32 }),
    };
  fail(400, 'Unsupported credential type in realm export');
}
