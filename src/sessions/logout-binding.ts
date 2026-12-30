import { CompactEncrypt, compactDecrypt, decodeProtectedHeader } from 'jose';
import { activeKey, status, type KeyRecord } from '../realm/realm-keys.js';
import type { Realm } from '../model.js';

function encryption(record: KeyRecord | undefined) {
  if (!record?.key.k || !record.key.kid || record.key.alg !== 'AES' || status(record) === 'DISABLED') return;
  const key = Buffer.from(record.key.k, 'base64url');
  if (![16, 24, 32].includes(key.length)) return;
  return { key, kid: record.key.kid, enc: 'A' + key.length * 8 + 'GCM' };
}

export async function sealBinding(realm: Realm, type: string, data: object) {
  const aes = encryption(activeKey(realm, 'AES'));
  if (!aes) return null;
  return new CompactEncrypt(Buffer.from(JSON.stringify(data)))
    .setProtectedHeader({ alg: 'dir', enc: aes.enc, kid: aes.kid, typ: type })
    .encrypt(aes.key);
}

export async function openBinding<T>(realm: Realm, type: string, value: string): Promise<T | undefined> {
  try {
    const { kid, typ } = decodeProtectedHeader(value);
    const aes = encryption(realm.signing.find((r) => r.key.kid === kid));
    if (!aes || typ !== type) return;
    const { plaintext } = await compactDecrypt(value, aes.key, {
      keyManagementAlgorithms: ['dir'],
      contentEncryptionAlgorithms: [aes.enc],
    });
    return JSON.parse(Buffer.from(plaintext).toString());
  } catch {
    // Retired keys must still allow the local session to close.
    return;
  }
}
