import { createHash, createPublicKey } from 'node:crypto';
import { decodeCredentialPublicKey, isoCBOR } from '@simplewebauthn/server/helpers';
import { fail, string, strings } from '../http.js';
import type { Data, Realm } from '../model.js';
import { webAuthnPolicy, type KeyKind } from './webauthn-policy.js';

export function keyLookup(rpID: string, id: string) {
  return createHash('sha256')
    .update(rpID + '\0' + id)
    .digest('hex');
}
export function isWebAuthn(type: string): type is KeyKind {
  return type === 'webauthn' || type === 'webauthn-passwordless';
}
const field = (kind: KeyKind) =>
  kind === 'webauthn' ? 'webAuthnPolicyRpId' : 'webAuthnPolicyPasswordlessRpId';

function validatePublicKey(value: unknown) {
  const text = string(value, 'WebAuthn public key', 8192);
  try {
    const bytes = Buffer.from(text, 'base64url');
    if (bytes.toString('base64url') !== text) throw Error();
    const key = decodeCredentialPublicKey(new Uint8Array(bytes));
    if (!(key instanceof Map) || !bytes.equals(isoCBOR.encode(key))) throw Error();
    const part = (id: number) => {
      const bytes = key.get(id);
      if (!(bytes instanceof Uint8Array) || !bytes.length) throw Error();
      return Buffer.from(bytes).toString('base64url');
    };
    const alg = key.get(3);
    const type = key.get(1);
    const curve = key.get(-1);
    // Accept only the public fields of the supported COSE keys.
    if (
      type === 2 &&
      key.size === 5 &&
      [
        [1, -7],
        [2, -35],
        [3, -36],
      ].some(([c, a]) => c === curve && a === alg)
    ) {
      createPublicKey({
        format: 'jwk',
        key: { kty: 'EC', crv: ['P-256', 'P-384', 'P-521'][curve - 1]!, x: part(-2), y: part(-3) },
      });
    } else if (type === 1 && key.size === 4 && curve === 6 && alg === -8) {
      createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: part(-2) } });
    } else if (type === 3 && key.size === 4 && [-257, -258, -259, -37, -38, -39].includes(alg)) {
      createPublicKey({ format: 'jwk', key: { kty: 'RSA', n: part(-1), e: part(-2) } });
    } else throw Error();
    return text;
  } catch {
    return fail(400, 'Invalid or unsupported WebAuthn public key');
  }
}

export function importWebAuthn(realm: Realm, kind: KeyKind, data: Data, hostname?: string) {
  const rp = realm[field(kind)];
  if (!rp && !hostname) fail(400, 'Set the WebAuthn relying party ID or KC_HOSTNAME before import');
  const { rpID } = webAuthnPolicy(realm, hostname ?? 'https://' + rp, kind);
  const credentialId = string(data.credentialId, 'WebAuthn credential ID', 1364);
  const raw = Buffer.from(credentialId, 'base64');
  if (raw.length < 1 || raw.length > 1023 || raw.toString('base64') !== credentialId)
    fail(400, 'Invalid WebAuthn credential ID');
  const external_id = raw.toString('base64url');
  const aaguid = string(data.aaguid, 'AAGUID').toLowerCase();
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(aaguid))
    fail(400, 'Invalid authenticator identifier');
  const counter = data.counter;
  if (typeof counter !== 'number' || !Number.isSafeInteger(counter) || counter < 0 || counter > 0xffffffff)
    fail(400, 'Invalid WebAuthn counter');
  const transports = strings(data.transports ?? []);
  if (transports.some((t) => !/^[a-z0-9-]{1,40}$/.test(t))) fail(400, 'Invalid WebAuthn transport');
  return {
    lookup: keyLookup(rpID, external_id),
    rp_id: rpID,
    external_id,
    public_key: validatePublicKey(data.credentialPublicKey),
    aaguid,
    counter,
    transports: JSON.stringify(transports),
    backed_up: false,
    device_type: 'unknown',
  };
}

export interface KeyRow {
  rp_id: string;
  external_id: string;
  public_key: string;
  counter: number | string;
  aaguid: string;
  transports: string;
}
export function webAuthnRecord(key: KeyRow, metadata: string) {
  const { attestationStatementFormat } = JSON.parse(metadata);
  return JSON.stringify({
    aaguid: key.aaguid,
    credentialId: Buffer.from(key.external_id, 'base64url').toString('base64'),
    counter: Number(key.counter),
    credentialPublicKey: key.public_key,
    attestationStatementFormat: attestationStatementFormat ?? 'none',
    transports: JSON.parse(key.transports),
  });
}
export function exportWebAuthn(realm: Data, kind: KeyKind, key: KeyRow, metadata: string) {
  if (!key.rp_id) fail(400, 'Missing WebAuthn credential');
  // The Java credential has no RP ID. Preserve the binding in the exported policy.
  const policy = field(kind);
  if (realm[policy] && realm[policy] !== key.rp_id)
    fail(400, 'Conflicting WebAuthn relying party IDs in realm');
  realm[policy] = key.rp_id;
  return { credentialData: webAuthnRecord(key, metadata), secretData: '{}' };
}
