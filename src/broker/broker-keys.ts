import { createPublicKey } from 'node:crypto';
import { createLocalJWKSet, type JWTVerifyGetKey } from 'jose';
import { readClientKeys } from '../clients/client-keys.js';
import { fail } from '../http.js';
import type { Provider } from '../providers/providers.js';
import { maxSize } from '../providers/remote-document.js';

export function providerSigningKeys(value: string) {
  return readClientKeys(value, { publicOnly: true }).filter(
    (k) => (!k.use || k.use === 'sig') && (!k.key_ops || k.key_ops.includes('verify')),
  );
}

export function pinnedProviderKeys(c: Provider['config']): JWTVerifyGetKey | undefined {
  const value = c.publicKeySignatureVerifier?.trim();
  if (c.useJwksUrl === 'true' || (c.useJwksUrl !== 'false' && !value)) return;
  if (!value || value.length > maxSize) fail(400, 'Missing or oversized provider key');
  try {
    if (value.startsWith('{')) {
      const keys = providerSigningKeys(value);
      if (!keys.length) throw Error();
      return createLocalJWKSet({ keys });
    }
    const der = value
      .replace(/^-----BEGIN PUBLIC KEY-----([\s\S]+)-----END PUBLIC KEY-----$/, '$1')
      .replace(/\s/g, '');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(der)) throw Error();
    const bytes = Buffer.from(der, 'base64');
    if (bytes.toString('base64').replace(/=+$/, '') !== der.replace(/=+$/, '')) throw Error();
    const key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
    if (!key.export({ format: 'der', type: 'spki' }).equals(bytes)) throw Error();
    if (key.asymmetricKeyType === 'rsa' && (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048)
      throw Error();
    if (!['rsa', 'ec', 'ed25519'].includes(key.asymmetricKeyType ?? '')) throw Error();
    const kid = c.publicKeySignatureVerifierKeyId?.trim();
    return async (header) => {
      if (kid && header.kid !== kid) throw Error('Unexpected provider key ID');
      return key;
    };
  } catch {
    fail(400, 'Invalid provider verification key');
  }
}

// Public provider settings are visible to administrators and in exported realms.
export function validateProviderKeys(c: Provider['config']) {
  const value = c.publicKeySignatureVerifier?.trim();
  if (value) pinnedProviderKeys({ ...c, useJwksUrl: 'false' });
  if (c.validateSignature === 'true') {
    if (c.useJwksUrl === 'true' && !c.jwksUrl?.trim()) fail(400, 'Missing provider JWKS URL');
    if (c.useJwksUrl !== 'true' && !value) fail(400, 'Missing provider public key');
  }
}
