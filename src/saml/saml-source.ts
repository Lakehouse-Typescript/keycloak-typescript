import { createHash } from 'node:crypto';

// SAML type 0x0004 defines SourceID as the SHA-1 digest of the UTF-8 entity ID.
export function samlSource(entity: string) {
  return createHash('sha1').update(entity).digest();
}
