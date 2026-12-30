import { createLocalJWKSet, errors, type JWTVerifyGetKey } from 'jose';
import { pinnedProviderKeys } from '../broker/broker-keys.js';
import { providerKeyCache } from './provider-key-cache.js';
import { reloadProviderKeys } from './provider-metadata.js';
import type { Provider } from './providers.js';
import type { Tokens } from '../oidc/tokens.js';

// Only server-configured key sources participate in verification. A new kid can
// trigger a reload, while a failed signature with a known key cannot.
export function providerVerifier(tokens: Tokens, p: Provider): JWTVerifyGetKey | undefined {
  const c = p.config;
  const pinned = pinnedProviderKeys(c);
  if (pinned) return pinned;
  const local = URL.parse(c.issuer ?? '')?.origin === new URL(tokens.issuer).origin;
  const address = c.jwksUrl || (local ? c.issuer + '/protocol/openid-connect/certs' : undefined);
  if (!address || c.useJwksUrl === 'false') return;
  const url = new URL(address).href;
  return async (header, jws) => {
    const cached = providerKeyCache(tokens, p, url);
    if (cached) {
      try {
        return await createLocalJWKSet(cached.jwks)(header, jws);
      } catch (e) {
        if (!(e instanceof errors.JWKSNoMatchingKey)) throw e;
      }
    }
    const source = { ...p, config: { ...c, jwksUrl: url, useJwksUrl: 'true' } };
    if (!(await reloadProviderKeys(tokens, source))) throw Error('Provider verification keys unavailable');
    const keys = providerKeyCache(tokens, p, url);
    if (!keys) throw Error('Missing provider verification key');
    return createLocalJWKSet(keys.jwks)(header, jws);
  };
}
