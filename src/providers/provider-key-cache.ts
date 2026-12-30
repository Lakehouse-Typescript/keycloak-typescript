import { federation } from '../broker/federated-config.js';
import { clearSamlKeys } from '../saml/saml-key-source.js';
import type { getJwksCache } from 'openid-client';
import type { Provider } from './providers.js';
import type { Tokens } from '../oidc/tokens.js';
import { now } from '../http.js';

type KeyCache = NonNullable<ReturnType<typeof getJwksCache>>;
// Each server owns its origin set. Keep the cached verifier inputs scoped to the same server.
const caches = new WeakMap<ReadonlySet<string>, Map<string, KeyCache>>();
export function providerKeyCache(
  tokens: Tokens,
  provider: Provider,
  url: string,
  value?: KeyCache,
): KeyCache | undefined {
  const id = JSON.stringify([tokens.realm.id, provider.internalId, provider.config.issuer, url]);
  const origins = tokens.identityProviderOrigins;
  let cache = caches.get(origins);
  if (value) {
    if (!cache) caches.set(origins, (cache = new Map()));
    cache.delete(id);
    if (cache.size >= 128) cache.delete(cache.keys().next().value!);
    cache.set(id, value);
  }
  const entry = cache?.get(id);
  if (entry && now() - entry.uat < 300) return entry;
  cache?.delete(id);
  return undefined;
}

const clusters = new WeakMap<ReadonlySet<string>, Map<string, { url: string; uat: number }>>();
export async function kubernetesKeys(tokens: Tokens, p: Provider, reload = false): Promise<Provider> {
  const c = p.config,
    issuer = c.issuer!;
  const origins = tokens.identityProviderOrigins;
  const metadata = federation(tokens.db).clusters;
  metadata.checkIssuer(issuer, tokens.realm.realm);
  const id = JSON.stringify([tokens.realm.id, p.internalId, issuer]);
  let cache = clusters.get(origins);
  if (!cache) clusters.set(origins, (cache = new Map()));
  const prior = cache.get(id);
  let jwksUrl = c.jwksUrl;
  if (!jwksUrl) {
    if (!reload && prior && now() - prior.uat < 300) jwksUrl = prior.url;
    else {
      const source = await metadata.discover(tokens.realm.realm, issuer, issuer);
      jwksUrl = source.jwksUrl;
      cache.delete(id);
      if (cache.size >= 128) cache.delete(cache.keys().next().value!);
      cache.set(id, { url: jwksUrl, uat: now() });
    }
  }
  return { ...p, config: { issuer, jwksUrl, useJwksUrl: 'true' } };
}

// Apply invalidation after the admin operation and its audit event have committed.
export class KeyCacheReset {
  constructor(private readonly realm: string) {}
  apply(providers: ReadonlySet<string>, clients: ReadonlySet<string>) {
    const discovery = clusters.get(providers);
    if (discovery)
      for (const id of discovery.keys()) if (JSON.parse(id)[0] === this.realm) discovery.delete(id);
    const cache = caches.get(providers);
    if (cache) for (const id of cache.keys()) if (JSON.parse(id)[0] === this.realm) cache.delete(id);
    clearSamlKeys(providers, this.realm);
    clearSamlKeys(clients, this.realm);
  }
}
