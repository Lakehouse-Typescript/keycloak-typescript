import { RE2JS } from 're2js';
import { claimValue, samlValues, type BrokerMapper } from './broker-mappers.js';
import { fail } from '../http.js';
import type { Data } from '../model.js';
import type { Provider } from '../providers/providers.js';

export type VerifiedClaims = { access: Data | undefined; id: Data };
export const externalRoleMapper = 'keycloak-oidc-role-to-role-idp-mapper';
export function usesAccessToken(provider: Provider) {
  return (
    provider.providerId === 'keycloak-oidc' || provider.config.isAccessTokenJWT?.toLowerCase() === 'true'
  );
}

export function brokerLookup(p: Provider, claims: Data, tokens?: VerifiedClaims) {
  const saml = p.providerId === 'saml';
  const verifiedAccess = p.providerId === 'keycloak-oidc' ? tokens?.access : undefined;
  return (key: string) =>
    saml
      ? samlValues(claims, key)
      : ((verifiedAccess && claimValue(verifiedAccess, key)) ??
        (tokens && claimValue(tokens.id, key)) ??
        claimValue(claims, key));
}
export function matches(actual: unknown, expected: string, pattern?: RE2JS): boolean {
  if (Array.isArray(actual)) return actual.some((v) => matches(v, expected, pattern));
  if (typeof actual !== 'string' && typeof actual !== 'boolean' && typeof actual !== 'number') return false;
  if (pattern) return pattern.matches(String(actual));
  if (typeof actual === 'boolean') return expected.toLowerCase() === String(actual);
  if (typeof actual === 'number')
    return /^[-+]?(?:\d+\.?\d*|\.\d+)(?:[Ee][-+]?\d+)?$/.test(expected) && Number(expected) === actual;
  return actual === expected;
}

export function conditions(
  config: BrokerMapper['config'],
  saml: boolean,
): { key: string; test: (actual: unknown) => boolean }[] {
  const raw = config[saml ? 'attributes' : 'claims'];
  if (!raw) return [];
  const regex = config[saml ? 'are.attribute.values.regex' : 'are.claim.values.regex'] === 'true';
  try {
    const pairs: unknown = JSON.parse(raw);
    if (
      !Array.isArray(pairs) ||
      pairs.some(
        (item) => !item || typeof item.key !== 'string' || !item.key || typeof item.value !== 'string',
      )
    )
      return [];
    return pairs.map(({ key, value }) => {
      const pattern = regex ? RE2JS.compile(value) : undefined;
      return { key, test: (actual: unknown) => matches(actual, value, pattern) };
    });
  } catch {
    fail(400, 'Invalid identity provider mapper conditions');
  }
}
