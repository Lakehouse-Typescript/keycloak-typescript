import { RE2JS } from 're2js';
import type { Data } from '../model.js';
import type { Provider } from '../providers/providers.js';
import { fail } from '../http.js';

// Java exposes the additional ID token claims to the filter, excluding the JWT envelope.
const registered = new Set(['jti', 'exp', 'nbf', 'iat', 'iss', 'aud', 'sub', 'typ', 'azp']);

export function claimFilter(c: Provider['config']) {
  if (c.filteredByClaim?.toLowerCase() !== 'true') return;
  const name = c.claimFilterName;
  const expression = c.claimFilterValue ?? '';
  if (!name || name.length > 512 || expression.length > 4096) fail(400, 'Invalid provider claim filter');
  try {
    const pattern = RE2JS.compile(expression);
    return (token: Data) => {
      if (registered.has(name) || !Object.hasOwn(token, name)) return false;
      const value = token[name];
      const values = Array.isArray(value) ? value : [value];
      return values.some(
        (item) =>
          (typeof item === 'string' || typeof item === 'boolean' || typeof item === 'number') &&
          pattern.matches(String(item)),
      );
    };
  } catch {
    fail(400, 'Invalid provider claim filter expression');
  }
}

function address(value: unknown) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}
function verdict(value: unknown) {
  if (value == null) return;
  return value === true || (typeof value === 'string' && value.toLowerCase() === 'true');
}

// Select the profile separately so a name fallback does not create new mapper inputs.
export function oidcProfile(id: Data, info: Data | undefined) {
  const names = info ?? id;
  const fromInfo = info?.email != null;
  const email = address(fromInfo ? info.email : id.email);
  let verified = fromInfo ? verdict(info.email_verified) : undefined;
  if (verified === undefined && email && (id.email == null || email === address(id.email)))
    verified = verdict(id.email_verified);
  let first = names.given_name;
  let last = names.family_name;
  if (first == null && last == null && typeof names.name === 'string') {
    const split = names.name.lastIndexOf(' ');
    first = split < 0 ? names.name : names.name.slice(0, split);
    if (split >= 0) last = names.name.slice(split + 1);
  }
  return {
    preferred_username: names.preferred_username || email || id.sub,
    given_name: first,
    family_name: last,
    email,
    email_verified: verified,
  };
}

export function emailTrust(provider: Provider, profile: Data, selected: unknown) {
  const email = address(selected);
  if (!email || !provider.trustEmail) return { trusted: false, explicit: false };
  if (provider.providerId === 'saml') return { trusted: true, explicit: false };
  if (email !== address(profile.email)) return { trusted: false, explicit: false };
  return { trusted: profile.email_verified !== false, explicit: profile.email_verified !== undefined };
}
