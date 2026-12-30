import { fail } from '../http.js';
import type { Data } from '../model.js';

export function claimPath(path: string) {
  // An escaped dot belongs to the name of a single claim.
  return path.split(/(?<!\\)\./).map((s) => s.replaceAll('\\.', '.'));
}

export const protectedClaims = new Set([
  '__proto__',
  'prototype',
  'constructor',
  'iat',
  'exp',
  'nbf',
  'jti',
  'sub',
  'iss',
  'azp',
  'aud',
  'scope',
  'sid',
  'session_state',
  'typ',
  'acr',
  'amr',
  'auth_time',
  'nonce',
  'at_hash',
  'authorization',
  'resource_server',
  'resource_audience',
  'reuse_id',
  'aud_x',
  'realm_access',
  'resource_access',
  'cnf',
]);
export type Output = 'lightweight' | 'access' | 'id' | 'userinfo' | 'introspection' | 'response';
export function includeClaim(config: Record<string, string>, target: Output) {
  if (target === 'lightweight') return config['lightweight.claim'] === 'true';
  if (target === 'response') return config['access.tokenResponse.claim'] === 'true';
  const setting = config[target + '.token.claim'];
  if (setting !== undefined) return setting === 'true';
  if (target === 'userinfo') return config['id.token.claim'] === 'true';
  if (target === 'introspection') return config['access.token.claim'] === 'true';
  return false;
}

const unsafeKeys = new Set(['__proto__', 'constructor', 'prototype']);
function convert(value: unknown, type?: string): unknown {
  if (typeof value !== 'string')
    return type === 'String' && typeof value === 'boolean' ? String(value) : value;
  if (type === 'boolean') return value.toLowerCase() === 'true';
  if (type === 'int' || type === 'long') {
    const number = Number(value);
    if (
      !/^[-+]?\d+$/.test(value) ||
      !Number.isSafeInteger(number) ||
      (type === 'int' && (number < -2147483648 || number > 2147483647))
    )
      return;
    return number;
  }
  if (type === 'JSON') {
    try {
      return JSON.parse(value);
    } catch {
      return;
    }
  }
  return value;
}

// Never let a path traverse an inherited property or change a token's reserved fields.
// Copy each parent because the existing value may belong to another mapper.
export function writeClaim(
  target: Data,
  path: string[],
  value: unknown,
  type?: string,
  { strict, preserve }: { strict?: boolean; preserve?: boolean } = {},
) {
  if (!path.length || path.some((k) => !k || unsafeKeys.has(k)) || protectedClaims.has(path[0]!)) return;
  const converted = Array.isArray(value) ? value.map((item) => convert(item, type)) : convert(value, type);
  if (converted === undefined) {
    if (strict) fail(400, 'Invalid session claim');
    return;
  }
  let node = target;
  for (const key of path.slice(0, -1)) {
    const prior = Object.hasOwn(node, key) ? node[key] : undefined;
    if (prior !== undefined && (!prior || typeof prior !== 'object' || Array.isArray(prior))) return;
    node = node[key] = { ...(prior as Data | undefined) };
  }
  const key = path.at(-1)!;
  if (!preserve || !Object.hasOwn(node, key)) node[key] = converted;
}
