import { RE2JS } from 're2js';
import type { DB } from '../database.js';
import { passwordList } from './password-denylist.js';
import { hashPolicy } from './password-hash.js';
import { fail, string } from '../http.js';
import type { User } from '../model.js';

function policy(id: string, displayName: string, defaultValue?: number | string, configType = 'int') {
  return {
    id,
    displayName,
    multipleSupported: false,
    ...(defaultValue === undefined ? {} : { configType, defaultValue: String(defaultValue) }),
  };
}
export const passwordPolicies = [
  { ...policy('regexPattern', 'Regular Expression', '', 'String'), multipleSupported: true },
  policy('passwordBlacklist', 'Password Blacklist', '', 'String'),
  policy('hashAlgorithm', 'Hashing Algorithm', 'argon2', 'String'),
  policy('hashIterations', 'Hashing Iterations', -1),
  policy('passwordHistory', 'Not Recently Used', 3),
  policy('passwordAge', 'Not Recently Used (In Days)', 30),
  policy('forceExpiredPasswordChange', 'Expire Password', 365, 'String'),
  policy('maxAuthAge', 'Maximum Authentication Age', 300),
  policy('recoveryCodesWarningThreshold', 'Recovery Codes Warning Threshold', 4),
  policy('length', 'Minimum Length', 8),
  policy('maxLength', 'Maximum Length', 64),
  policy('lowerCase', 'Lowercase Characters', 1),
  policy('upperCase', 'Uppercase Characters', 1),
  policy('digits', 'Digits', 1),
  policy('specialChars', 'Special Characters', 1),
  policy('notUsername', 'Not Username'),
  policy('notEmail', 'Not Email'),
  policy('notContainsUsername', 'Not Contains Username'),
];

const lifetimePolicies = new Set(['passwordHistory', 'passwordAge', 'forceExpiredPasswordChange']);
function parseRules(value: string) {
  const result = new Map<string, number>();
  let algorithm: string | undefined;
  let pattern: RE2JS | undefined, blacklist: string | undefined;
  for (const part of value ? value.split(/\s+and\s+/) : []) {
    const match = /^([a-zA-Z]+)(?:\((.*)\))?$/s.exec(part);
    if (match?.[1] === 'regexPattern') {
      if (!match[2]?.trim()) fail(400, 'Expected a password pattern');
      try {
        pattern = RE2JS.compile(match[2]);
      } catch {
        fail(400, 'Invalid or unsupported password pattern');
      }
      continue;
    }
    if (match?.[1] === 'passwordBlacklist') {
      if (blacklist || !match[2]?.trim()) fail(400, 'Expected a single password list');
      blacklist = match[2].trim();
      continue;
    }
    const definition = passwordPolicies.find((p) => p.id === match?.[1]);
    if (!definition || result.has(definition.id)) fail(400, 'Unsupported or repeated password policy');
    if (definition.id === 'hashAlgorithm') {
      if (algorithm || !match?.[2]) fail(400, 'Expected one password hashing provider');
      algorithm = match[2];
      continue;
    }
    if (match?.[2] && !/^(?:-1|\d+)$/.test(match[2])) fail(400, 'Invalid password policy value');
    if (!definition.defaultValue && match?.[2]) fail(400, 'Unexpected password policy value');
    const count = Number(match?.[2] || definition.defaultValue || 0);
    if (definition.id === 'hashIterations') {
      result.set(definition.id, count);
      continue;
    }
    const lifetime = lifetimePolicies.has(definition.id);
    const maximum = lifetime || definition.id === 'maxAuthAge' ? 2147483647 : 4096;
    if (!Number.isSafeInteger(count) || count > maximum || (count < 0 && !lifetime))
      fail(400, 'Invalid password policy value');
    result.set(definition.id, count);
  }
  // Keycloak uses -1 for a disabled rule. Zero still checks the current password.
  for (const id of lifetimePolicies) if (result.get(id) === -1) result.delete(id);
  const hashing = hashPolicy(algorithm ?? 'argon2', result.get('hashIterations'));
  result.delete('hashIterations');
  return { limits: result, hashing, pattern, blacklist };
}
export function passwordHashPolicy(value: string) {
  return parseRules(value).hashing;
}
function rules(value: string) {
  return parseRules(value).limits;
}
const day = 86400000;
export function reusePolicy(policy: string) {
  const parsed = rules(policy);
  const count = parsed.get('passwordHistory'),
    days = parsed.get('passwordAge');
  return {
    enabled: count !== undefined || days !== undefined,
    previous: Math.max(0, (count ?? 0) - 1),
    cutoff: days ? Date.now() - days * day : undefined,
  };
}
export function expiredPassword(policy: string, created: number | null) {
  const days = rules(policy).get('forceExpiredPasswordChange');
  return (
    days !== undefined && (created === null || Math.floor(Date.now() / 1000) * 1000 - created > days * day)
  );
}
export function passwordAuthAge(policy: string) {
  return rules(policy).get('maxAuthAge');
}
export function recoveryThreshold(policy: string) {
  return rules(policy).get('recoveryCodesWarningThreshold') ?? 4;
}
export function parsePasswordPolicy(raw: unknown) {
  if (raw == null || raw === '') return '';
  const source = string(raw, 'passwordPolicy', 4096).trim();
  // Keycloak's builder stores the last pattern at the first occurrence of its provider.
  const parts = source.split(/\s+and\s+/);
  const isPattern = (part: string) => part.startsWith('regexPattern(');
  const first = parts.findIndex(isPattern);
  const last = parts.reduce((at, part, index) => (isPattern(part) ? index : at), -1);
  let value = source;
  if (first !== last) {
    parts[first] = parts[last]!;
    value = parts.filter((part, index) => index === first || !isPattern(part)).join(' and ');
  }
  const parsed = rules(value);
  const maximum = parsed.get('maxLength') ?? 4096;
  const minimum = Math.max(
    parsed.get('length') ?? 0,
    ['upperCase', 'lowerCase', 'digits', 'specialChars'].reduce((sum, id) => sum + (parsed.get(id) ?? 0), 0),
  );
  if (!maximum || minimum > maximum) fail(400, 'Inconsistent password length requirements');
  return value;
}
const classes = new Map([
  ['upperCase', /\p{Uppercase}/u],
  ['lowerCase', /\p{Lowercase}/u],
  ['specialChars', /[^\p{Letter}\p{Decimal_Number}]/u],
  ['digits', /\p{Decimal_Number}/u],
]);
export async function validatePasswordLists(db: DB, policy: string) {
  const { blacklist } = parseRules(policy);
  if (blacklist) await passwordList(db, blacklist);
}
export async function passwordProblem(
  db: DB,
  value: string,
  user: Pick<User, 'username' | 'email'>,
  policy: string,
) {
  const { limits, pattern, blacklist } = parseRules(policy);
  if (pattern && !pattern.matches(value)) return 'Choose a password matching the required pattern.';
  if (blacklist && (await passwordList(db, blacklist)).check(value))
    return 'Choose a password outside the password denylist.';
  for (const [id, limit] of limits) {
    const pattern = classes.get(id);
    if (pattern) {
      // Java's providers count UTF-16 code units.
      let count = 0;
      for (let i = 0; i < value.length; i++) if (pattern.test(value[i]!)) count++;
      if (count < limit)
        return (
          'Minimum required ' +
          passwordPolicies.find((p) => p.id === id)!.displayName.toLowerCase() +
          ': ' +
          limit +
          '.'
        );
    }
    if (id === 'length' && value.length < limit) return 'Use at least ' + limit + ' characters.';
    if (id === 'maxLength' && value.length > limit) return 'Use at most ' + limit + ' characters.';
    if (id === 'notEmail' && value.toLowerCase() === user.email?.toLowerCase())
      return 'Choose a password different from your email.';
    if (id === 'notUsername' && value.toLowerCase() === user.username.toLowerCase())
      return 'Choose a password different from your username.';
    if (id === 'notContainsUsername' && value.toLowerCase().includes(user.username.toLowerCase()))
      return 'Choose a password without your username.';
  }
}
