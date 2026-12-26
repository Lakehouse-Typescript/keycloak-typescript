import { fail, string } from './http.js';
import type { User } from './model.js';

function policy(id: string, displayName: string, defaultValue?: number, configType = 'int') {
  return {
    id,
    displayName,
    multipleSupported: false,
    ...(defaultValue === undefined ? {} : { configType, defaultValue: String(defaultValue) }),
  };
}
export const passwordPolicies = [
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
function rules(value: string) {
  const result = new Map<string, number>();
  if (!value) return result;
  for (const part of value.split(/\s+and\s+/)) {
    const match = /^([a-zA-Z]+)(?:\((-1|\d*)\))?$/.exec(part);
    const definition = passwordPolicies.find((p) => p.id === match?.[1]);
    if (!definition || result.has(definition.id)) fail(400, 'Unsupported or repeated password policy');
    if (!definition.defaultValue && match?.[2]) fail(400, 'Unexpected password policy value');
    const count = Number(match?.[2] || definition.defaultValue || 0);
    const lifetime = lifetimePolicies.has(definition.id);
    const maximum = lifetime || definition.id === 'maxAuthAge' ? 2147483647 : 4096;
    if (!Number.isSafeInteger(count) || count > maximum || (count < 0 && !lifetime))
      fail(400, 'Invalid password policy value');
    result.set(definition.id, count);
  }
  // Keycloak uses -1 for a disabled rule. Zero still checks the current password.
  for (const id of lifetimePolicies) if (result.get(id) === -1) result.delete(id);
  return result;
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
  const value = string(raw, 'passwordPolicy', 4096).trim();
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
export function passwordProblem(value: string, user: Pick<User, 'username' | 'email'>, policy: string) {
  for (const [id, limit] of rules(policy)) {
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
