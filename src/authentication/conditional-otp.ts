import type { FastifyRequest } from 'fastify';
import { RE2JS } from 're2js';
import { digest, fail } from '../http.js';
import { attributeOverride } from '../ldap/ldap-validation.js';
import type { Directory, User } from '../model.js';
import { trustedProxy } from '../certificates/proxy-trust.js';
import { lookupRole } from '../admin/role-reference.js';

export const conditionalOtp = 'auth-conditional-otp-form';
export const otpProperties = [
  {
    name: 'otpControlAttribute',
    label: 'OTP control User Attribute',
    type: 'String',
    helpText: 'Read the first value of this user attribute. Use force to require OTP or skip to continue.',
  },
  {
    name: 'skipOtpRole',
    label: 'Skip OTP for Role',
    type: 'Role',
    helpText: 'Users with this role can continue without an OTP.',
  },
  {
    name: 'forceOtpRole',
    label: 'Force OTP for Role',
    type: 'Role',
    helpText: 'Users with this role must supply an OTP.',
  },
  {
    name: 'noOtpRequiredForHeaderPattern',
    label: 'Skip OTP for Header',
    type: 'String',
    defaultValue: '',
    helpText:
      'Match a complete header from a trusted proxy. Enable proxy headers and specify trusted proxy addresses.',
  },
  {
    name: 'forceOtpForHeaderPattern',
    label: 'Force OTP for Header',
    type: 'String',
    defaultValue: '',
    helpText: 'Require OTP for a matching request header.',
  },
  {
    name: 'defaultOtpOutcome',
    label: 'Fallback OTP handling',
    type: 'List',
    options: ['skip', 'force'],
    helpText: 'Choose the outcome when all earlier checks abstain. The default is force.',
  },
];

type Settings = Record<string, string>;
export function otpPolicies(configs: readonly { config: Settings }[]) {
  return configs
    .map((c) => c.config)
    .filter((config) => otpProperties.some((p) => Object.hasOwn(config, p.name)));
}

type Vote = 'force' | 'skip' | 'abstain';
export interface OtpEvidence {
  selectedOtp?: string;
  otpHeaderVotes?: Record<string, Vote>;
}

function compile(value?: string) {
  if (!value) return;
  try {
    return RE2JS.compile(value, RE2JS.CASE_INSENSITIVE | RE2JS.DOTALL);
  } catch {
    fail(400, 'Invalid conditional OTP header expression');
  }
}

export function validateOtpConfig(config: Settings) {
  compile(config.noOtpRequiredForHeaderPattern);
  compile(config.forceOtpForHeaderPattern);
}

function matches(req: FastifyRequest, expression?: string) {
  const pattern = compile(expression);
  if (!pattern) return false;
  const headers = req.raw.rawHeaders;
  for (let i = 0; i + 1 < headers.length; i += 2) {
    if (pattern.matches(headers[i]!.trim() + ': ' + headers[i + 1]!.trim())) return true;
  }
  return false;
}

// Subsequent consent pages and device polling may use different connections.
// Bind the original header decision to this account and rule, never the header values.
function headerVote(
  user: User,
  stepId: string,
  c: Settings,
  request?: FastifyRequest,
  evidence?: OtpEvidence,
): Vote {
  if (!c.noOtpRequiredForHeaderPattern && !c.forceOtpForHeaderPattern) return 'abstain';
  const key = digest(
    JSON.stringify([user.id, stepId, c.noOtpRequiredForHeaderPattern, c.forceOtpForHeaderPattern]),
  );
  const prior = evidence?.otpHeaderVotes?.[key];
  if (prior) return prior;
  if (!request) return 'force';
  const decision =
    trustedProxy(request) && matches(request, c.noOtpRequiredForHeaderPattern)
      ? 'skip'
      : matches(request, c.forceOtpForHeaderPattern)
        ? 'force'
        : 'abstain';
  if (evidence) (evidence.otpHeaderVotes ??= {})[key] = decision;
  return decision;
}

function attributeVote(user: User, name?: string): Vote {
  if (!name) return 'abstain';
  const value =
    attributeOverride(user, name) ??
    (Object.hasOwn(user.attributes, name) ? user.attributes[name]?.[0] : undefined) ??
    (name === 'username' || name === 'email' || name === 'firstName' || name === 'lastName'
      ? user[name]
      : undefined);
  const first = value?.trim();
  return first === 'force' || first === 'skip' ? first : 'abstain';
}

export async function requiresOtp(
  dir: Directory,
  user: User,
  stepId: string,
  settings: Settings | undefined,
  request?: FastifyRequest,
  evidence?: OtpEvidence,
  enrollmentConfigs?: readonly Settings[],
) {
  let roles: Set<string> | undefined;
  async function member(name?: string) {
    if (!name) return false;
    const role = await lookupRole(dir, name);
    if (!role) return false;
    roles ??= new Set((await dir.roles(user.id)).map((r) => r.id));
    return roles.has(role.id);
  }
  async function votes(c: Settings, enrolling: boolean) {
    const attribute = attributeVote(user, c.otpControlAttribute);
    if (attribute === 'force' || (!enrolling && attribute === 'skip')) return attribute === 'force';
    const role = (await member(c.skipOtpRole))
      ? 'skip'
      : (await member(c.forceOtpRole))
        ? 'force'
        : 'abstain';
    if (role === 'force' || (!enrolling && role === 'skip')) return role === 'force';
    const header = headerVote(user, stepId, c, request, evidence);
    if (header === 'force') return true;
    if (header === 'skip' || role === 'skip' || attribute === 'skip') return false;
    return c.defaultOtpOutcome !== 'skip';
  }
  if (!enrollmentConfigs) return votes(settings ?? {}, false);
  // Java schedules first-time setup when any realm OTP configuration requires it.
  if (!enrollmentConfigs.length) return true;
  for (const policy of enrollmentConfigs) if (await votes(policy, true)) return true;
  return false;
}
