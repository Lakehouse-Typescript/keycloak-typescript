import type { FastifyRequest } from 'fastify';
import type { OtpEvidence } from '../authentication/conditional-otp.js';
import { attributeOverride } from '../ldap/ldap-validation.js';
import { lookupRole } from '../admin/role-reference.js';
import { levelConfig, levelProvider, type Assurance } from '../authentication/assurance.js';
import type { Flow, Step } from './flows.js';
import { RE2JS } from 're2js';
import { fail } from '../http.js';
import type { Directory, User } from '../model.js';
import { attributeSources } from '../claims/scopes.js';
import { isOrganizationScope } from '../admin/organization-claims.js';

export const conditions = new Set([
  levelProvider,
  'conditional-user-configured',
  'conditional-credential',
  'conditional-user-role',
  'conditional-user-attribute',
  'conditional-client-scope',
  'conditional-sub-flow-executed',
]);

export class FlowDenied extends Error {
  constructor(
    readonly userId: string,
    message: string,
  ) {
    super(message);
  }
}
export interface LoginContext {
  dir: Directory;
  user: User;
  scope: string;
  startedBranches: string[];
  request?: FastifyRequest | undefined;
  otpEvidence?: OtpEvidence | undefined;
  assurance?: Assurance | undefined;
}

const enabled = (v?: string) => v?.toLowerCase() === 'true';

export function activeSteps(flow: Flow) {
  return flow.steps.filter((s) => s.requirement !== 'DISABLED' && !conditions.has(s.providerId ?? ''));
}

export async function matchesBranch(
  context: LoginContext,
  flow: Flow,
  config: (step: Step) => Record<string, string> | undefined,
  used: Set<string>,
  configured: (step: Step) => boolean,
  successful: ReadonlySet<string>,
) {
  const predicates = flow.steps.filter(
    (s) => s.requirement !== 'DISABLED' && conditions.has(s.providerId ?? ''),
  );
  if (!predicates.length) return false;
  for (const step of predicates) {
    if (step.providerId === levelProvider) {
      if (!context.assurance) fail(400, 'Authentication level unavailable');
      const { level } = levelConfig(config(step));
      const { level: current, requested } = context.assurance;
      if (current >= 0 && (requested < level || current >= level)) return false;
    } else if (step.providerId === 'conditional-user-configured') {
      const children = activeSteps(flow).filter((s) => !s.flow);
      const required = children.filter((s) => s.requirement === 'REQUIRED');
      if (required.length ? !required.every(configured) : children.length && !children.some(configured))
        return false;
    } else if (step.providerId === 'conditional-sub-flow-executed') {
      const settings = config(step);
      if (
        !settings ||
        successful.has(settings.flow_to_check ?? '') !== (settings.check_result !== 'not-executed')
      )
        return false;
    } else if (!(await matchesCondition(context, step.providerId!, config(step) ?? {}, used))) return false;
  }
  return true;
}

async function matchesCondition(
  context: LoginContext,
  kind: string,
  c: Record<string, string>,
  used: Set<string>,
) {
  const { dir, user, scope } = context;
  switch (kind) {
    case 'conditional-credential': {
      const types = [...used].filter((t) => t !== 'identity-provider');
      const names = (c.credentials ?? '').split(/##|[,\s]+/);
      const matched = (types.length ? types : ['none']).some((t) => names.includes(t));
      return matched === enabled(c.included ?? c.include);
    }
    case 'conditional-client-scope': {
      const name = c.client_scope;
      if (!name || !(await dir.byName('scope', name))) return false;
      const requested = scope.split(' ');
      const present =
        name === 'organization'
          ? dir.realm.organizationsEnabled && requested.some(isOrganizationScope)
          : requested.includes(name);
      return present !== enabled(c.negate);
    }
    case 'conditional-user-role': {
      if (!c.condUserRole) return false;
      const role = await lookupRole(dir, c.condUserRole);
      return !!role && (await dir.roles(user.id)).some((r) => r.id === role.id) !== enabled(c.negate);
    }
    case 'conditional-user-attribute': {
      const name = c.attribute_name;
      if (!name || c.attribute_expected_value === undefined) fail(400, 'Missing attribute condition');
      const override = attributeOverride(user, name);
      const values = enabled(c.include_group_attributes)
        ? await attributeSources(dir, user).values(name, true)
        : override !== undefined
          ? [override]
          : Object.hasOwn(user.attributes, name)
            ? [...user.attributes[name]!]
            : [];
      if (
        override === undefined &&
        (name === 'username' || name === 'email' || name === 'firstName' || name === 'lastName')
      ) {
        const field = user[name];
        if (typeof field === 'string') values.push(field);
      }
      let pattern: RE2JS | undefined;
      if (enabled(c.regex)) {
        try {
          pattern = RE2JS.compile(c.attribute_expected_value);
        } catch {
          fail(400, 'Invalid attribute expression');
        }
      }
      return (
        values.some((v) => (pattern ? pattern.matches(v) : v === c.attribute_expected_value)) !==
        enabled(c.not)
      );
    }
    default:
      return fail(400, 'Unknown authentication condition');
  }
}
