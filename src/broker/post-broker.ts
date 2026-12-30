import { passwordlessProvider } from '../authentication/passkey-flow.js';
import type { FastifyRequest } from 'fastify';
import {
  conditionalOtp,
  otpPolicies,
  requiresOtp,
  type OtpEvidence,
} from '../authentication/conditional-otp.js';
import { beginEvaluation, levelCondition, recordLevel, type Assurance } from '../authentication/assurance.js';
import { sessionLimiter, sessionLimit, type SessionLimit } from '../sessions/session-count.js';
import { recoveryProvider, recoveryType } from '../authentication/recovery-config.js';
import { conditions, matchesBranch, activeSteps } from '../browser/flow-conditions.js';
import { fail } from '../http.js';
import {
  orderedMethods,
  steps,
  type FactorChallenge,
  type FactorMethod,
  type Authentication,
  type FactorType,
  type Flow,
  type Step,
} from '../browser/flows.js';
import type { Directory, User } from '../model.js';

const allowAccess = 'allow-access-authenticator';
const denyAccess = 'deny-access-authenticator';
const factors = new Map<string, FactorType>([
  ['auth-otp-form', 'otp'],
  [conditionalOtp, 'otp'],
  [recoveryProvider, recoveryType],
  ['webauthn-authenticator', 'webauthn'],
  [passwordlessProvider, 'webauthn-passwordless'],
]);
export function postBrokerFlow(state: Authentication, alias?: string) {
  if (!alias) return;
  const flow = state.flows.find((f) => f.alias === alias);
  if (!flow || flow.providerId !== 'basic-flow') fail(400, 'Post login flow unavailable');
  const configs: Record<string, Record<string, string>> = Object.create(null);
  function validate(group: Flow, conditional: boolean) {
    const active = group.steps.filter((s) => s.requirement !== 'DISABLED');
    for (const step of active) {
      if (step.flow && !step.providerId && step.flow.providerId === 'basic-flow') {
        validate(step.flow, step.requirement === 'CONDITIONAL');
        continue;
      }
      const kind = step.providerId ?? '';
      if (
        step.flow ||
        !(
          factors.has(kind) ||
          kind === sessionLimiter ||
          kind === allowAccess ||
          kind === denyAccess ||
          (conditional && conditions.has(kind))
        )
      )
        fail(400, 'Unsupported post login execution');
      if (step.configId) {
        const entry = state.configs.find((c) => c.id === step.configId);
        if (!entry) fail(400, 'Missing post login configuration');
        configs[step.id] = entry.config;
      }
    }
    if (
      !active.some(
        (s) =>
          s.flow ||
          factors.has(s.providerId ?? '') ||
          s.providerId === sessionLimiter ||
          s.providerId === allowAccess ||
          s.providerId === denyAccess,
      )
    )
      fail(400, 'Post login flow has no active authenticator');
    if (conditional && !active.some((s) => conditions.has(s.providerId ?? '')))
      fail(400, 'Missing post login condition');
  }
  validate(flow, false);
  const enrollment = steps(flow, true).some(({ step }) => step.providerId === conditionalOtp)
    ? otpPolicies(state.configs)
    : undefined;
  return { flow, configs, enrollment };
}
type Plan = NonNullable<ReturnType<typeof postBrokerFlow>>;
export async function postBrokerFactor(
  dir: Directory,
  user: User,
  plan: Plan,
  configured: Set<string>,
  used: Set<string>,
  startedBranches: string[],
  completedMethods: string[],
  limits?: SessionLimit[],
  scope = '',
  assurance?: Assurance,
  request?: FastifyRequest,
  evidence?: OtpEvidence,
) {
  const successful = new Set<string>();
  if (assurance) beginEvaluation(assurance);
  const kind = (step: Step) => factors.get(step.providerId ?? '');
  const ready = (step: Step): boolean => {
    if (!step.flow)
      return (
        step.providerId === sessionLimiter ||
        step.providerId === allowAccess ||
        step.providerId === denyAccess ||
        configured.has(kind(step) ?? '')
      );
    const children = activeSteps(step.flow);
    const required = children.filter((s) => s.requirement !== 'ALTERNATIVE');
    return required.length ? required.every(ready) : children.some(ready);
  };
  async function enabled(step: Step) {
    if (step.requirement !== 'CONDITIONAL' || !step.flow || startedBranches.includes(step.id)) return true;
    return matchesBranch(
      { dir, user, scope, startedBranches, assurance },
      step.flow,
      (s) => plan.configs[s.id],
      used,
      (s) => s.providerId === sessionLimiter || configured.has(kind(s) ?? ''),
      successful,
    );
  }
  async function entryMethods(step: Step): Promise<FactorMethod[]> {
    if (!step.flow) {
      const type = kind(step);
      return type ? [{ id: step.id, kind: type }] : [];
    }
    const children = activeSteps(step.flow);
    const required = children.filter((child) => child.requirement !== 'ALTERNATIVE');
    if (required.length) {
      for (const child of required) if (await enabled(child)) return entryMethods(child);
      return [];
    }
    return (await Promise.all(children.filter(ready).map(entryMethods))).flat();
  }
  const contains = (step: Step, id: string) =>
    step.id === id || (!!step.flow && steps(step.flow, true).some((row) => row.step.id === id));
  async function visit(group: Flow): Promise<FactorChallenge | undefined> {
    const children = activeSteps(group);
    const required = children.filter((s) => s.requirement !== 'ALTERNATIVE');
    let chosen = required;
    let choices: FactorMethod[] = [];
    if (!required.length) {
      // Stay in the chosen subflow for its remaining required executions.
      const started = children.find((child) => completedMethods.some((id) => contains(child, id)));
      if (started) chosen = [started];
      else {
        const available = children.filter(ready);
        choices = orderedMethods(
          configured,
          (await Promise.all(available.map(entryMethods))).flat(),
          evidence?.selectedOtp,
        );
        const first = choices[0];
        const choice = first ? available.find((child) => contains(child, first.id)) : available[0];
        if (!choice) fail(403, 'No configured post login factor');
        chosen = [choice];
      }
    }
    let completed = false;
    for (const step of chosen) {
      if (step.flow) {
        // Completing a factor can change a credential condition while its branch is still running.
        if (step.requirement === 'CONDITIONAL' && !startedBranches.includes(step.id)) {
          if (!(await enabled(step))) continue;
          startedBranches.push(step.id);
        }
        const next = await visit(step.flow);
        if (next) return choices[0]?.kind === next.kind && !next.enroll ? { ...next, choices } : next;
        successful.add(step.flow.alias);
        const rule =
          step.requirement === 'CONDITIONAL' && levelCondition(step.flow, (s) => plan.configs[s.id]);
        if (rule && assurance) recordLevel(assurance, rule);
      } else if (step.providerId === sessionLimiter) {
        limits?.push(sessionLimit(plan.configs[step.id]));
      } else if (step.providerId === denyAccess) {
        fail(401, plan.configs[step.id]?.denyErrorMessage || 'Access denied');
      } else if (step.providerId !== allowAccess) {
        const factor = kind(step)!;
        if (!used.has(factor)) {
          const ask =
            step.providerId !== conditionalOtp ||
            (await requiresOtp(
              dir,
              user,
              step.id,
              plan.configs[step.id],
              request,
              evidence,
              configured.has('otp') ? undefined : plan.enrollment,
            ));
          if (factor === 'webauthn-passwordless' && !configured.has(factor))
            fail(403, 'A registered passkey is required.');
          if (ask) return { kind: factor, enroll: !configured.has(factor), choices };
        }
      }
      completed = true;
    }
    if (!completed) fail(401, 'Post login flow did not authenticate the user');
  }
  return visit(plan.flow);
}
