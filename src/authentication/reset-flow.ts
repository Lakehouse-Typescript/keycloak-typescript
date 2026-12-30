import { digest, fail } from '../http.js';
import type { Authentication, Step } from '../browser/flows.js';

const modes = ['Remove none', 'Remove one', 'Remove all'];
const loginOptions = ['true', 'false', 'only-federated'];
export const resetProperties = {
  'reset-credential-email': [
    {
      name: 'force-login',
      label: 'Force login after reset',
      type: 'List',
      defaultValue: 'only-federated',
      options: loginOptions,
      helpText: 'Choose who must sign in again after recovery.',
    },
    {
      name: 'emailResendCooldownSeconds',
      label: 'Email resend cooldown (seconds)',
      type: 'Integer',
      defaultValue: 30,
      helpText: 'Minimum time between recovery emails for the same user.',
    },
  ],
  'reset-otp': [
    {
      name: 'action_on_otp_reset_flag',
      label: 'Action on OTP reset',
      type: 'List',
      defaultValue: 'Remove none',
      options: modes,
      helpText: 'Choose which existing authenticators to replace during enrollment.',
    },
  ],
};

export function resetPlan(state: Authentication, alias: string) {
  const flow = state.flows.find((f) => f.alias === alias);
  if (!flow || flow.providerId !== 'basic-flow') fail(400, 'Unknown reset credentials flow');
  const enabled = (steps: Step[]) => steps.filter((s) => s.requirement !== 'DISABLED');
  const [choose, email, password, branch, ...extra] = enabled(flow.steps);
  const required = (step: Step | undefined, id: string) =>
    step?.providerId === id && !step.flow && step.requirement === 'REQUIRED';
  if (
    !required(choose, 'reset-credentials-choose-user') ||
    !required(email, 'reset-credential-email') ||
    !required(password, 'reset-password') ||
    extra.length
  )
    fail(400, 'Recovery requires user selection, email confirmation and password reset in order');
  let conditional = false,
    otp = branch;
  if (branch?.flow) {
    const children = enabled(branch.flow.steps);
    if (
      branch.providerId ||
      !['REQUIRED', 'CONDITIONAL'].includes(branch.requirement) ||
      branch.flow.providerId !== 'basic-flow'
    )
      fail(400, 'Invalid OTP reset subflow');
    if (required(children[0], 'conditional-user-configured')) {
      conditional = branch.requirement === 'CONDITIONAL';
      children.shift();
    } else if (branch.requirement === 'CONDITIONAL' && children.length)
      fail(400, 'OTP reset requires a configured-user condition');
    if (children.length > 1) fail(400, 'Invalid OTP reset subflow');
    otp = children[0];
  }
  if (otp && !required(otp, 'reset-otp')) fail(400, 'Invalid OTP reset execution');
  const config = (step?: Step) =>
    step?.configId
      ? (state.configs.find((c) => c.id === step.configId)?.config ??
        fail(400, 'Missing recovery configuration'))
      : {};
  const mail = config(email),
    mode = config(otp).action_on_otp_reset_flag ?? 'Remove none';
  const force = mail['force-login'] ?? 'only-federated',
    seconds = mail.emailResendCooldownSeconds ?? '30';
  if (
    !modes.includes(mode) ||
    !loginOptions.includes(force) ||
    !/^\d+$/.test(seconds) ||
    Number(seconds) > 2147483647
  )
    fail(400, 'Invalid recovery configuration');
  const settings = state.actions
    .filter((a) => ['CONFIGURE_TOTP', 'UPDATE_PASSWORD'].includes(a.alias))
    .sort((a, b) => a.priority - b.priority);
  const policy = digest(JSON.stringify([flow, mode, force, seconds, settings]));
  return { policy, mode, force, cooldown: Number(seconds), settings, otp: !!otp, conditional };
}
