import { fail } from '../http.js';

export const recoveryType = 'recovery-authn-codes';
export const recoveryAction = 'CONFIGURE_RECOVERY_AUTHN_CODES';
export const recoveryProvider = 'auth-recovery-authn-code-form';
export const recoveryCount = 12;
export const recoveryDefault = [recoveryAction, 'Recovery Authentication Codes', 130] as const;

export function validateWarningThreshold(config: Record<string, string>) {
  const value = config.warning_threshold;
  if (value !== undefined && (!/^\d+$/.test(value) || Number(value) > 2147483647))
    fail(400, 'Invalid recovery code warning threshold');
}

export function recoveryMetadata(remaining: number, threshold: number) {
  return {
    infoMessage: {
      key: 'recovery-codes-number-used',
      parameters: [recoveryCount - remaining + '/' + recoveryCount],
    },
    ...(remaining < threshold
      ? {
          warningMessageTitle: { key: 'recovery-codes-number-remaining', parameters: [String(remaining)] },
          warningMessageDescription: { key: 'recovery-codes-generate-new-codes' },
        }
      : {}),
  };
}
