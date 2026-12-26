import { strict as assert } from 'node:assert';

export const provider = 'user-session-limits';
export const deny = 'Deny new session';
export const evict = 'Terminate oldest session';
export function limits(realm, client, behavior = deny, errorMessage) {
  return {
    userRealmLimit: String(realm),
    userClientLimit: String(client),
    behavior,
    ...(errorMessage ? { errorMessage } : {}),
  };
}

export async function bindLimit(admin, realm, kind, initial) {
  const api = admin.authenticationManagement;
  const direct = kind === 'direct grant';
  const alias = 'Limited ' + kind;
  await api.copyFlow({ flow: kind, newName: alias });
  const rows = await api.getExecutions({ flow: alias });
  const flow = direct
    ? alias
    : rows.find((r) => r.authenticationFlow && r.level === 0 && r.displayName.endsWith('forms')).displayName;
  const { id } = await api.addExecutionToFlow({ flow, provider });
  const step = (await api.getExecutions({ flow })).find((s) => s.id === id);
  assert.equal(step.displayName, 'User session count limiter');
  assert.equal(step.configurable, true);
  assert.deepEqual(step.requirementChoices, ['REQUIRED', 'DISABLED']);
  const name = kind + ' cap';
  const { id: configId } = await api.createConfig({ id, alias: name, config: initial });
  await api.updateExecution({ flow }, { ...step, authenticationConfig: configId, requirement: 'REQUIRED' });
  await admin.realms.update({ realm }, { [direct ? 'directGrantFlow' : 'browserFlow']: alias });
  return async (config) => api.updateConfig({ id: configId, alias: name, config });
}
