import assert from 'node:assert/strict';
export const usernameForm = 'auth-username-form',
  passwordForm = 'auth-password-form';
export async function usernameFirst(admin, alias = 'Username first') {
  const api = admin.authenticationManagement;
  await api.copyFlow({ flow: 'browser', newName: alias });
  const top = (await api.getFlows()).find((f) => f.alias === alias);
  const flow = (await api.getExecutions({ flow: alias })).find(
    (r) => r.level === 0 && r.displayName.endsWith('forms'),
  ).displayName;
  const rows = async () => (await api.getExecutions({ flow })).filter((r) => r.level === 0);
  await api.delExecution({
    id: (await rows()).find((r) => r.providerId === 'auth-username-password-form').id,
  });
  const pair = [];
  for (const provider of [usernameForm, passwordForm]) {
    const { id } = await api.addExecutionToFlow({ flow, provider });
    const step = (await rows()).find((s) => s.id === id);
    assert.equal(step.configurable, false);
    if (step.requirement !== 'REQUIRED')
      await api.updateExecution({ flow }, { ...step, requirement: 'REQUIRED' });
    await api.raisePriorityExecution({ id });
    pair.push(id);
  }
  assert.deepEqual(
    (await rows()).slice(0, 2).map((r) => r.id),
    pair,
  );
  return { flow, alias, id: top.id, pair };
}
