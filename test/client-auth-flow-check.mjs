import assert from 'node:assert/strict';

// Exercise the same configured client across a live realm binding change.
export async function checkClientMethod(admin, realm, provider, send) {
  const api = admin.authenticationManagement;
  const source = (await admin.realms.findOne({ realm })).clientAuthenticationFlow;
  const flow = 'Check ' + provider;
  await api.copyFlow({ flow: source, newName: flow });
  const step = (await api.getExecutions({ flow })).find((s) => s.providerId === provider);
  await api.updateExecution({ flow }, { ...step, requirement: 'DISABLED' });
  try {
    await admin.realms.update({ realm }, { clientAuthenticationFlow: flow });
    assert.equal((await send()).status, 401);
    await api.updateExecution({ flow }, { ...step, requirement: 'REQUIRED' });
    assert.equal((await send()).status, 200);
  } finally {
    await admin.realms.update({ realm }, { clientAuthenticationFlow: source });
  }
}
