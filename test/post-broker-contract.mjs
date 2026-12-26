import { strict as assert } from 'node:assert';

export async function execution(admin, flow, provider, requirement = 'REQUIRED', config) {
  const api = admin.authenticationManagement;
  const { id } = await api.addExecutionToFlow({ flow, provider });
  const item = (await api.getExecutions({ flow })).find((row) => row.id === id);
  assert.ok(item);
  if (config) await api.createConfig({ id, alias: flow + ' ' + provider, config });
  await api.updateExecution({ flow }, { ...item, requirement });
  return id;
}

export async function postFlow(admin, provider, flow, authenticator, conditions = []) {
  const api = admin.authenticationManagement;
  const created = await api.createFlow({
    alias: flow,
    providerId: 'basic-flow',
    topLevel: true,
    builtIn: false,
  });
  const parent = conditions.length ? flow + ' check' : flow;
  if (conditions.length) {
    await api.addFlowToFlow({ flow, alias: parent, type: 'basic-flow', provider: 'basic-flow' });
    const [sub] = await api.getExecutions({ flow });
    await api.updateExecution({ flow }, { ...sub, requirement: 'CONDITIONAL' });
    for (const [kind, config] of conditions) await execution(admin, parent, kind, 'REQUIRED', config);
  }
  const id = await execution(admin, parent, authenticator);
  const alias = provider.alias;
  const bind = async (target) =>
    admin.identityProviders.update({ alias }, { ...provider, postBrokerLoginFlowAlias: target });
  await bind(flow);
  assert.equal((await admin.identityProviders.findOne({ alias })).postBrokerLoginFlowAlias, flow);
  return { bind, id, parent, flowId: created.id };
}
