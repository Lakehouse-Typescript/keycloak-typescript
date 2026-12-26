import { masterAdmin } from './fixture.mjs';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';

export async function flowContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'flow-' + randomUUID(),
    api = admin.authenticationManagement;
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  async function request(path, method = 'GET', body, status = 200) {
    const response = await fetch(baseUrl + '/admin/realms/' + realm + '/authentication/' + path, {
      method,
      headers: {
        authorization: 'Bearer ' + (await admin.getAccessToken()),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      body: JSON.stringify(body),
    });
    const text = await response.text();
    assert.equal(response.status, status, method + ' ' + path + ' ' + text.slice(0, 120));
    if (status === 201) return response.headers.get('location').split('/').pop();
    return text ? JSON.parse(text) : undefined;
  }
  try {
    const flows = await api.getFlows();
    const browser = flows.find((f) => f.alias === 'browser');
    assert.ok(browser.builtIn);
    assert.ok(flows.some((f) => f.alias === 'direct grant'));
    const signup = await api.getExecutions({ flow: 'registration' });
    assert.equal(signup.find((s) => s.providerId === 'registration-page-form').authenticationFlow, true);
    assert.equal(signup.find((s) => s.providerId === 'registration-user-creation').level, 1);
    assert.ok((await request('form-providers')).some((p) => p.id === 'registration-page-form'));
    assert.ok((await request('form-action-providers')).some((p) => p.id === 'registration-password-action'));
    assert.ok(
      (await request('client-authenticator-providers')).some(
        (p) => p.id === 'client-secret' && p.supportsSecret,
      ),
    );
    assert.deepEqual((await request('per-client-config-description'))['client-secret'], []);
    await api.copyFlow({ flow: 'registration', newName: 'Join' });
    await admin.realms.update({ realm }, { registrationFlow: 'Join' });
    assert.equal((await admin.realms.findOne({ realm })).registrationFlow, 'Join');
    await admin.realms.update({ realm }, { registrationFlow: 'registration' });
    const source = await api.getFlow({ flowId: browser.id });
    assert.ok(source.authenticationExecutions.some((e) => e.authenticator === 'auth-cookie'));
    const providers = await request('authenticator-providers');
    assert.ok(providers.some((e) => e.id === 'webauthn-authenticator'));
    const description = await api.getConfigDescription({ providerId: 'conditional-credential' });
    assert.ok(description.properties.some((p) => p.name === 'credentials'));
    const flow = 'Workspace login';
    await api.copyFlow({ flow: 'browser', newName: flow });
    const copy = (await api.getFlows()).find((f) => f.alias === flow);
    assert.equal(copy.builtIn, false);
    const copied = await api.getExecutions({ flow }),
      original = await api.getExecutions({ flow: 'browser' });
    const step = (rows, name) => rows.find((r) => r.providerId === name);
    const key = step(copied, 'webauthn-authenticator');
    assert.equal(key.level, 2);
    assert.equal(key.requirement, 'DISABLED');
    assert.notEqual(key.id, step(original, key.providerId).id);
    await api.updateExecution({ flow }, { ...key, requirement: 'ALTERNATIVE' });
    assert.equal((await request('executions/' + key.id)).requirement, 'ALTERNATIVE');
    assert.equal(step(await api.getExecutions({ flow: 'browser' }), key.providerId).requirement, 'DISABLED');
    const condition = step(copied, 'conditional-credential');
    assert.notEqual(
      condition.authenticationConfig,
      step(original, 'conditional-credential').authenticationConfig,
    );
    assert.equal(
      (await api.getConfig({ id: condition.authenticationConfig })).config.credentials,
      'webauthn-passwordless',
    );
    await admin.realms.update({ realm }, { browserFlow: flow });
    assert.equal((await admin.realms.findOne({ realm })).browserFlow, flow);
    await admin.realms.update({ realm }, { browserFlow: 'browser' });
    await api.deleteFlow({ flowId: copy.id });
    assert.ok(!(await api.getFlows()).some((f) => f.alias === flow));
    const settings = { alias: 'custom', topLevel: true, builtIn: false, providerId: 'basic-flow' };
    const { id: flowId } = await api.createFlow(settings);
    await api.updateFlow({ flowId }, { ...settings, id: flowId, description: 'Operations' });
    assert.equal((await api.getFlow({ flowId })).description, 'Operations');
    const { id: execution } = await api.addExecutionToFlow({
      flow: 'custom',
      provider: 'conditional-credential',
    });
    const configuration = { alias: 'credential rule', config: { credentials: 'otp' } };
    const { id: configId } = await api.createConfig({ id: execution, ...configuration });
    assert.equal(
      (await request('executions/' + execution + '/config/' + configId)).config.credentials,
      'otp',
    );
    await request(
      'config/' + configId,
      'PUT',
      { ...configuration, id: configId, config: { credentials: 'webauthn' } },
      204,
    );
    assert.equal((await api.getConfig({ id: configId })).config.credentials, 'webauthn');
    await api.delConfig({ id: configId });
    const standalone = await request(
      'config',
      'POST',
      { alias: 'other', config: { credentials: 'otp' } },
      201,
    );
    assert.equal((await api.getConfig({ id: standalone })).alias, 'other');
    await api.delConfig({ id: standalone });
    const otp = await request(
      'executions',
      'POST',
      {
        parentFlow: flowId,
        authenticator: 'auth-otp-form',
        authenticatorFlow: false,
        priority: 30,
        requirement: 'ALTERNATIVE',
      },
      201,
    );
    await api.raisePriorityExecution({ id: otp });
    assert.equal((await api.getExecutions({ flow: 'custom' }))[0].id, otp);
    await api.lowerPriorityExecution({ id: otp });
    assert.equal((await api.getExecutions({ flow: 'custom' }))[0].id, execution);
    await api.delExecution({ id: otp });
    assert.equal((await api.getExecutions({ flow: 'custom' })).length, 1);
    const { id: sub } = await api.addFlowToFlow({
      flow: 'custom',
      alias: 'child',
      type: 'basic-flow',
      provider: 'basic-flow',
    });
    assert.equal((await api.getFlow({ flowId: sub })).topLevel, false);
    await api.addExecutionToFlow({ flow: 'child', provider: 'auth-username-password-form' });
    assert.ok(
      (await api.getExecutions({ flow: 'custom' })).some(
        (e) => e.level === 1 && e.providerId === 'auth-username-password-form',
      ),
    );
    await api.deleteFlow({ flowId });
    const alias = 'UPDATE_PASSWORD';
    const action = await api.getRequiredActionForAlias({ alias });
    assert.ok(action.enabled);
    await api.updateRequiredAction({ alias }, { ...action, defaultAction: true });
    assert.ok((await api.getRequiredActionForAlias({ alias })).defaultAction);
    const { id: userId } = await admin.users.create({ username: 'demo', enabled: true });
    assert.ok((await admin.users.findOne({ id: userId })).requiredActions.includes(alias));
    const passwordPolicy =
      'length(12) and maxLength(64) and lowerCase(1) and upperCase(1) and digits(1) and specialChars(1) and notUsername and notEmail and notContainsUsername';
    await admin.realms.update({ realm }, { passwordPolicy });
    assert.equal((await admin.realms.findOne({ realm })).passwordPolicy, passwordPolicy);
    const reset = (value) =>
      admin.users.resetPassword({ id: userId, credential: { type: 'password', temporary: false, value } });
    for (const value of [
      'Short1!',
      'LongLowerCase!',
      'LongLowerCase1',
      'LongLowerDemo1!',
      'LongLowerCase1!'.repeat(5),
    ]) {
      await assert.rejects(reset(value), (error) => error.response?.status === 400);
    }
    await reset('Strong1!' + randomUUID());
    assert.deepEqual((await admin.users.findOne({ id: userId })).requiredActions, []);
    await admin.realms.update({ realm }, { passwordPolicy: '' });
    const properties = await api.getRequiredActionConfigDescription({ alias });
    assert.ok(properties.properties.some((p) => p.name === 'max_auth_age'));
    await api.updateRequiredActionConfig({ alias }, { config: { max_auth_age: '120' } });
    assert.equal((await api.getRequiredActionConfig({ alias })).config.max_auth_age, '120');
    await api.removeRequiredActionConfig({ alias });
    assert.deepEqual((await api.getRequiredActionConfig({ alias })).config, {});
    const order = async () => (await api.getRequiredActions()).findIndex((a) => a.alias === alias);
    const index = await order();
    await api.raiseRequiredActionPriority({ alias });
    assert.equal(await order(), index - 1);
    await api.lowerRequiredActionPriority({ alias });
    assert.equal(await order(), index);
    await api.deleteRequiredAction({ alias: 'webauthn-register' });
    const removed = (await api.getUnregisteredRequiredActions()).find(
      (a) => a.providerId === 'webauthn-register',
    );
    assert.ok(removed);
    await api.registerRequiredAction(removed);
    assert.ok((await api.getRequiredActions()).some((a) => a.alias === 'webauthn-register'));
    return 'Authentication flow copies, bindings, subflows, executions, configurations, required actions and priorities passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
