import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin } from './fixture.mjs';
import { accessCheck, branch, formsFlow } from './conditional-flow-contract.mjs';
import { copyBinding } from './client-flow-contract.mjs';
import { claimsFixture } from './requested-claims-contract.mjs';

export async function subflowContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'branch-' + randomUUID();
  try {
    const { issuer, alice, app } = await claimsFixture(admin, realm, []);
    const api = admin.authenticationManagement;
    const providerId = 'conditional-sub-flow-executed';
    const desc = await api.getConfigDescription({ providerId });
    assert.deepEqual(
      desc.properties.map((p) => p.name),
      ['flow_to_check', 'check_result'],
    );
    assert.deepEqual(desc.properties[1].options, ['executed', 'not-executed']);
    assert.equal(desc.properties[1].defaultValue, 'executed');
    const browser = await copyBinding(admin, 'browser', 'Browser checks');
    const direct = await copyBinding(admin, 'direct grant', 'Grant checks');
    const scope = await admin.clientScopes.create({ name: 'review', protocol: 'openid-connect' });
    await admin.clients.addOptionalClientScope({ id: app.id, clientScopeId: scope.id });
    const results = [];
    for (const [flow, key] of [
      [await formsFlow(admin, browser.alias), 'Browser'],
      [direct.alias, 'Grant'],
    ]) {
      const first = key + ' first';
      const second = key + ' second';
      await branch(
        admin,
        flow,
        first,
        [['conditional-client-scope', { client_scope: 'review' }]],
        'allow-access-authenticator',
      );
      await branch(
        admin,
        flow,
        second,
        [[providerId, { flow_to_check: first, check_result: 'executed' }]],
        'deny-access-authenticator',
        { denyErrorMessage: 'Branch decision' },
      );
      const step = (await api.getExecutions({ flow: second })).find((s) => s.providerId === providerId);
      results.push(await api.getConfig({ id: step.authenticationConfig }));
    }
    await admin.clients.update(
      { id: app.id },
      { authenticationFlowBindingOverrides: { browser: browser.id, direct_grant: direct.id } },
    );
    const check = accessCheck(issuer, alice, app, /Branch decision/);
    await check('openid', false);
    await check('openid review', true);
    for (const entry of results)
      await api.updateConfig({ ...entry, config: { ...entry.config, check_result: 'not-executed' } });
    await check('openid', true);
    await check('openid review', false);
    for (const entry of results)
      await api.updateConfig({
        ...entry,
        config: { flow_to_check: 'unassigned', check_result: 'not-executed' },
      });
    await check('openid review', true);
    return 'Successful, skipped and missing subflows selected browser and direct grant access rules';
  } finally {
    await admin.realms.del({ realm });
  }
}
