import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin } from './fixture.mjs';
import { methodMapper } from './role-method-contract.mjs';
import { claimsFixture } from './requested-claims-contract.mjs';

export async function copyBinding(admin, source, name, reference) {
  const api = admin.authenticationManagement;
  await api.copyFlow({ flow: source, newName: name });
  const flow = (await api.getFlows()).find((f) => f.alias === name);
  if (reference) {
    const provider = source === 'browser' ? 'auth-username-password-form' : 'direct-grant-validate-password';
    const step = (await api.getExecutions({ flow: name })).find((s) => s.providerId === provider);
    await api.createConfig({
      id: step.id,
      alias: name + ' proof',
      config: { 'default.reference.value': reference, 'default.reference.maxAge': '3600' },
    });
  }
  return flow;
}

export async function clientFlowContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'client-flows-' + randomUUID();
  try {
    const { app, login, grant, alice, register, renew } = await claimsFixture(admin, realm, [methodMapper]);
    const sibling = await register('sibling', [methodMapper]);
    const browser = await copyBinding(admin, 'browser', 'Portal sign-in', 'portal-browser');
    const direct = await copyBinding(admin, 'direct grant', 'Portal direct', 'portal-direct');
    const api = admin.authenticationManagement;
    const read = async (id) => (await admin.clients.findOne({ id })).authenticationFlowBindingOverrides;
    const update = (changes) =>
      admin.clients.update({ id: app.id }, { authenticationFlowBindingOverrides: changes });
    const expected = { browser: browser.id, direct_grant: direct.id };
    assert.deepEqual(await read(app.id), {});
    await update({ browser: browser.id });
    await update({ direct_grant: direct.id });
    await admin.clients.update({ id: app.id }, { description: 'Portal' });
    await update({});
    assert.deepEqual(await read(app.id), expected);
    assert.deepEqual(
      (await admin.clients.find({ clientId: 'dashboard' }))[0].authenticationFlowBindingOverrides,
      expected,
    );
    assert.deepEqual(await read(sibling.id), {});
    const another = await admin.clients.create({
      clientId: 'importer',
      authenticationFlowBindingOverrides: { browser: browser.id, direct_grant: '' },
    });
    assert.deepEqual(await read(another.id), { browser: browser.id });
    const passwordLogin = (client) =>
      grant({ grant_type: 'password', username: 'alice', password: alice.password, scope: 'openid' }, client);
    const check = (tokens, amr) => {
      for (const token of [tokens.id_token, tokens.access_token]) assert.deepEqual(decodeJwt(token).amr, amr);
    };
    const first = await login();
    check(first.tokens, ['portal-browser']);
    check(await renew(first.tokens), ['portal-browser']);
    check(await passwordLogin(app), ['portal-direct']);
    check((await login(undefined, sibling)).tokens, []);
    check(await passwordLogin(sibling), []);
    await api.updateFlow({ flowId: browser.id }, { ...browser, alias: 'Renamed portal' });
    assert.deepEqual(await read(app.id), expected);
    check((await login()).tokens, ['portal-browser']);
    await update({ browser: '' });
    assert.deepEqual(await read(app.id), { direct_grant: direct.id });
    check((await login()).tokens, []);
    check(await passwordLogin(app), ['portal-direct']);
    await update({ direct_grant: null });
    assert.deepEqual(await read(app.id), {});
    check(await passwordLogin(app), []);
    await admin.clients.del(another);
    await api.deleteFlow({ flowId: browser.id });
    await api.deleteFlow({ flowId: direct.id });
    return 'Client browser and direct grant bindings, independent updates, method references, rename and reset passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
