import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, post } from './fixture.mjs';
import { submit, visitPushed, cookie } from './forms.mjs';
import { contextFixture, essential } from './assurance-contract.mjs';
import { copyBinding } from './client-flow-contract.mjs';
import { profile, policy } from './client-policy-contract.mjs';
import { methodMapper } from './role-method-contract.mjs';

export function selector(alias, level) {
  return {
    executor: 'auth-flow-enforcer',
    configuration: {
      'auth-flow-alias': alias,
      ...(level === undefined ? {} : { 'auth-flow-loa': level }),
    },
  };
}
export const reviewRule = (...names) =>
  policy('Review requests', names, 'acr-condition', { 'acr-property': 'review' });

export async function flowPolicyFixture(admin, realm) {
  const app = await contextFixture(admin, realm);
  const normal = await copyBinding(admin, 'browser', 'Portal', 'portal');
  const alternate = await copyBinding(admin, 'browser', 'Approval', 'approval');
  await admin.clients.addProtocolMapper({ id: app.app.id }, methodMapper);
  const map = { 'acr.loa.map': JSON.stringify({ ordinary: 1, review: 2 }) };
  await admin.clients.update(
    { id: app.app.id },
    { authenticationFlowBindingOverrides: { browser: normal.id }, attributes: map },
  );
  const profiles = (...profiles) => admin.clientPolicies.createProfiles({ profiles });
  const policies = (...policies) => admin.clientPolicies.updatePolicy({ policies });
  const approval = profile('Approve', selector('Approval', 2));
  const ordinary = profile('Standard', selector('Portal'));
  await profiles(approval, ordinary);
  await policies(reviewRule('Approve'));
  return { ...app, profiles, policies, approval, ordinary, alternate, normal, map };
}

export async function flowPolicyContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'flow-policy-' + randomUUID();
  try {
    const { app, issuer, alice, start, signIn, finish, renew, grant, policies, map } =
      await flowPolicyFixture(admin, realm);
    const check = async (response, expected, method) => {
      assert.equal(response.status, 302);
      const tokens = await finish(response);
      for (const result of [tokens, await renew(tokens)]) {
        for (const token of [result.access_token, result.id_token]) {
          const { acr, amr } = decodeJwt(token);
          assert.equal(acr, expected);
          assert.deepEqual(amr, [method]);
        }
      }
      return cookie(response);
    };
    const prior = await check(await signIn(), 'ordinary', 'portal');
    const silent = await start({ acr_values: 'review', prompt: 'none' }, prior);
    assert.equal(new URL(silent.headers.get('location')).searchParams.get('error'), 'login_required');
    const review = await check(await signIn({ acr_values: 'review' }), 'review', 'approval');
    const again = await start({ acr_values: 'review', prompt: 'none' }, review);
    assert.equal(new URL(again.headers.get('location')).searchParams.get('error'), 'login_required');
    await check(await signIn({ claims: essential('review') }), 'review', 'approval');
    await check(
      await signIn({ claims: JSON.stringify({ id_token: { acr: { value: 'review' } } }) }),
      'review',
      'approval',
    );
    await check(await signIn({ acr_values: 'ordinary review' }), 'review', 'approval');
    await check(
      await signIn({ acr_values: 'review', claims: essential('ordinary') }),
      'ordinary',
      'approval',
    );
    const update = (changes) => admin.clients.update({ id: app.id }, { attributes: { ...map, ...changes } });
    await update({ 'default.acr.values': 'review' });
    await check(await signIn(), 'review', 'approval');
    await update({ 'default.acr.values': '', 'minimum.acr.value': 'review' });
    await check(await signIn({ acr_values: 'ordinary' }), 'review', 'approval');
    await update({ 'minimum.acr.value': '' });
    const root = issuer + '/protocol/openid-connect/';
    const pushed = await post(root + 'ext/par/request', {
      ...app.credentials,
      redirect_uri: 'https://portal.example.org/finish',
      response_type: 'code',
      scope: 'openid',
      acr_values: 'review',
    });
    assert.equal(pushed.status, 201);
    const { request_uri } = await pushed.json();
    const { page, prior: binding } = await visitPushed(
      root + 'auth?' + new URLSearchParams({ client_id: 'dashboard', request_uri }),
      issuer,
    );
    await check(
      await submit(page, { username: 'alice', password: alice.password }, binding),
      'review',
      'approval',
    );
    await policies(reviewRule('Approve', 'Standard'));
    await check(await signIn({ acr_values: 'review' }), 'ordinary', 'portal');
    assert.equal((await signIn({ claims: essential('review') })).status, 400);
    await policies(policy('Every authorization', ['Approve']));
    await check(await signIn(), 'review', 'approval');
    const direct = await grant({
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid',
    });
    assert.equal(decodeJwt(direct.id_token).acr, 'ordinary');
    assert.deepEqual(decodeJwt(direct.id_token).amr, []);
    return 'ACR policies selected browser flows for direct and pushed authorization, preserved client overrides and isolated password grants';
  } finally {
    await admin.realms.del({ realm });
  }
}
