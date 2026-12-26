import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { TOTP } from 'otpauth';
import { fixture } from './fixture.mjs';
import { submit, cookie } from './forms.mjs';
import { flowPolicyFixture, selector, reviewRule } from './flow-policy-contract.mjs';
import { policy, profile } from './client-policy-contract.mjs';
import { essential, stepFlow } from './assurance-contract.mjs';
import { deviceClient, pendingDevice } from './device.mjs';
import { execution } from './post-broker-contract.mjs';
import { provider, limits } from './session-count.mjs';

const realm = 'chosen';
const review = { acr_values: 'review' };
const all = policy('All requests', ['Approve']);
async function setup(t) {
  const { admin } = await fixture(t);
  const app = await flowPolicyFixture(admin, realm);
  const login = (page) => submit(page, { username: 'alice', password: app.alice.password });
  return { ...app, admin, login, api: admin.authenticationManagement };
}

test('Open forms require an unchanged selection, execution list and configured level', async (t) => {
  const { admin, alice, profiles, policies, approval, ordinary, start, login, alternate, api, finish } =
    await setup(t);
  const changed = await start(review);
  await policies(reviewRule('Standard'));
  assert.equal((await login(changed)).status, 400);
  const unselected = await start();
  await policies(all);
  assert.equal((await login(unselected)).status, 400);
  const lowered = await start(review);
  await profiles(profile('Approve', selector('Approval', 1)), ordinary);
  assert.equal((await login(lowered)).status, 400);
  await profiles(approval, ordinary);
  const reconfigured = await start(review);
  await execution(admin, alternate.alias, provider, 'REQUIRED', limits(3, 0));
  assert.equal((await login(reconfigured)).status, 400);
  const replaced = await start(review);
  await api.deleteFlow({ flowId: alternate.id });
  assert.equal((await start(review)).status, 400);
  await api.copyFlow({ flow: 'browser', newName: 'Approval' });
  assert.equal((await login(replaced)).status, 400);
  assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
  const unaffected = await start(review);
  await profiles(approval, ordinary, profile('Unused', selector('Portal', 1)));
  assert.equal(decodeJwt((await finish(await login(unaffected))).id_token).acr, 'review');
});

test('Policy-selected approval requires its OTP before admission and preserves the selected session cap', async (t) => {
  const { admin, alice, profiles, policies, signIn, finish, start } = await setup(t);
  await stepFlow(admin, 'Two steps');
  await execution(admin, 'Two steps', provider, 'REQUIRED', limits(1, 0));
  await profiles(profile('Approve', selector('Two steps', 2)));
  await policies(all);
  const page = await signIn();
  const secret = (await page.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  assert.deepEqual(await admin.users.listSessions({ id: alice.id }), []);
  const result = await submit(page, { otp: new TOTP({ secret }).generate(), userLabel: 'Phone' });
  const tokens = await finish(result);
  assert.equal(decodeJwt(tokens.id_token).acr, 'review');
  const silent = await start({ prompt: 'none', claims: essential('review') }, cookie(result));
  assert.equal(decodeJwt((await finish(silent)).access_token).acr, 'review');
  await admin.realms.update({ realm }, { otpPolicyCodeReusable: true });
  const challenge = await signIn();
  const denied = await submit(challenge, { otp: new TOTP({ secret }).generate() });
  assert.equal(denied.status, 403);
  assert.equal((await admin.users.listSessions({ id: alice.id })).length, 1);
});

test('A registration detour preserves the policy on return and awards no selector level on account creation', async (t) => {
  const { admin, policies, start, login, finish } = await setup(t);
  await admin.realms.update({ realm }, { registrationAllowed: true });
  await policies(all);
  async function follow(page, id) {
    const html = await page.clone().text();
    const link = html.match(new RegExp('id="' + id + '">.*?href="([^"]+)"', 's'))?.[1];
    assert.ok(link);
    return fetch(link.replaceAll('&amp;', '&'), { headers: { cookie: cookie(page) }, redirect: 'manual' });
  }
  const signup = await follow(await start(), 'kc-registration');
  const back = await follow(signup, 'kc-form-options');
  const signin = await finish(await login(back));
  assert.equal(decodeJwt(signin.id_token).acr, 'review');
  assert.deepEqual(decodeJwt(signin.access_token).amr, ['approval']);
  const password = randomUUID();
  const fields = {
    username: 'jamie',
    email: 'jamie@example.org',
    firstName: 'Jamie',
    lastName: 'Tester',
    password,
    'password-confirm': password,
  };
  const created = await submit(await follow(await start(), 'kc-registration'), fields);
  const tokens = await finish(created);
  assert.equal(decodeJwt(tokens.id_token).acr, 'ordinary');
  assert.deepEqual(decodeJwt(tokens.access_token).amr, []);
});

test('Invalid profile edits are atomic and an incompatible selected flow never falls back', async (t) => {
  const { profiles, policies, admin, start, signIn, finish } = await setup(t);
  const invalid = (e) => e.response?.status === 400;
  for (const item of [
    selector('', 2),
    selector('Approval', -1),
    selector('Approval', 1.5),
    selector('Approval', true),
    selector('Approval', '2147483648'),
  ])
    await assert.rejects(profiles(profile('Approve', item)), invalid);
  await assert.rejects(
    policies(policy('Empty', ['Approve'], 'acr-condition', { 'acr-property': '' })),
    invalid,
  );
  assert.equal(decodeJwt((await finish(await signIn(review))).id_token).acr, 'review');
  await profiles(profile('Approve', selector('direct grant', 2)));
  assert.equal((await start(review)).status, 400);
  assert.equal((await signIn()).status, 302);
  assert.ok((await admin.clientPolicies.listProfiles()).profiles.length);
});

test('Device approval keeps its normal browser binding when a policy selects a different authorization flow', async (t) => {
  const { admin, issuer, policies, alternate, login, signIn } = await setup(t);
  await execution(admin, alternate.alias, 'deny-access-authenticator');
  await policies(all);
  assert.equal((await signIn()).status, 401);
  const device = await deviceClient(admin, issuer);
  const pending = await pendingDevice(device);
  const consent = await login(await fetch(pending.verification_uri_complete));
  const result = await submit(consent, { decision: 'approve' });
  assert.equal(result.status, 200);
});

test('Verified authorization requests select the browser flow before evaluating the outer URL', async (t) => {
  const { admin, app, issuer, map, signIn, finish } = await setup(t);
  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const kid = randomUUID();
  const keys = [{ ...(await exportJWK(publicKey)), kid, alg: 'RS256', use: 'sig' }];
  await admin.clients.update(
    { id: app.id },
    {
      attributes: {
        ...map,
        'use.jwks.string': 'true',
        'jwks.string': JSON.stringify({ keys }),
        'request.object.signature.alg': 'RS256',
      },
    },
  );
  const client_id = app.credentials.client_id;
  for (const [inner, outer, method] of [
    ['ordinary', 'review', 'portal'],
    ['review', 'ordinary', 'approval'],
  ]) {
    const request = await new SignJWT({
      client_id,
      redirect_uri: 'https://portal.example.org/finish',
      scope: 'openid',
      response_type: 'code',
      acr_values: inner,
    })
      .setIssuer(client_id)
      .setAudience(issuer)
      .setIssuedAt()
      .setExpirationTime('2m')
      .setProtectedHeader({ alg: 'RS256', typ: 'oauth-authz-req+jwt', kid })
      .sign(privateKey);
    const response = await signIn({ request, acr_values: outer });
    const { id_token } = await finish(response);
    const { acr, amr } = decodeJwt(id_token);
    assert.equal(acr, inner);
    assert.deepEqual(amr, [method]);
  }
});
