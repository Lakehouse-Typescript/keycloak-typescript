import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { TOTP } from 'otpauth';
import { reviewFixture } from './broker-review-contract.mjs';
import { postFlow } from './post-broker-contract.mjs';
import { submit } from './forms.mjs';
import { factors, flowModel, execution, orderedMethods } from '../dist/browser/flows.js';
import { postBrokerFlow, postBrokerFactor } from '../dist/broker/post-broker.js';
import {
  setChallenge,
  switchMethod,
  validateMethods,
  finishMethod,
} from '../dist/authentication/factor-selection.js';

const otp = { id: 'code', kind: 'otp' };
const key = { id: 'key', kind: 'webauthn' };
const choices = [otp, key];

test('a method switch preserves the OTP retry count and clears the previous WebAuthn challenge', () => {
  const login = {
    identityLink: 'link',
    brokerLogin: {},
    methods: { choices, selecting: false, otpTries: 0 },
  };
  setChallenge(login, 'otp', 'user', 'link');
  login.otp.tries = 2;
  const change = (data) => switchMethod(login, 'user', 'link', data);
  change({ tryAnotherWay: 'on' });
  assert.equal(login.methods.selecting, true);
  change({ authenticationExecution: key.id });
  assert.equal(login.otp, undefined);
  assert.equal(login.factor.userId, 'user');
  login.ceremony = { kind: 'webauthn' };
  change({ tryAnotherWay: 'on' });
  assert.equal(login.ceremony, undefined);
  change({ authenticationExecution: otp.id });
  assert.equal(login.otp.tries, 2);
  assert.equal(login.factor, undefined);
  finishMethod(login);
  assert.deepEqual(login.brokerLogin.completedMethods, ['code']);
  assert.equal(login.methods, undefined);
});
test('the picker accepts only currently offered methods and uses stored credential order', () => {
  const saved = { choices, selecting: false, otpTries: 0 };
  assert.deepEqual(orderedMethods(new Set(['password', 'webauthn', 'otp']), [otp, key, otp]), [key, otp]);
  validateMethods(saved, [key, otp]);
  assert.deepEqual(saved.choices, [key, otp]);
  for (const invalid of [undefined, [], [key], [{ ...key, id: 'different' }, otp]]) {
    assert.throws(() => validateMethods(saved, invalid), { status: 400 });
  }
  const change = (data) => switchMethod({ methods: saved }, 'user', 'link', data);
  assert.throws(() => change({ authenticationExecution: 'code' }), { status: 400 });
  change({ tryAnotherWay: 'on' });
  assert.throws(() => change({ authenticationExecution: 'unavailable' }), { status: 400 });
});
test('local mandatory factors remain mandatory regardless of credential order', async () => {
  const code = execution('auth-otp-form', 'REQUIRED', 10);
  const web = execution('webauthn-authenticator', 'REQUIRED', 20);
  const flow = flowModel('test', '', true, false, [code, web]);
  const state = { flows: [flow], configs: [] };
  const configured = new Set(['webauthn', 'otp']);
  assert.deepEqual(await factors({ startedBranches: [] }, state, 'test', configured, new Set()), {
    kind: 'otp',
    enroll: false,
  });
  assert.deepEqual(await factors({ startedBranches: [] }, state, 'test', configured, new Set(['otp'])), {
    kind: 'webauthn',
    enroll: false,
  });
  web.requirement = 'ALTERNATIVE';
  assert.equal(
    await factors({ startedBranches: [] }, state, 'test', configured, new Set(['otp'])),
    undefined,
  );
  code.requirement = 'ALTERNATIVE';
  const next = await factors({ startedBranches: [] }, state, 'test', configured, new Set());
  assert.equal(next.kind, 'webauthn');
  assert.deepEqual(
    next.choices.map((m) => m.id),
    [web.id, code.id],
  );
  assert.equal(
    await factors({ startedBranches: [] }, state, 'test', configured, new Set(['otp'])),
    undefined,
  );
});
test('a selected broker subflow finishes its remaining required steps', async () => {
  const code = execution('auth-otp-form', 'REQUIRED', 10);
  const follow = execution('webauthn-authenticator', 'REQUIRED', 20);
  const nested = flowModel('two steps', '', false, false, [code, follow]);
  const web = execution('webauthn-authenticator', 'ALTERNATIVE', 10);
  const group = { id: 'group', flow: nested, requirement: 'ALTERNATIVE', priority: 20 };
  const flow = flowModel('pick', '', true, false, [web, group]);
  const plan = postBrokerFlow({ flows: [flow], configs: [] }, 'pick');
  const next = (used = [], completed = []) =>
    postBrokerFactor(null, null, plan, new Set(['webauthn', 'otp']), new Set(used), [], completed);
  assert.deepEqual(
    (await next()).choices.map((m) => m.id),
    [web.id, code.id],
  );
  assert.equal(await next(['webauthn'], [web.id]), undefined);
  const required = await next(['otp'], [code.id]);
  assert.equal(required.kind, 'webauthn');
  assert.equal(required.choices.length, 0);
  assert.equal(await next(['otp', 'webauthn'], [code.id]), undefined);
});
test('multiple authenticator apps keep their device labels, default order and selected credential on retry', async (t) => {
  const { begin, admin, find, provider, realm } = await reviewFixture(t);
  const { bind } = await postFlow(admin, provider, 'Verify', 'auth-otp-form');
  async function enroll(label, digits) {
    const page = await begin();
    const secret = (await page.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
    assert.ok(secret);
    const device = new TOTP({ secret, digits });
    const result = await submit(page, { otp: device.generate(), userLabel: label });
    assert.equal(result.status, 302);
    return device;
  }
  const phone = await enroll('Phone <work>', 6);
  const { id } = await find('alice');
  await bind(undefined);
  await admin.users.update({ id }, { requiredActions: ['CONFIGURE_TOTP'] });
  // Different digit counts keep a code from the other app distinct in every time window.
  await admin.realms.update({ realm }, { otpPolicyDigits: 8, otpPolicyCodeReusable: true });
  const tablet = await enroll('Tablet', 8);
  await bind('Verify');
  const [first, second] = await admin.users.getCredentials({ id });
  const form = await begin();
  const html = await form.clone().text();
  assert.match(html, /Phone &lt;work&gt;/);
  assert.match(html, /Tablet/);
  assert.doesNotMatch(html, /id="try-another-way"/);
  const selected = async (page) =>
    (await page.clone().text()).match(/name="selectedCredentialId" value="([^"]+)" checked/)?.[1];
  assert.equal(await selected(form), first.id);
  const retry = await submit(form, { otp: phone.generate(), selectedCredentialId: second.id });
  assert.equal(retry.status, 200);
  assert.equal(await selected(retry), second.id);
  assert.equal(
    (await submit(retry, { otp: tablet.generate(), selectedCredentialId: second.id })).status,
    302,
  );
  await admin.users.moveCredentialPositionUp({ id, credentialId: second.id });
  const reordered = await begin();
  assert.equal(await selected(reordered), second.id);
  assert.equal((await submit(reordered, { otp: tablet.generate() })).status, 302);
});
