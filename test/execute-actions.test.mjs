import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TOTP } from 'otpauth';
import { concurrentEnrollment } from './execute-actions-contract.mjs';
import { fixture, post, tenant } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';

const realm = 'teams',
  clientId = 'portal',
  redirectUri = 'https://app.example.org/ready';
const profile = { firstName: 'Anna', lastName: 'Smith' };
const password = () => {
  const value = randomUUID();
  return { 'password-new': value, 'password-confirm': value };
};
async function setup(t, settings = {}, storage) {
  const messages = [];
  const app = await fixture(t, {
    sendEmail: (m) => {
      messages.push(m);
    },
    storage,
  });
  const { admin } = app;
  const { id } = await tenant(admin, realm);
  await admin.realms.update({ realm }, { eventsEnabled: true, ...settings });
  const ref = await admin.clients.create({ clientId, publicClient: true, redirectUris: [redirectUri] });
  const link = () => messages.shift().text.split('\n\n')[1];
  const send = async (actions, extra = {}) => {
    await admin.users.executeActionsEmail({ id, clientId, redirectUri, actions, ...extra });
    return link();
  };
  const begin = async (actions, extra) => submit(await fetch(await send(actions, extra)), {});
  const read = () => admin.users.findOne({ id });
  const events = () => admin.realms.findEvents({ realm });
  return { ...app, id, ref, read, send, begin, link, messages, events };
}
const html = (page) => page.clone().text();
const address = async (page) => (await html(page)).match(/action="([^"]+)"/)[1];
const invalid = (e) => e.response?.status === 400;
test('Confirmation runs only the requested account actions in realm order and issues no browser login', async (t) => {
  const { admin, id, read, send, events } = await setup(t, { passwordPolicy: 'length(12)' });
  await admin.users.update(
    { id },
    {
      emailVerified: false,
      requiredActions: ['UPDATE_PROFILE', 'VERIFY_EMAIL', 'UPDATE_PASSWORD', 'CONFIGURE_TOTP'],
    },
  );
  const url = await send(['UPDATE_PASSWORD', 'UPDATE_PROFILE', 'UPDATE_PROFILE']);
  const confirm = await fetch(url);
  assert.equal((await read()).emailVerified, false);
  assert.doesNotMatch(await html(confirm), /name="password-new"/);
  const edit = await submit(confirm, {});
  assert.match(await html(edit), /kc-update-profile-form/);
  assert.equal((await fetch(url)).status, 400);
  const retry = await submit(edit, { firstName: '', lastName: 'Smith' });
  assert.match(await html(retry), /role="alert"/);
  assert.equal((await submit(edit, profile)).status, 400);
  const update = await submit(retry, profile);
  assert.match(await html(update), /kc-passwd-update-form/);
  assert.equal((await read()).firstName, profile.firstName);
  const weak = await submit(update, { 'password-new': 'short', 'password-confirm': 'short' });
  assert.match(await html(weak), /12 characters/);
  const done = await submit(weak, password());
  assert.match(await html(done), /id="backToApplication" href="https:\/\/app.example.org\/ready"/);
  assert.deepEqual((await read()).requiredActions.sort(), ['CONFIGURE_TOTP', 'VERIFY_EMAIL']);
  assert.equal((await read()).emailVerified, false);
  assert.equal((await admin.users.listSessions({ id })).length, 0);
  assert.ok(!cookie(done).includes('KEYCLOAK_IDENTITY'));
  const history = await events();
  assert.equal(history.filter((e) => e.type === 'EXECUTE_ACTIONS').length, 1);
  assert.ok(history.some((e) => e.type === 'UPDATE_PASSWORD'));
  assert.ok(!JSON.stringify(history).includes('action-token?'));
});
test('Profile verification skips complete records and collects missing required fields', async (t) => {
  const { admin, begin, read } = await setup(t);
  assert.match(await html(await begin(['VERIFY_PROFILE'])), /Account updated/);
  const created = await admin.users.create({ username: 'bob', email: 'bob@example.org', enabled: true });
  const edit = await begin(['VERIFY_PROFILE'], created);
  assert.match(await html(edit), /kc-update-profile-form/);
  const done = await submit(edit, profile);
  assert.match(await html(done), /Account updated/);
  assert.equal((await admin.users.findOne(created)).firstName, 'Anna');
  assert.equal((await read()).firstName, 'A');
});
test('A changed address requires the new mailbox before the remaining steps continue', async (t) => {
  const { admin, id, read, begin, link, messages } = await setup(t, { verifyEmail: true });
  const api = admin.authenticationManagement;
  const alias = 'UPDATE_EMAIL';
  const setting = await api.getRequiredActionForAlias({ alias });
  await api.updateRequiredAction({ alias }, { ...setting, enabled: true, priority: 1 });
  const edit = await begin(['UPDATE_PASSWORD', 'UPDATE_EMAIL']);
  assert.match(await html(edit), /kc-update-email-form/);
  const pending = await submit(edit, { email: 'new@example.org' });
  assert.match(await html(pending), /Check your email/);
  assert.equal((await read()).email, 'alice@example.org');
  assert.equal(messages[0].to, 'new@example.org');
  const confirm = await fetch(link());
  const next = await submit(confirm, {});
  assert.match(await html(next), /kc-passwd-update-form/);
  assert.equal((await read()).email, 'new@example.org');
  assert.equal((await read()).emailVerified, true);
  assert.equal((await submit(confirm, {})).status, 400);
  const done = await submit(next, password());
  assert.match(await html(done), /Back to application/);
  assert.deepEqual(await admin.users.listSessions({ id }), []);
});
test('Every account form checks the current action, credential set, browser and redirect', async (t) => {
  const { admin, id, begin, send, ref, messages, read } = await setup(t);
  for (const actions of [[], ['unknown'], ['UPDATE_EMAIL'], ['delete_credential'], ['idp_link']])
    await assert.rejects(send(actions), invalid);
  assert.equal(messages.length, 0);
  const edit = await begin(['UPDATE_PROFILE']);
  const url = await address(edit);
  assert.equal((await fetch(url)).status, 400);
  assert.equal((await post(url, profile)).status, 400);
  assert.equal((await submit(edit, { ...profile, email: 'different@example.org' })).status, 400);
  assert.equal((await read()).email, 'alice@example.org');
  const change = await begin(['UPDATE_PASSWORD']);
  await admin.users.resetPassword({
    id,
    credential: { type: 'password', value: randomUUID(), temporary: false },
  });
  assert.equal((await submit(change, password())).status, 400);
  const otp = await begin(['CONFIGURE_TOTP']);
  const api = admin.authenticationManagement,
    alias = 'CONFIGURE_TOTP';
  await api.updateRequiredAction(
    { alias },
    { ...(await api.getRequiredActionForAlias({ alias })), enabled: false },
  );
  assert.equal((await submit(otp, { otp: 'invalid' })).status, 400);
  const other = await begin(['UPDATE_PROFILE']);
  await admin.clients.update(ref, { redirectUris: ['https://app.example.org/other'] });
  assert.equal((await submit(other, profile)).status, 400);
});
test('OTP enrollment retries retain the device key and stop after three incorrect entries', async (t) => {
  const { admin, id, begin } = await setup(t);
  const first = await begin(['CONFIGURE_TOTP']);
  const secret = async (p) => (await html(p)).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)[1];
  const key = await secret(first);
  const second = await submit(first, { otp: 'bad' });
  assert.ok((await secret(second)) === key);
  const third = await submit(second, { otp: 'bad' });
  assert.equal((await submit(third, { otp: 'bad' })).status, 400);
  assert.equal((await submit(third, { otp: new TOTP({ secret: key }).generate() })).status, 400);
  assert.ok(!(await admin.users.getCredentials({ id })).some((c) => c.type === 'otp'));
});
test('Form retries and subsequent actions share the original email expiry', async (t) => {
  const { begin, read } = await setup(t);
  const epoch = Date.now();
  const clock = t.mock.method(Date, 'now', () => epoch);
  const edit = await begin(['UPDATE_PASSWORD', 'UPDATE_PROFILE'], { lifespan: 30 });
  clock.mock.mockImplementation(() => epoch + 25000);
  const next = await submit(edit, profile);
  assert.match(await html(next), /password-new/);
  clock.mock.mockImplementation(() => epoch + 30000);
  assert.equal((await submit(next, password())).status, 400);
  clock.mock.restore();
  assert.equal((await read()).firstName, 'Anna');
});
test('Two servers commit a single enrollment and a restart preserves the next action', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'kc-mail-steps-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'auth.db') };
  const { admin, id, begin, baseUrl, events } = await setup(t, {}, storage);
  const edit = await begin(['CONFIGURE_TOTP', 'UPDATE_PASSWORD']);
  await concurrentEnrollment(admin, id, baseUrl, storage, edit);
  assert.equal((await events()).filter((e) => e.type === 'UPDATE_TOTP').length, 1);
});
