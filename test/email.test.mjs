import { cookie, submit } from './forms.mjs';
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { TOTP } from 'otpauth';
import { fixture, post, tenant } from './fixture.mjs';

const realm = 'teams',
  redirect_uri = 'https://app.example.org/auth';
async function example(t, settings = {}) {
  const mail = [];
  const { admin, baseUrl } = await fixture(t, {
    sendEmail: (message) => {
      mail.push(message);
    },
  });
  const { password, id } = await tenant(admin, realm);
  await admin.realms.update(
    { realm },
    { eventsEnabled: true, adminEventsEnabled: true, adminEventsDetailsEnabled: true, ...settings },
  );
  await admin.clients.create({ clientId: 'portal', redirectUris: [redirect_uri] });
  const issuer = baseUrl + '/realms/' + realm;
  const start = (page = 'auth') =>
    fetch(
      issuer +
        '/protocol/openid-connect/' +
        page +
        '?' +
        new URLSearchParams({
          client_id: 'portal',
          redirect_uri,
          response_type: 'code',
          scope: 'openid email',
        }),
    );
  const link = () => {
    const message = mail.shift();
    assert.equal(message.realm, realm);
    const url = message.text.split('\n\n')[1];
    assert.ok(message.html.includes(url));
    return url;
  };
  return { admin, baseUrl, id, password, mail, start, link };
}
test('embedded email delivery supports registration retries, cooldown, confirmation and policy checks', async (t) => {
  const { start, admin, mail, link } = await example(t, {
    verifyEmail: true,
    registrationAllowed: true,
    passwordPolicy: 'length(15)',
  });
  const initial = await start('registrations');
  const sent = await submit(initial, {
    username: 'cora',
    firstName: 'Cora',
    lastName: 'Demo',
    email: 'cora@example.org',
  });
  const html = await sent.text();
  const resend = () =>
    post(
      html.match(/action="([^"]+)"/)[1],
      { session_code: html.match(/name="session_code" value="([^"]+)"/)[1] },
      { cookie: cookie(initial) },
    );
  assert.equal(mail[0].to, 'cora@example.org');
  const original = link();
  const cooling = await resend();
  assert.match(await cooling.text(), /Try again in/);
  assert.equal(mail.length, 0);
  const first = Date.now();
  t.mock.method(Date, 'now', () => first + 61000);
  assert.equal((await resend()).status, 200);
  const current = link();
  assert.equal((await fetch(original)).status, 400);
  const confirm = await fetch(current);
  const [user] = await admin.users.find({ username: 'cora' });
  assert.equal(user.emailVerified, false);
  assert.equal((await admin.users.getCredentials({ id: user.id })).length, 0);
  const weak = await submit(confirm, { 'password-new': 'short', 'password-confirm': 'short' });
  assert.match(await weak.clone().text(), /at least 15 characters/);
  const password = randomUUID();
  const result = await submit(
    weak,
    { 'password-new': password, 'password-confirm': password },
    cookie(initial),
  );
  assert.equal(result.status, 302);
  assert.ok(new URL(result.headers.get('location')).searchParams.has('code'));
  assert.equal((await admin.users.findOne({ id: user.id })).emailVerified, true);
  assert.equal((await fetch(current)).status, 400);
  assert.equal((await resend()).status, 400);
});

test('email actions expire, follow current account state and keep SMTP passwords out of API responses', async (t) => {
  const secret = randomUUID();
  const { admin, baseUrl, link, id } = await example(t, {
    smtpServer: {
      host: 'localhost',
      user: 'local',
      auth: 'true',
      from: 'test@example.org',
      password: secret,
    },
  });
  assert.equal((await admin.realms.findOne({ realm })).smtpServer.password, '**********');
  assert.ok(!JSON.stringify(await admin.realms.find()).includes(secret));
  const issue = () => admin.users.executeActionsEmail({ id, actions: ['UPDATE_PASSWORD'], lifespan: 30 });
  await issue();
  const expired = link();
  const first = Date.now();
  const clock = t.mock.method(Date, 'now', () => first + 31000);
  assert.equal((await fetch(expired)).status, 400);
  clock.mock.restore();
  await issue();
  const beforeReset = link();
  await admin.users.resetPassword({
    id,
    credential: { value: randomUUID(), type: 'password', temporary: false },
  });
  assert.equal((await fetch(beforeReset)).status, 400);
  await admin.users.sendVerifyEmail({ id });
  const beforeChange = link();
  await admin.users.update({ id }, { email: 'new@example.org' });
  assert.equal((await fetch(beforeChange)).status, 400);
  const logs = await fetch(baseUrl + '/admin/realms/teams/admin-events', {
    headers: { authorization: 'Bearer ' + admin.accessToken },
  });
  assert.equal(logs.status, 200);
  const history = await logs.text();
  assert.ok(!history.includes(secret) && !history.includes('action-token?'));
});

test('password recovery preserves the second factor, ends previous sessions and limits repeat mail', async (t) => {
  const { start, id, admin, mail, link, password } = await example(t, { resetPasswordAllowed: true });
  const flow = 'Keep existing authenticators';
  const api = admin.authenticationManagement;
  await api.copyFlow({ flow: 'reset credentials', newName: flow });
  const branch = (await api.getExecutions({ flow })).find((e) => e.requirement === 'CONDITIONAL');
  await api.updateExecution({ flow }, { ...branch, requirement: 'DISABLED' });
  await admin.realms.update({ realm }, { resetCredentialsFlow: flow });
  await admin.users.update({ id }, { requiredActions: ['CONFIGURE_TOTP'] });
  const setup = await submit(await start(), { username: 'alice', password });
  const secret = (await setup.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)[1];
  const otp = new TOTP({ secret });
  assert.equal((await submit(setup, { otp: otp.generate() })).status, 302);
  const before = await admin.users.listSessions({ id });
  assert.ok(before.length);
  const reset = async (username) => {
    const page = await start();
    const url = (await page.text()).match(/id="kc-reset-password" href="([^"]+)"/)[1];
    const form = await fetch(url, { headers: { cookie: cookie(page) } });
    const response = await submit(form, { username });
    return { html: await response.text(), binding: cookie(form) };
  };
  const absent = await reset('no-account@example.org');
  assert.equal(mail.length, 0);
  const sent = await reset('alice');
  assert.equal(absent.html, sent.html);
  const url = link();
  assert.equal((await reset('alice')).html, sent.html);
  assert.equal(mail.length, 0);
  const next = randomUUID();
  const challenge = await submit(
    await fetch(url),
    { 'password-new': next, 'password-confirm': next },
    sent.binding,
  );
  assert.match(await challenge.clone().text(), /One-time code/);
  assert.equal((await admin.users.listSessions({ id })).length, 0);
  assert.equal(
    (await submit(challenge, { otp: otp.generate({ timestamp: Date.now() + 30000 }) })).status,
    302,
  );
  assert.ok((await admin.users.listSessions({ id })).every((s) => !before.some((b) => b.id === s.id)));
});

test('registration rolls back when the email provider cannot deliver', async (t) => {
  const { admin, baseUrl } = await fixture(t, {
    sendEmail: () => {
      throw Error('internal delivery details');
    },
  });
  await admin.realms.create({ realm, enabled: true, registrationAllowed: true, verifyEmail: true });
  admin.setConfig({ realmName: realm });
  await admin.clients.create({ clientId: 'portal', redirectUris: [redirect_uri] });
  const form = await fetch(
    baseUrl +
      '/realms/teams/protocol/openid-connect/registrations?' +
      new URLSearchParams({ client_id: 'portal', redirect_uri, response_type: 'code' }),
  );
  const result = await submit(form, {
    username: 'cora',
    firstName: 'Cora',
    lastName: 'Demo',
    email: 'cora@example.org',
  });
  assert.equal(result.status, 500);
  assert.deepEqual(await result.json(), { errorMessage: 'Failed to send email' });
  assert.equal((await admin.users.find()).length, 0);
});

test('password recovery lets users retry a rejected history entry before consuming the link', async (t) => {
  const { start, id, admin, link, password } = await example(t, {
    resetPasswordAllowed: true,
    passwordPolicy: 'passwordHistory(3)',
  });
  const current = randomUUID();
  await admin.users.resetPassword({ id, credential: { type: 'password', value: current, temporary: false } });
  const login = await start();
  const href = (await login.text()).match(/id="kc-reset-password" href="([^"]+)"/)[1];
  const form = await fetch(href, { headers: { cookie: cookie(login) } });
  await submit(form, { username: 'alice' });
  const url = link();
  const retry = await submit(await fetch(url), { 'password-new': password, 'password-confirm': password });
  assert.ok((await retry.clone().text()).includes('not used recently'));
  const fresh = randomUUID();
  const done = await submit(retry, { 'password-new': fresh, 'password-confirm': fresh });
  assert.ok((await done.text()).includes('Password updated'));
  assert.equal((await fetch(url)).status, 400);
  await assert.rejects(
    admin.users.resetPassword({ id, credential: { type: 'password', value: current, temporary: false } }),
    (e) => e.response?.status === 400,
  );
});
