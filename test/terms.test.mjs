import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { fixture, post, tenant } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';

const alias = 'TERMS_AND_CONDITIONS',
  provider = 'registration-terms-and-conditions',
  realm = 'teams',
  flow = 'Join',
  redirectUri = 'https://portal.example.org/done',
  clientId = 'portal';
const html = (page) => page.clone().text();
const profile = { firstName: 'Alice', lastName: 'Smith', email: 'alice@example.org', username: 'alice' };
const acceptance = { accept: 'true' };
async function setup(t, settings = {}) {
  const mail = [];
  const { admin, baseUrl } = await fixture(t, {
    sendEmail: (m) => {
      mail.push(m);
    },
  });
  const { password, id } = await tenant(admin);
  const issuer = baseUrl + '/realms/' + realm,
    api = admin.authenticationManagement;
  await admin.clients.create({ clientId, redirectUris: [redirectUri] });
  await admin.realms.update({ realm }, { registrationAllowed: true, eventsEnabled: true, ...settings });
  await admin.users.updateProfile({
    ...(await admin.users.getProfile()),
    unmanagedAttributePolicy: 'ENABLED',
  });
  const action = await api.getRequiredActionForAlias({ alias });
  const enable = (defaultAction = false, enabled = true) =>
    api.updateRequiredAction({ alias }, { ...action, enabled, defaultAction });
  const checkbox = async () => {
    await api.copyFlow({ flow: 'registration', newName: flow });
    const step = (await api.getExecutions({ flow })).find((s) => s.providerId === provider);
    assert.equal(step.requirement, 'DISABLED');
    await api.updateExecution({ flow }, { ...step, requirement: 'REQUIRED' });
    await admin.realms.update({ realm }, { registrationFlow: flow });
  };
  const start = (path = 'auth', query = {}, headers = {}) =>
    fetch(
      issuer +
        '/protocol/openid-connect/' +
        path +
        '?' +
        new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: 'code',
          scope: 'openid',
          state: 'returned',
          ...query,
        }),
      { headers, redirect: 'manual' },
    );
  const login = async (query = {}) => submit(await start('auth', query), { username: 'alice', password });
  const read = () => admin.users.findOne({ id });
  const update = (patch) => admin.users.update({ id }, patch);
  const localize = (key, value, selectedLocale = 'en') =>
    admin.realms.addLocalization({ realm, selectedLocale, key }, value);
  const stamp = async () => (await read()).attributes?.terms_and_conditions?.[0];
  const grant = () =>
    post(issuer + '/protocol/openid-connect/token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      username: 'alice',
      password,
      scope: 'openid',
    });
  const email = async (actions = [alias]) => {
    await admin.users.executeActionsEmail({ id, clientId, redirectUri, actions });
    return submit(await fetch(mail.shift().text.split('\n\n')[1]), {});
  };
  return {
    admin,
    api,
    id,
    issuer,
    mail,
    enable,
    checkbox,
    start,
    login,
    read,
    update,
    localize,
    stamp,
    grant,
    email,
  };
}
const signup = () => {
  const password = randomUUID();
  return { ...profile, username: 'pat', email: 'pat@example.org', password, 'password-confirm': password };
};

test('Decline clears both historical records, preserves the assignment and returns a bound error', async (t) => {
  const { admin, id, enable, update, grant, login, read, stamp } = await setup(t);
  await enable();
  await update({
    ...profile,
    requiredActions: [alias],
    attributes: { [alias]: ['123'], terms_and_conditions: ['456'] },
  });
  assert.equal((await grant()).status, 400);
  const prompt = await login();
  assert.match(await html(prompt), /kc-terms-text/);
  const denied = await submit(prompt, { cancel: 'true' });
  const location = new URL(denied.headers.get('location'));
  assert.equal(location.searchParams.get('state'), 'returned');
  assert.equal(location.searchParams.get('error'), 'access_denied');
  assert.equal(location.searchParams.get('error_description'), 'termsAndConditionsDeclined');
  assert.ok(!location.searchParams.has('code'));
  assert.equal((await admin.users.listSessions({ id })).length, 0);
  assert.equal(await stamp(), undefined);
  assert.equal((await read()).attributes?.[alias], undefined);
  assert.deepEqual((await read()).requiredActions, [alias]);
  assert.equal((await submit(prompt, acceptance)).status, 400);
  const before = Math.floor(Date.now() / 1000);
  const accepted = await submit(await login(), acceptance);
  assert.ok(new URL(accepted.headers.get('location')).searchParams.get('code'));
  assert.ok(Number(await stamp()) >= before && Number(await stamp()) <= Math.floor(Date.now() / 1000));
  assert.deepEqual((await read()).requiredActions, []);
  assert.equal((await grant()).status, 200);
  const events = await admin.realms.findEvents({ realm });
  for (const type of ['CUSTOM_REQUIRED_ACTION', 'CUSTOM_REQUIRED_ACTION_ERROR'])
    assert.ok(
      events.some((e) => e.type === type && e.userId === id && e.details.custom_required_action === alias),
    );
});

test('A decision is bound to the displayed translation, enabled action, account and credential', async (t) => {
  const { admin, id, enable, update, login, read, stamp, localize } = await setup(t, {
    internationalizationEnabled: true,
    supportedLocales: ['en', 'de'],
    defaultLocale: 'en',
  });
  await enable();
  await update({ requiredActions: [alias] });
  await localize('termsTitle', 'Bedingungen', 'de');
  await localize(
    'termsText',
    '<p>Please read <a href="https://example.org/terms">these terms</a>.</p><form><button>Outside</button></form>',
    'de',
  );
  const prompt = await login({ ui_locales: 'de' });
  const body = await html(prompt);
  assert.match(body, /<h1>Bedingungen<\/h1>/);
  assert.match(body, /<a href="https:\/\/example.org\/terms">these terms<\/a>/);
  assert.equal(body.match(/<form/g).length, 1);
  assert.equal(body.match(/<button/g).length, 2);
  await localize('termsText', 'Revised', 'de');
  assert.equal((await submit(prompt, acceptance)).status, 400);
  for (const fields of [{}, { ...acceptance, cancel: 'true' }])
    assert.equal((await submit(await login(), fields)).status, 400);
  const off = await login();
  await enable(false, false);
  assert.equal((await submit(off, acceptance)).status, 400);
  await enable();
  const removed = await login();
  await update({ requiredActions: [] });
  assert.equal((await submit(removed, acceptance)).status, 400);
  await update({ requiredActions: [alias] });
  const reset = await login();
  await admin.users.resetPassword({
    id,
    credential: { type: 'password', value: randomUUID(), temporary: false },
  });
  assert.equal((await submit(reset, acceptance)).status, 400);
  assert.equal(await stamp(), undefined);
  assert.deepEqual((await read()).requiredActions, [alias]);
});

test('A registration checkbox is required before account creation or email delivery, including deferred passwords', async (t) => {
  const { admin, enable, checkbox, start, mail, localize } = await setup(t, { verifyEmail: true });
  await enable(true);
  const original = await start('registrations');
  await checkbox();
  const data = signup();
  delete data.password;
  delete data['password-confirm'];
  assert.equal((await submit(original, { ...data, termsAccepted: 'on' })).status, 400);
  await localize('termsAcceptanceRequired', 'Please accept our agreement.');
  const first = await start('registrations');
  assert.match(await html(first), /kc-registration-terms-text/);
  const retry = await submit(first, data);
  assert.match(await html(retry), /Please accept our agreement/);
  assert.equal((await admin.users.find({ username: 'pat' })).length, 0);
  assert.equal(mail.length, 0);
  await localize('termsText', 'Version two');
  assert.equal((await submit(retry, { ...data, termsAccepted: 'on' })).status, 400);
  assert.equal(mail.length, 0);
  const signupForm = await start('registrations');
  await submit(signupForm, { ...data, termsAccepted: 'on' });
  assert.equal(mail.length, 1);
  const [pat] = await admin.users.find({ username: 'pat' });
  assert.match(pat.attributes.terms_and_conditions[0], /^\d{10}$/);
  assert.deepEqual(pat.requiredActions.sort(), ['UPDATE_PASSWORD', 'VERIFY_EMAIL']);
  const confirmation = await fetch(mail[0].text.split('\n\n')[1]);
  const password = randomUUID();
  const done = await submit(
    confirmation,
    { 'password-new': password, 'password-confirm': password },
    cookie(signupForm),
  );
  assert.equal(done.status, 302);
  assert.ok(new URL(done.headers.get('location')).searchParams.get('code'));
  assert.deepEqual((await admin.users.findOne({ id: pat.id })).requiredActions, []);
});

test('The checkbox and default assignment work independently and survive a realm export', async (t) => {
  const { admin, api, enable, checkbox, start } = await setup(t);
  await enable(true);
  const form = await start('registrations');
  assert.doesNotMatch(await html(form), /name="termsAccepted"/);
  const terms = await submit(form, { ...signup(), termsAccepted: 'on' });
  assert.match(await html(terms), /kc-terms-form/);
  assert.equal((await submit(terms, acceptance)).status, 302);
  await enable(false, false);
  await checkbox();
  const signupOnly = await submit(await start('registrations'), {
    ...signup(),
    username: 'sam',
    email: 'sam@example.org',
    termsAccepted: 'on',
  });
  assert.equal(signupOnly.status, 302);
  const [sam] = await admin.users.find({ username: 'sam' });
  assert.equal(sam.attributes?.terms_and_conditions, undefined);
  await enable(true);
  const backup = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: true });
  admin.setConfig({ realmName: 'master' });
  await admin.realms.create({ ...backup, realm: 'restored' });
  admin.setConfig({ realmName: 'restored' });
  const action = await api.getRequiredActionForAlias({ alias });
  assert.ok(action.enabled && action.defaultAction);
  assert.equal(
    (await api.getExecutions({ flow })).find((s) => s.providerId === provider).requirement,
    'REQUIRED',
  );
});

test('Emailed terms follow realm priority and stop subsequent updates when declined', async (t) => {
  const { enable, update, email, stamp, read, localize } = await setup(t);
  await enable();
  await update({
    ...profile,
    emailVerified: false,
    requiredActions: [alias, 'UPDATE_PASSWORD'],
    attributes: { terms_and_conditions: ['1'] },
  });
  const actions = ['UPDATE_PASSWORD', alias];
  const first = await email(actions);
  assert.match(await html(first), /kc-terms-form/);
  const refused = await submit(first, { cancel: 'true' });
  assert.equal(refused.status, 400);
  assert.equal((await submit(first, acceptance)).status, 400);
  assert.equal(await stamp(), undefined);
  assert.deepEqual((await read()).requiredActions.sort(), [alias, 'UPDATE_PASSWORD']);
  const stale = await email(actions);
  await localize('termsText', 'Updated terms');
  assert.equal((await submit(stale, acceptance)).status, 400);
  const next = await submit(await email(actions), acceptance);
  assert.match(await html(next), /kc-passwd-update-form/);
  assert.match(await stamp(), /^\d{10}$/);
  assert.deepEqual((await read()).requiredActions, ['UPDATE_PASSWORD']);
  assert.equal((await read()).emailVerified, false);
});

test('Profile edits preserve the server-owned acceptance record with managed and unmanaged fields', async (t) => {
  const { admin, issuer, grant, enable, update, login, stamp, read } = await setup(t);
  await enable();
  await update({ requiredActions: [alias] });
  await submit(await login(), acceptance);
  const original = await stamp();
  assert.match(original, /^\d{10}$/);
  const token = await (await grant()).json();
  const edit = (attributes) =>
    fetch(issuer + '/account/', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + token.access_token, 'content-type': 'application/json' },
      body: JSON.stringify({ ...profile, attributes }),
    });
  assert.equal((await edit({ terms_and_conditions: ['123'], [alias]: ['999'] })).status, 204);
  assert.equal((await read()).attributes[alias], undefined);
  assert.equal((await edit({})).status, 204);
  assert.equal(await stamp(), original);
  const config = await admin.users.getProfile();
  const roles = ['admin', 'user'];
  await admin.users.updateProfile({
    ...config,
    attributes: [
      ...config.attributes,
      { name: 'terms_and_conditions', permissions: { view: roles, edit: roles } },
    ],
  });
  assert.equal((await edit({ terms_and_conditions: ['123'] })).status, 400);
  assert.equal(await stamp(), original);
});

test('A pending browser decision requires the same live single sign-on session', async (t) => {
  const { admin, id, enable, update, login, start, stamp } = await setup(t);
  await enable();
  const session = cookie(await login());
  assert.match(session, /KEYCLOAK_IDENTITY=/);
  await update({ requiredActions: [alias] });
  const silent = await start('auth', { prompt: 'none' }, { cookie: session });
  assert.equal(new URL(silent.headers.get('location')).searchParams.get('error'), 'interaction_required');
  const page = await start('auth', {}, { cookie: session });
  assert.match(await html(page), /kc-accept/);
  await admin.users.logout({ id });
  assert.equal((await submit(page, acceptance, session)).status, 400);
  assert.equal(await stamp(), undefined);
});

test('An existing realm gains a disabled terms action and form step while a custom copy stays unchanged', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'terms-upgrade-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(dir, 'realm.sqlite') };
  const first = await fixture(null, { storage });
  try {
    await first.admin.authenticationManagement.copyFlow({ flow: 'registration', newName: flow });
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    const state = JSON.parse(db.prepare('SELECT data FROM realm_authentication').get().data);
    state.actions = state.actions.filter((a) => a.alias !== alias);
    for (const f of state.flows.filter((f) => [flow, 'registration'].includes(f.alias))) {
      const form = f.steps[0].flow;
      form.steps = form.steps.filter((s) => s.providerId !== provider);
    }
    db.prepare('UPDATE realm_authentication SET data=?').run(JSON.stringify(state));
    assert.equal(
      db.prepare('DELETE FROM knex_migrations WHERE name=?').run('060-terms-and-conditions').changes,
      1,
    );
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  const api = admin.authenticationManagement;
  const action = await api.getRequiredActionForAlias({ alias });
  assert.deepEqual([action.enabled, action.defaultAction, action.priority], [false, false, 20]);
  assert.deepEqual(
    (await api.getExecutions({ flow: 'registration' }))
      .filter((s) => s.providerId === provider)
      .map((s) => s.requirement),
    ['DISABLED'],
  );
  assert.equal((await api.getExecutions({ flow })).filter((s) => s.providerId === provider).length, 0);
});

test('A realm can schedule terms after a mandatory password replacement', async (t) => {
  const { api, update, login, stamp, read } = await setup(t);
  const action = await api.getRequiredActionForAlias({ alias });
  await api.updateRequiredAction({ alias }, { ...action, enabled: true, priority: 65 });
  await update({ requiredActions: [alias, 'UPDATE_PASSWORD'] });
  const form = await login();
  assert.match(await html(form), /kc-passwd-update-form/);
  const password = randomUUID();
  const terms = await submit(form, { 'password-new': password, 'password-confirm': password });
  assert.match(await html(terms), /kc-terms-form/);
  const done = await submit(terms, acceptance);
  assert.equal(done.status, 302);
  assert.deepEqual((await read()).requiredActions, []);
  assert.match(await stamp(), /^\d{10}$/);
});
