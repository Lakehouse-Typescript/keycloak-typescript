import assert from 'node:assert/strict';
import { fixture, tenant } from './fixture.mjs';
import { submit } from './forms.mjs';

const alias = 'CONFIGURE_RECOVERY_AUTHN_CODES',
  kind = 'recovery-authn-codes',
  provider = 'auth-recovery-authn-code-form';
const redirect_uri = 'https://portal.example.org/return';
const flow = 'Recovery codes';
const confirm = { kcRecoveryCodesConfirmationCheck: 'on' };
async function setup(t, options = {}, settings = {}) {
  const app = await fixture(t, options);
  const { admin } = app;
  const { id, password } = await tenant(admin);
  const api = admin.authenticationManagement;
  await admin.clients.create({ clientId: 'app', redirectUris: [redirect_uri] });
  await api.copyFlow({ flow: 'browser', newName: flow });
  const steps = await api.getExecutions({ flow });
  const step = steps.find((e) => e.providerId === provider);
  assert.equal(step.requirement, 'DISABLED');
  if (settings.requirement === 'REQUIRED') {
    const parent = steps
      .slice(0, steps.indexOf(step))
      .reverse()
      .find((e) => e.level === step.level - 1 && e.authenticationFlow);
    await api.updateExecution({ flow }, { ...parent, requirement: 'REQUIRED' });
  }
  await api.updateExecution({ flow }, { ...step, requirement: settings.requirement ?? 'ALTERNATIVE' });
  await admin.realms.update({ realm: 'teams' }, { browserFlow: flow });
  await admin.users.update({ id }, { requiredActions: settings.actions ?? [alias] });
  const records = async () => (await admin.users.getCredentials({ id })).filter((c) => c.type === kind);
  return { ...app, id, password, api, records, login: loginFor(app.baseUrl, password) };
}
function loginFor(base, password) {
  return async (action) => {
    const url =
      base +
      '/realms/teams/protocol/openid-connect/auth?' +
      new URLSearchParams({
        client_id: 'app',
        scope: 'openid',
        redirect_uri,
        response_type: 'code',
        ...(action ? { kc_action: action } : {}),
      });
    return submit(await fetch(url), { username: 'alice', password });
  };
}
async function read(page) {
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('cache-control'), 'no-store');
  const html = await page.clone().text();
  const codes = [...html.matchAll(/<li>([A-Z1-9]{4}-[A-Z1-9]{4}-[A-Z1-9]{4})<\/li>/g)].map((m) => m[1]);
  assert.equal(new Set(codes).size, 12);
  return codes;
}
async function enroll(page) {
  const codes = await read(page);
  const result = await submit(page, confirm);
  assert.equal(result.status, 302);
  return codes;
}

export { alias, kind, provider, flow, confirm, setup, loginFor, read, enroll, redirect_uri };
