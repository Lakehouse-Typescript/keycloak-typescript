import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { fixture, post, tenant } from './fixture.mjs';
import { submit, cookie } from './forms.mjs';
import { bindLimit } from './session-count.mjs';
export const realm = 'teams',
  redirect_uri = 'https://app.example/finish';
export async function setup(t, options, clientSettings = () => ({})) {
  const app = await fixture(t, options);
  const { admin, baseUrl } = app;
  const { id, password } = await tenant(admin);
  const issuer = baseUrl + '/realms/' + realm;
  const root = issuer + '/protocol/openid-connect/';
  const client_secret = randomUUID();
  const clients = {};
  for (const clientId of ['one', 'two'])
    clients[clientId] = (
      await admin.clients.create({
        clientId,
        secret: client_secret,
        redirectUris: [redirect_uri],
        directAccessGrantsEnabled: true,
        serviceAccountsEnabled: true,
        ...clientSettings(clientId),
      })
    ).id;
  const token = (client_id, data) => post(root + 'token', { client_id, client_secret, ...data });
  const grant = (client = 'one', scope = 'openid') =>
    token(client, { grant_type: 'password', username: 'alice', password, scope });
  const refresh = (client, result) =>
    token(client, { grant_type: 'refresh_token', refresh_token: result.refresh_token });
  async function login(client_id, prior = '') {
    const page = await fetch(
      root +
        'auth?' +
        new URLSearchParams({ client_id, redirect_uri, response_type: 'code', scope: 'openid' }),
      { redirect: 'manual', headers: { cookie: prior } },
    );
    const response = prior ? page : await submit(page, { username: 'alice', password });
    assert.equal(response.status, 302);
    const code = new URL(response.headers.get('location')).searchParams.get('code');
    assert.ok(code);
    return {
      identity: cookie(response),
      tokens: await success(await token(client_id, { grant_type: 'authorization_code', code, redirect_uri })),
    };
  }
  return {
    ...app,
    id,
    grant,
    refresh,
    login,
    token,
    clients,
    issuer,
    password,
    sessions: () => admin.users.listSessions({ id }),
    direct: (config) => bindLimit(admin, realm, 'direct grant', config),
  };
}
export async function success(r) {
  assert.equal(r.status, 200);
  const result = await r.json();
  assert.ok(result.access_token);
  return result;
}
