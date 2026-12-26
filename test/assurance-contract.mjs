import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, post } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { claimsFixture, mapper } from './requested-claims-contract.mjs';
import { execution } from './post-broker-contract.mjs';
import { branch } from './conditional-flow-contract.mjs';
export const levelProvider = 'conditional-level-of-authentication';
export async function stepFlow(admin, alias = 'Step up', age = 3600) {
  const api = admin.authenticationManagement;
  const { id } = await api.createFlow({ alias, providerId: 'basic-flow', topLevel: true, builtIn: false });
  await execution(admin, alias, 'auth-cookie', 'ALTERNATIVE');
  const forms = alias + ' forms';
  await api.addFlowToFlow({ flow: alias, alias: forms, type: 'basic-flow', provider: 'basic-flow' });
  const child = (await api.getExecutions({ flow: alias })).find((s) => s.displayName === forms);
  await api.updateExecution({ flow: alias }, { ...child, requirement: 'ALTERNATIVE' });
  for (const [level, kind] of [
    [1, 'auth-username-password-form'],
    [2, 'auth-otp-form'],
  ]) {
    await branch(
      admin,
      forms,
      alias + ' level ' + level,
      [
        [
          levelProvider,
          { 'loa-condition-level': String(level), 'loa-max-age': String(level === 1 ? 3600 : age) },
        ],
      ],
      kind,
    );
  }
  return id;
}
export const essential = (...values) => JSON.stringify({ id_token: { acr: { essential: true, values } } });
export async function contextFixture(admin, realm) {
  const audience = mapper('audience', {
    'access.token.claim': 'true',
    'introspection.token.claim': 'true',
    'included.client.audience': 'dashboard',
  });
  const app = await claimsFixture(admin, realm, [audience], ['basic', 'acr']);
  const { issuer, alice, grant } = app;
  const root = issuer + '/protocol/openid-connect/';
  const redirect_uri = 'https://portal.example.org/finish';
  const start = (params = {}, prior = '') =>
    fetch(
      root +
        'auth?' +
        new URLSearchParams({
          client_id: 'dashboard',
          redirect_uri,
          response_type: 'code',
          scope: 'openid',
          ...params,
        }),
      { redirect: 'manual', headers: { cookie: prior } },
    );
  const signIn = async (params = {}) => {
    const page = await start(params);
    if (page.status !== 200) return page;
    return submit(page, { username: 'alice', password: alice.password });
  };
  const finish = async (response) => {
    const url = new URL(response.headers.get('location'));
    const code = url.searchParams.get('code');
    assert.ok(code, url.searchParams.get('error') ?? 'Missing code');
    return grant({ grant_type: 'authorization_code', code, redirect_uri });
  };
  const discover = async () =>
    (await (await fetch(issuer + '/.well-known/openid-configuration')).json()).acr_values_supported;
  return { ...app, start, signIn, finish, discover };
}
export async function assuranceContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'acr-' + randomUUID();
  try {
    const { app, issuer, discover, start, signIn, finish, renew, grant, alice } = await contextFixture(
      admin,
      realm,
    );
    const metadata = await admin.authenticationManagement.getConfigDescription({ providerId: levelProvider });
    assert.deepEqual(
      metadata.properties.map((p) => [p.name, p.defaultValue, p.type]),
      [
        ['loa-condition-level', undefined, 'String'],
        ['loa-max-age', 36000, 'String'],
      ],
    );
    assert.deepEqual(await discover(), ['0', '1']);
    const check = async (response, expected) => {
      assert.equal(response.status, 302);
      const tokens = await finish(response);
      for (const result of [tokens, await renew(tokens)])
        for (const token of [result.access_token, result.id_token])
          assert.equal(decodeJwt(token).acr, expected);
      const check = await post(issuer + '/protocol/openid-connect/token/introspect', {
        ...app.credentials,
        token: tokens.access_token,
      });
      const data = await check.json();
      assert.equal(data.active, true);
      assert.equal(data.acr, expected);
      return cookie(response);
    };
    const prior = await check(await signIn(), '1');
    await check(await start({ prompt: 'none' }, prior), '0');
    await check(await start({ prompt: 'none', acr_values: 'unknown' }, prior), '0');
    const silentError = async (params, session, expected) => {
      const r = await start({ prompt: 'none', ...params }, session);
      assert.equal(r.status, 302);
      assert.equal(new URL(r.headers.get('location')).searchParams.get('error'), expected);
    };
    await silentError({ acr_values: '1' }, prior, 'login_required');
    await check(await signIn({ claims: essential('1') }), '1');
    assert.equal((await signIn({ claims: essential('2') })).status, 400);
    assert.equal((await start({ claims: essential('unknown') })).status, 400);
    const attributes = { 'acr.loa.map': JSON.stringify({ basic: 1, strong: 2, another: 1 }) };
    await admin.realms.update({ realm }, { attributes });
    assert.deepEqual(new Set(await discover()), new Set(['0', '1', 'basic', 'strong', 'another']));
    await check(await signIn({ acr_values: 'another' }), 'another');
    await check(await signIn({ acr_values: 'strong' }), 'basic');
    await check(await signIn({ acr_values: 'strong', claims: essential('another') }), 'another');
    assert.equal((await signIn({ claims: essential('strong') })).status, 400);
    const update = (attributes) => admin.clients.update({ id: app.id }, { attributes });
    for (const attributes of [
      { 'minimum.acr.value': 'unassigned' },
      { 'default.acr.values': 'unknown' },
      { 'acr.loa.map': '{' },
    ])
      await assert.rejects(update(attributes), (error) => error.response?.status === 400);
    await update({ 'minimum.acr.value': 'strong' });
    assert.equal((await start({ claims: essential('basic') })).status, 400);
    await update({
      'minimum.acr.value': '',
      'acr.loa.map': JSON.stringify({ employee: 1, review: 2 }),
      'default.acr.values': 'employee',
    });
    await check(await signIn(), 'employee');
    assert.equal((await start({ claims: essential('basic') })).status, 400);
    await update({ 'default.acr.values': '', 'acr.loa.map': '' });
    await stepFlow(admin);
    await admin.realms.update({ realm }, { browserFlow: 'Step up' });
    assert.deepEqual(new Set(await discover()), new Set(['0', '1', '2', 'basic', 'strong', 'another']));
    const low = await check(await signIn({ acr_values: 'basic strong' }), 'basic');
    await check(await start({ prompt: 'none' }, low), 'basic');
    await silentError({ acr_values: 'strong' }, low, 'interaction_required');
    const direct = await grant({
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid',
    });
    assert.equal(decodeJwt(direct.access_token).acr, 'basic');
    return 'ACR discovery, essential and optional levels, application mappings, password and cookie sign-in, grants and refresh passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
