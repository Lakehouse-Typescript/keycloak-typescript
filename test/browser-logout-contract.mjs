import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { offlineClient } from './offline-contract.mjs';

export async function browserLogoutContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'logout-' + randomUUID(),
    alice = await tenant(admin, realm);
  try {
    const {
      id,
      clientId: client_id,
      issuer,
      login,
      info,
      form,
    } = await offlineClient(admin, baseUrl, realm, alice);
    assert.equal((await admin.realms.findOne({ realm })).accessCodeLifespanUserAction, 300);
    const endpoint = issuer + '/protocol/openid-connect/logout';
    const get = (q = {}, path = '') =>
      fetch(endpoint + path + '?' + new URLSearchParams(q), { redirect: 'manual' });
    const uri = 'https://app.example.org/end?via=logout',
      extra = 'https://app.example.org/other';
    const state = 'abc ?+#=& ü';
    const params = { client_id, post_logout_redirect_uri: uri, state };
    const original = await admin.clients.findOne({ id });
    const configure = (attributes = {}, enabled = true) =>
      admin.clients.update({ id }, { ...original, enabled, redirectUris: [uri], attributes });
    await configure();
    const redirect = async (res, expected = uri) => {
      assert.equal(res.status, 302);
      const target = new URL(expected);
      target.searchParams.set('state', state);
      const actual = new URL(res.headers.get('location'));
      assert.deepEqual([...actual.searchParams], [...target.searchParams]);
      assert.equal(actual.origin + actual.pathname, target.origin + target.pathname);
    };
    const page = async (res, confirm = false) => {
      assert.equal(res.status, 200);
      assert.ok(res.headers.get('content-type').includes('text/html'));
      const html = await res.text();
      assert.equal(html.includes('id="kc-logout"'), confirm);
      assert.ok(html.includes(confirm ? 'Do you want to log out?' : 'You are logged out'));
      return html;
    };
    await page(await get(), true);
    await page(await post(endpoint, { client_id }), true);
    await page(await get({ client_id: 'missing' }), true);
    assert.equal((await get({}, '/logout-confirm')).status, 400);
    assert.equal((await post(endpoint + '/logout-confirm', {})).status, 400);
    await redirect(await get(params));
    await redirect(await post(endpoint, params));
    await admin.realms.updateConfigEvents(
      { realm },
      { eventsEnabled: true, enabledEventTypes: ['LOGOUT', 'LOGOUT_ERROR'] },
    );
    const signIn = await login('openid'),
      id_token_hint = signIn.id_token;
    const cases = [
      [{ post_logout_redirect_uri: uri }, 'invalid_request', 'Missing parameters: id_token_hint'],
      [{ ...params, client_id: 'missing' }, 'invalid_redirect_uri', 'Invalid redirect uri'],
      [{ ...params, post_logout_redirect_uri: extra }, 'invalid_redirect_uri', 'Invalid redirect uri'],
      [
        { ...params, id_token_hint, client_id: 'account' },
        'invalid_token',
        'Invalid parameter: id_token_hint',
      ],
      [
        { ...params, id_token_hint: signIn.access_token },
        'invalid_token',
        'Invalid parameter: id_token_hint',
      ],
      [{ ...params, id_token_hint: 'invalid' }, 'invalid_token', 'Invalid parameter: id_token_hint'],
      [{ ...params, state: 'a'.repeat(4001) }, 'invalid_request', 'Invalid parameter: state'],
    ];
    for (const [fields, , message] of cases) {
      const denied = await get(fields);
      assert.equal(denied.status, 400);
      assert.ok(denied.headers.get('content-type').includes('text/html'));
      const text = await denied.text();
      assert.ok(text.includes(message));
      assert.ok(!text.includes(id_token_hint));
    }
    const errors = await admin.realms.findEvents({ realm, type: ['LOGOUT_ERROR'] });
    assert.deepEqual(errors.map((e) => e.error).sort(), cases.map(([, error]) => error).sort());
    assert.ok(!JSON.stringify(errors).includes(id_token_hint));
    await configure({}, false);
    assert.equal((await get({ ...params, id_token_hint })).status, 400);
    await configure({ 'post.logout.redirect.uris': '-' });
    assert.equal((await get({ ...params, id_token_hint })).status, 400);
    assert.equal(await info(signIn), 200);
    await configure({ 'post.logout.redirect.uris': '+##' + extra });
    await redirect(await get({ ...params, id_token_hint }));
    assert.equal(await info(signIn), 401);
    await redirect(await get({ id_token_hint, post_logout_redirect_uri: extra, state }), extra);
    const next = await login('openid');
    await page(await post(endpoint, { id_token_hint: next.id_token }));
    assert.equal(await info(next), 401);
    await page(await get({ id_token_hint: next.id_token }));
    const withState = extra + '?state=old';
    await configure({ 'post.logout.redirect.uris': withState });
    assert.equal((await get({ ...params, post_logout_redirect_uri: withState })).status, 400);
    await configure({ 'post.logout.redirect.uris': withState, 'allow.oidc.params.in.redirect.uris': 'true' });
    await redirect(await get({ ...params, post_logout_redirect_uri: withState }), withState);
    await configure({ 'logout.confirmation.enabled': 'true', 'post.logout.redirect.uris': '+' });
    const signedOut = await page(await get(params));
    assert.ok(signedOut.includes('https://app.example.org/end?via=logout'));
    const last = await login('openid');
    assert.equal((await form('logout', { refresh_token: last.refresh_token })).status, 204);
    assert.equal(await info(last), 401);
    return 'OpenID Connect browser logout, confirmation and redirects passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
