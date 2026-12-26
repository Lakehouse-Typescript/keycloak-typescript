import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post, tenant } from './fixture.mjs';

export async function photoClient(admin, redirectUri) {
  const clientId = 'photo',
    secret = randomUUID();
  const { id } = await admin.clients.create({
    clientId,
    secret,
    name: 'Photo Album',
    consentRequired: true,
    alwaysDisplayInConsole: true,
    publicClient: false,
    directAccessGrantsEnabled: true,
    redirectUris: [redirectUri],
    attributes: { 'post.logout.redirect.uris': '+' },
  });
  const extra = await admin.clientScopes.create({
    name: 'gallery',
    protocol: 'openid-connect',
    description: 'Photos only',
    attributes: {
      'display.on.consent.screen': 'true',
      'include.in.token.scope': 'true',
      'consent.screen.text': 'Read photos',
    },
  });
  await admin.clients.addOptionalClientScope({ id, clientScopeId: extra.id });
  const defaults = await admin.clients.listDefaultClientScopes({ id });
  return { id, clientId, secret, extra, email: defaults.find((s) => s.name === 'email') };
}
export async function consentContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'approval-' + randomUUID(),
    issuer = baseUrl + '/realms/' + realm;
  const alice = await tenant(admin, realm);
  try {
    const { id, clientId, secret, extra, email } = await photoClient(admin, 'https://example.org/callback');
    assert.equal((await admin.clients.findOne({ id })).fullScopeAllowed, false);
    const list = () => admin.users.listConsents({ id: alice.id });
    const revoke = () => admin.users.revokeConsent({ id: alice.id, clientId });
    const login = async (client_id) =>
      post(issuer + '/protocol/openid-connect/token', {
        grant_type: 'password',
        username: 'alice',
        password: alice.password,
        scope: 'openid profile email',
        client_id,
        ...(client_id === clientId ? { client_secret: secret } : {}),
      });
    const blocked = await login(clientId);
    assert.equal(blocked.status, 400);
    assert.equal((await blocked.json()).error, 'invalid_client');
    const { access_token } = await (await login('admin-cli')).json();
    const account = async (path, method = 'GET', status = 200, ids) => {
      const response = await fetch(issuer + '/account/applications' + path, {
        method,
        headers: {
          authorization: 'Bearer ' + access_token,
          accept: 'application/json',
          'content-type': 'application/json',
        },
        ...(ids ? { body: JSON.stringify({ grantedScopes: ids.map((id) => ({ id })) }) } : {}),
      });
      assert.equal(response.status, status, method + ' ' + path);
      if (status === 200) return response.json();
    };
    const path = '/photo/consent';
    assert.deepEqual(await list(), []);
    const app = (await account('?name=album')).find((c) => c.clientId === clientId);
    assert.equal(app.clientName, 'Photo Album');
    assert.equal(app.userConsentRequired, true);
    assert.equal(app.inUse, false);
    assert.ok(!app.consent);
    await account(path, 'GET', 204);
    await account(path, 'POST', 400, [randomUUID()]);
    const first = await account(path, 'POST', 200, [email.id, extra.id]);
    assert.ok(first.createdDate > 0);
    assert.deepEqual(first.grantedScopes.map((s) => s.displayText).sort(), ['Email address', 'Read photos']);
    const details = await account(path + '?briefRepresentation=false');
    const gallery = details.grantedScopes.find((s) => s.id === extra.id);
    assert.equal(gallery.protocol, 'openid-connect');
    assert.equal(gallery.description, 'Photos only');
    assert.equal(gallery.displayTest, 'Read photos');
    const [saved] = await list();
    assert.equal(saved.clientId, clientId);
    assert.equal(saved.createdDate, first.createdDate);
    assert.deepEqual(saved.grantedClientScopes.sort(), ['email', 'gallery']);
    assert.deepEqual(saved.additionalGrants, []);
    const next = await account(path, 'PUT', 200, [extra.id]);
    assert.equal(next.createdDate, first.createdDate);
    assert.ok(next.lastUpdatedDate >= first.lastUpdatedDate);
    assert.deepEqual((await list())[0].grantedClientScopes, ['gallery']);
    await account('/photo/sessions', 'DELETE', 204);
    assert.equal((await account(path)).grantedScopes.length, 1);
    await revoke();
    await assert.rejects(revoke, (e) => e.response?.status === 404);
    await account(path, 'GET', 204);
    await account(path, 'POST', 200, [email.id]);
    await account(path, 'DELETE', 204);
    await account(path, 'DELETE', 204);
    assert.deepEqual(await list(), []);
    return 'Consent grants, replacements, account applications and administrative revocation passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
