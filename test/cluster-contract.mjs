import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { post, tenant, masterAdmin } from './fixture.mjs';

export async function clusterContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'cluster-' + randomUUID();
  const alice = await tenant(admin, realm);
  const root = baseUrl + '/admin/realms/' + realm + '/';
  const clients = admin.clients;
  const url = baseUrl + '/realms/' + realm + '/protocol/openid-connect/';
  const headers = async () => ({
    authorization: 'Bearer ' + (await admin.getAccessToken()),
    'content-type': 'application/json',
  });
  try {
    const { id } = await clients.create({ clientId: 'reports', notBefore: 61 });
    const lookup = () => clients.findOne({ id });
    assert.equal((await lookup()).nodeReRegistrationTimeout, -1);
    const names = ['a.example.org', 'b.example.org'];
    for (const node of [...names, names[0]]) await clients.addClusterNode({ id, node });
    const { registeredNodes } = await lookup();
    assert.deepEqual(Object.keys(registeredNodes).sort(), names);
    for (const at of Object.values(registeredNodes))
      assert.ok(Math.abs(at - Math.floor(Date.now() / 1000)) < 60);
    await clients.update(
      { id },
      { nodeReRegistrationTimeout: 120, registeredNodes: { 'c.example.org': 42 } },
    );
    assert.equal((await lookup()).nodeReRegistrationTimeout, 120);
    assert.equal((await lookup()).notBefore, 61);
    assert.deepEqual((await lookup()).registeredNodes, { ...registeredNodes, 'c.example.org': 42 });
    assert.deepEqual(await clients.testNodesAvailable({ id }), {});
    assert.deepEqual(await clients.pushRevocation({ id }), {});
    assert.deepEqual(await admin.realms.pushRevocation({ realm }), {});
    for (const node of [...names, 'c.example.org']) await clients.deleteClusterNode({ id, node });
    assert.equal((await lookup()).registeredNodes, undefined);
    await assert.rejects(
      clients.deleteClusterNode({ id, node: 'missing' }),
      (e) => e.response?.status === 404,
    );
    const actions = await (
      await fetch(root + 'credential-registrators', { headers: await headers() })
    ).json();
    for (const alias of [
      'CONFIGURE_TOTP',
      'webauthn-register',
      'webauthn-register-passwordless',
      'CONFIGURE_RECOVERY_AUTHN_CODES',
    ])
      assert.ok(actions.includes(alias));
    const [management] = await clients.find({ clientId: 'realm-management' });
    for (const name of ['view-clients', 'manage-clients', 'view-realm', 'manage-realm', 'manage-users']) {
      const role = await clients.findRole({ id: management.id, roleName: name });
      const link = { id: alice.id, clientUniqueId: management.id, roles: [role] };
      await admin.users.addClientRoleMappings(link);
      const grant = await post(url + 'token', {
        username: 'alice',
        password: alice.password,
        client_id: 'admin-cli',
        grant_type: 'password',
      });
      assert.equal(grant.status, 200);
      const token = (await grant.json()).access_token;
      const check = async (method, path, expected, body) => {
        const result = await fetch(root + path, {
          method,
          headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
          body: body && JSON.stringify(body),
        });
        await result.arrayBuffer();
        assert.equal(result.status, expected, name + ' ' + path);
      };
      const clientPath = 'clients/' + id + '/';
      await check('GET', clientPath + 'test-nodes-available', name === 'manage-clients' ? 200 : 403);
      await check('POST', clientPath + 'nodes', name === 'manage-clients' ? 204 : 403, {
        node: 'east.example.org',
      });
      await check('POST', clientPath + 'push-revocation', name === 'manage-clients' ? 200 : 403);
      await check('POST', 'push-revocation', name === 'manage-realm' ? 200 : 403);
      await check('GET', 'credential-registrators', name.endsWith('-realm') ? 200 : 403);
      await check(
        'PUT',
        'users/' + alice.id + '/disable-credential-types',
        name === 'manage-users' ? 204 : 403,
        ['otp'],
      );
      await admin.users.delClientRoleMappings(link);
    }
    return 'Cluster node registration, notification reports, credential registrators and administrator roles passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
