import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { masterAdmin, tenant, post } from './fixture.mjs';
import { grant_type } from './authorization-contract.mjs';

export async function policyContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'policies-' + randomUUID(),
    alice = await tenant(admin, realm);
  try {
    const clients = admin.clients,
      clientId = 'catalog',
      target = { clientId, serviceAccountsEnabled: true, authorizationServicesEnabled: true };
    const { id } = await clients.create(target);
    const portal = await clients.create({
      clientId: 'reader',
      publicClient: true,
      directAccessGrantsEnabled: true,
    });
    const { id: groupId } = await admin.groups.create({ name: 'Sales' });
    await admin.users.addToGroup({ id: alice.id, groupId });
    const profile = (await admin.clientScopes.find()).find((s) => s.name === 'profile');
    const endpoint = baseUrl + '/realms/' + realm + '/protocol/openid-connect/token';
    const login = await (
      await post(endpoint, {
        client_id: 'reader',
        grant_type: 'password',
        username: 'alice',
        password: alice.password,
      })
    ).json();
    const request = async (permission, status = 200, fields = {}) => {
      const result = await post(
        endpoint,
        { grant_type, audience: clientId, response_mode: 'decision', permission, ...fields },
        { authorization: 'Bearer ' + login.access_token },
      );
      assert.equal(result.status, status, permission);
      return result.json();
    };
    const policy = (type, name, data) => clients.createPolicy({ id, type }, { type, name, ...data });
    const rules = [];
    for (const [type, settings] of [
      ['group', { groups: [{ id: groupId, extendChildren: true }] }],
      ['client', { clients: [portal.id] }],
      ['client-scope', { clientScopes: [{ id: profile.id, required: true }] }],
      ['time', { year: '2000', yearEnd: '2099' }],
      ['regex', { targetClaim: 'email', pattern: '.+@example[.]org' }],
    ]) {
      const rule = await policy(type, type, settings);
      rules.push(rule.id);
      assert.equal((await clients.findOnePolicyWithType({ id, type, policyId: rule.id })).name, type);
    }
    const all = await policy('aggregate', 'All conditions', {
      policies: rules,
      decisionStrategy: 'UNANIMOUS',
    });
    const negative = await policy('user', 'Exclude Alice', { users: [alice.id], logic: 'NEGATIVE' });
    const item = await clients.createResource(
      { id },
      { name: 'Item', type: 'product', uris: ['/products/*'] },
    );
    const permission = await clients.createPermission(
      { id, type: 'resource' },
      {
        type: 'resource',
        name: 'Access',
        resources: [item._id],
        policies: [all.id, negative.id],
        decisionStrategy: 'UNANIMOUS',
      },
    );
    const args = { id, type: 'resource', permissionId: permission.id };
    assert.equal((await request('Item', 403)).error, 'access_denied');
    for (const decisionStrategy of ['AFFIRMATIVE', 'CONSENSUS', 'UNANIMOUS']) {
      await clients.updatePermission(args, { ...permission, decisionStrategy });
      const ok = decisionStrategy === 'AFFIRMATIVE';
      const result = await request('Item', ok ? 200 : 403);
      if (ok) assert.equal(result.result, true);
      else assert.equal(result.error, 'access_denied');
    }
    await clients.updatePermission(args, { ...permission, policies: [all.id] });
    assert.equal((await request('Item')).result, true);
    assert.equal(
      (
        await request('/products/42', 200, {
          permission_resource_format: 'uri',
          permission_resource_matching_uri: 'true',
        })
      ).result,
      true,
    );
    const copy = await clients.create({ ...target, clientId: 'catalog-v2' });
    await clients.importResource(copy, await clients.exportResource({ id }));
    assert.equal((await request('Item', 200, { audience: 'catalog-v2' })).result, true);
    await admin.users.delFromGroup({ id: alice.id, groupId });
    assert.equal((await request('Item', 403)).error, 'access_denied');
    return 'Group, client, client scope, time, regex, negative logic and aggregated policy evaluation passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
