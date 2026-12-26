import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { adminCall } from './client-policy-contract.mjs';

export const definition = (name, config, parent = 'oidc') => ({ name, provider: 'default', parent, config });
const fixed = (value) => ({ applicable: true, value });
export async function clientTypeContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'types-' + randomUUID();
  const user = await tenant(admin, realm);
  const get = async () => {
    const r = await adminCall(admin, realm, 'client-types');
    assert.equal(r.status, 200);
    return r.data;
  };
  const put = async (types, expected = 204) => {
    const r = await adminCall(admin, realm, 'client-types', {
      'client-types': types,
      'global-client-types': [],
    });
    assert.equal(r.status, expected, JSON.stringify(r.data));
    return r.data;
  };
  const device = 'oauth2.device.authorization.grant.enabled';
  const base = definition('browser-base', {
    publicClient: fixed(true),
    standardFlowEnabled: fixed(true),
    directAccessGrantsEnabled: fixed(false),
    [device]: fixed('true'),
  });
  const child = definition('portal', { standardFlowEnabled: { applicable: false } }, base.name);
  const read = (id) => admin.clients.findOne({ id });
  try {
    const initial = await get();
    assert.deepEqual(initial['client-types'], []);
    assert.deepEqual(
      initial['global-client-types'].map((t) => t.name),
      ['sla', 'oidc', 'service-account', 'saml'],
    );
    const serviceType = initial['global-client-types'].find((t) => t.name === 'service-account');
    assert.equal(serviceType.parent, 'oidc');
    assert.deepEqual(serviceType.config.serviceAccountsEnabled, fixed(true));
    await put([base, child]);
    assert.deepEqual(await get(), { ...initial, 'client-types': [base, child] });
    for (const invalid of [
      [base, base],
      [{ ...base, name: 'oidc' }],
      [{ ...base, provider: 'missing' }],
      [definition('bad', { publicClient: { value: true } })],
      [definition('bad', { publicClient: { applicable: false, value: true } })],
    ]) {
      await put(invalid, 400);
      assert.deepEqual((await get())['client-types'], [base, child]);
    }
    const reject = async (body, field) => {
      const r = await adminCall(admin, realm, 'clients', { clientId: 'invalid', ...body }, 'POST');
      assert.equal(r.status, 400);
      if (field) assert.ok(r.data.params.includes(field));
    };
    await reject({ type: 'unknown' });
    await reject({ type: 'portal', publicClient: false }, 'publicClient');
    await reject({ type: 'portal', attributes: { [device]: 'false' } }, device);
    const service = await admin.clients.create({
      clientId: 'worker',
      type: 'service-account',
      standardFlowEnabled: true,
      redirectUris: ['https://example.org/'],
    });
    const machine = await read(service.id);
    assert.equal(machine.type, 'service-account');
    assert.equal(machine.standardFlowEnabled, false);
    assert.equal(machine.serviceAccountsEnabled, true);
    assert.deepEqual(machine.redirectUris, []);
    assert.equal((await admin.clients.getServiceAccountUser(service)).username, 'service-account-worker');
    const { value } = await admin.clients.getClientSecret(service);
    const endpoint = baseUrl + '/realms/' + realm + '/protocol/openid-connect/token';
    assert.equal(
      (await post(endpoint, { client_id: 'worker', client_secret: value, grant_type: 'client_credentials' }))
        .status,
      200,
    );
    const saml = await admin.clients.create({ clientId: 'assertions', type: 'saml' });
    assert.equal((await read(saml.id)).protocol, 'saml');
    const { id } = await admin.clients.create({
      clientId: 'demo',
      type: 'portal',
      standardFlowEnabled: true,
    });
    const app = await read(id);
    assert.equal(app.publicClient, true);
    assert.equal(app.protocol, 'openid-connect');
    assert.equal(app.standardFlowEnabled, false);
    assert.equal(app.directAccessGrantsEnabled, false);
    assert.equal(app.attributes[device], 'true');
    for (const body of [
      { description: 'missing type' },
      { type: 'oidc' },
      { type: 'portal', publicClient: false },
      { type: 'portal', attributes: { [device]: 'false' } },
    ]) {
      const r = await adminCall(admin, realm, 'clients/' + id, body);
      assert.equal(r.status, 400);
    }
    await admin.clients.update(
      { id },
      { type: 'portal', description: 'New name', standardFlowEnabled: true },
    );
    assert.equal((await read(id)).description, 'New name');
    assert.equal((await read(id)).standardFlowEnabled, false);
    const login = () =>
      post(endpoint, {
        grant_type: 'password',
        client_id: 'demo',
        username: 'alice',
        password: user.password,
      });
    assert.equal((await login()).status, 400);
    const revised = { ...base, config: { ...base.config, directAccessGrantsEnabled: fixed(true) } };
    await put([revised, child]);
    assert.equal((await read(id)).directAccessGrantsEnabled, true);
    assert.equal((await login()).status, 200);
    const snapshot = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: false });
    assert.deepEqual(JSON.parse(snapshot.attributes['client-types']), { 'client-types': [revised, child] });
    assert.equal(snapshot.clients.find((c) => c.clientId === 'demo').type, 'portal');
    const [management] = await admin.clients.find({ clientId: 'realm-management' });
    for (const [roleName, expected] of [
      ['view-realm', 403],
      ['manage-realm', 204],
    ]) {
      const role = await admin.clients.findRole({ id: management.id, roleName });
      const payload = { id: user.id, clientUniqueId: management.id, roles: [role] };
      await admin.users.addClientRoleMappings(payload);
      const auth = await post(endpoint, {
        grant_type: 'password',
        client_id: 'admin-cli',
        username: 'alice',
        password: user.password,
      });
      assert.equal(auth.status, 200);
      const token = (await auth.json()).access_token;
      const actor = { baseUrl, getAccessToken: async () => token };
      assert.equal((await adminCall(actor, realm, 'client-types')).status, 200);
      assert.equal(
        (await adminCall(actor, realm, 'client-types', { 'client-types': [revised, child] })).status,
        expected,
      );
      await admin.users.delClientRoleMappings(payload);
    }
    await admin.clients.del({ id });
    await put([]);
    assert.deepEqual(await get(), initial);
    return 'Global and realm client types, inheritance, validation, grant changes, export and permissions passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
