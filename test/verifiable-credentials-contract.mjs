import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { post, tenant } from './fixture.mjs';

export async function vcContract(admin, enabled = true, consoleCheck = false) {
  const realm = 'vc-' + randomUUID();
  const { id, password } = await tenant(admin, realm);
  const issuer = admin.baseUrl + '/realms/' + realm;
  const root = admin.baseUrl + '/admin/realms/' + realm;
  const path = '/users/' + id + '/vc/credentials';
  const self = 'verifiable-credentials';
  const signIn = async () => {
    const r = await post(issuer + '/protocol/openid-connect/token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      username: 'alice',
      password,
    });
    assert.equal(r.status, 200);
    return (await r.json()).access_token;
  };
  let token = await signIn();
  const call = async (p, status = 200, method = 'GET', body) => {
    const own = !p.startsWith('/');
    const r = await fetch(own ? issuer + '/account/' + p : root + p, {
      method,
      headers: {
        authorization: 'Bearer ' + (own ? token : await admin.getAccessToken()),
        accept: 'application/json',
        ...(body ? { 'content-type': 'application/json' } : {}),
      },
      body: JSON.stringify(body),
    });
    assert.equal(r.status, status, method + ' ' + p + ' expected ' + status + ' got ' + r.status);
    if (status !== 204 && status !== 201) return r.json();
  };
  try {
    const server = await (
      await fetch(admin.baseUrl + '/admin/serverinfo', {
        headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) },
      })
    ).json();
    assert.equal(server.features.find((f) => f.name === 'OID4VC_VCI').enabled, enabled);
    assert.equal((await admin.realms.findOne({ realm })).verifiableCredentialsEnabled, false);
    const [account] = await admin.clients.find({ clientId: 'account' });
    const roles = await admin.clients.listRoles({ id: account.id });
    const view = roles.find((r) => r.name === 'view-verifiable-credentials');
    const manage = roles.find((r) => r.name === 'manage-verifiable-credentials');
    assert.equal(!!view && !!manage, enabled);
    const scopes = (await admin.clientScopes.find()).filter((s) => s.protocol === 'oid4vc');
    assert.deepEqual(
      scopes.map((s) => s.name).sort(),
      enabled ? ['oid4vc_natural_person_jwt', 'oid4vc_natural_person_sd'] : [],
    );
    const gate = {
      errorMessage: enabled
        ? 'Verifiable credentials not enabled for the realm'
        : 'Feature oid4vc-vci not enabled',
    };
    for (const p of [path, self, 'v1alpha1/issued-verifiable-credentials'])
      assert.deepEqual(await call(p, 400), gate);
    await admin.realms.update({ realm }, { verifiableCredentialsEnabled: true });
    assert.equal((await admin.realms.findOne({ realm })).verifiableCredentialsEnabled, enabled);
    const name = 'employee';
    const scope = {
      name,
      protocol: 'oid4vc',
      attributes: {
        'vc.credential_configuration_id': 'employee-card',
        'vc.format': 'jwt_vc_json',
        'include.in.token.scope': 'true',
      },
    };
    await call('/client-scopes', enabled ? 201 : 400, 'POST', scope);
    if (!enabled) {
      assert.deepEqual(await call(path, 400), gate);
      return;
    }
    assert.equal(server.protocolMapperTypes.oid4vc.length, 8);
    assert.equal(server.builtinProtocolMappers.oid4vc.length, 5);
    for (const s of scopes) {
      assert.equal(s.protocolMappers.length, 4);
      assert.equal(s.attributes['vc.credential_configuration_id'], s.name);
    }
    const entry = (await admin.clientScopes.find()).find((s) => s.name === name);
    const [cli] = await admin.clients.find({ clientId: 'admin-cli' });
    await call('/clients/' + cli.id + '/optional-client-scopes/' + entry.id, 204, 'PUT');
    if (consoleCheck) {
      const res = await fetch(issuer + '/account/', { headers: { accept: 'text/html' } });
      assert.equal(res.status, 200);
      assert.match(await res.text(), /"isOid4VciEnabled"\s*:\s*false/);
    }
    assert.deepEqual(await call(path), []);
    const grant = { credentialScopeName: name };
    for (const [patch, message] of [
      [{ createdDate: 1 }, 'Created date not expected to be specified'],
      [{ revision: 'custom' }, 'Revision not expected to be specified'],
      [{ credentialScopeName: 'profile' }, 'Client scope has incorrect protocol'],
      [{ credentialScopeName: 'missing' }, 'Client scope does not exists'],
    ])
      assert.deepEqual(await call(path, 400, 'POST', { ...grant, ...patch }), { errorMessage: message });
    const [management] = await admin.clients.find({ clientId: 'realm-management' });
    const delegate = async (roleName) => {
      const role = await admin.clients.findRole({ id: management.id, roleName });
      await admin.users.addClientRoleMappings({ id, clientUniqueId: management.id, roles: [role] });
      return signIn();
    };
    const delegated = async (bearer, method) =>
      fetch(root + path, {
        method,
        headers: { authorization: 'Bearer ' + bearer, 'content-type': 'application/json' },
        ...(method === 'POST' ? { body: JSON.stringify(grant) } : {}),
      });
    const viewer = await delegate('view-users');
    assert.equal((await delegated(viewer, 'GET')).status, 200);
    assert.equal((await delegated(viewer, 'POST')).status, 403);
    const writer = await delegate('manage-users');
    const response = await delegated(writer, 'POST');
    assert.equal(response.status, 200);
    const created = await response.json();
    const { userAttributes, ...visible } = created;
    assert.equal(visible.credentialConfigurationId, 'employee-card');
    assert.equal(visible.credentialScopeName, name);
    assert.ok(visible.createdDate > 0 && visible.createdDate === visible.updatedDate && visible.revision);
    assert.deepEqual(userAttributes, {
      username: ['alice'],
      firstName: ['A'],
      lastName: ['B'],
      email: ['alice@example.org'],
    });
    await call(path, 409, 'POST', grant);
    await admin.users.update({ id }, { firstName: 'Ada' });
    assert.deepEqual(await call(path), [created]);
    for (const p of [self, self + '/', 'v1alpha1/' + self]) assert.deepEqual(await call(p), [visible]);
    await call('v1alpha1/' + self + '/', 404);
    await call('v1alpha1/issued-verifiable-credentials/', 404);
    assert.deepEqual(await call('issued-verifiable-credentials'), []);
    assert.deepEqual(await call('/users/' + id + '/vc/issued-credentials'), []);
    await call('issued-verifiable-credentials/missing', 404, 'DELETE');
    const updated = await call(path + '/' + name, 200, 'PUT');
    assert.deepEqual(updated.userAttributes.firstName, ['Ada']);
    assert.equal(updated.createdDate, created.createdDate);
    assert.ok(updated.updatedDate >= created.updatedDate);
    assert.notEqual(updated.revision, created.revision);
    await call(path + '/' + name, 204, 'DELETE');
    await call(path + '/' + name, 404, 'PUT');
    const custom = await call(path, 200, 'POST', {
      ...grant,
      userAttributes: { team: ['red', 'blue'] },
      updatedDate: 123,
    });
    assert.deepEqual(custom.userAttributes, { team: ['red', 'blue'] });
    assert.equal(custom.updatedDate, 123);
    assert.equal((await call(self))[0].userAttributes, undefined);
    await admin.users.delRealmRoleMappings({ id, roles: await admin.users.listRealmRoleMappings({ id }) });
    await admin.users.addClientRoleMappings({ id, clientUniqueId: account.id, roles: [view] });
    token = await signIn();
    assert.equal((await call(self)).length, 1);
    await call(self + '/' + name, 403, 'DELETE');
    await admin.users.addClientRoleMappings({ id, clientUniqueId: account.id, roles: [manage] });
    token = await signIn();
    await call('v1alpha1/' + self + '/' + name, 204, 'DELETE');
    await call(self + '/' + name, 404, 'DELETE');
    assert.deepEqual(await call(path), []);
    await call(path, 200, 'POST', grant);
    await admin.clientScopes.del({ id: entry.id });
    assert.deepEqual(await call(path), []);
    console.log(
      'Credential grants, immutable snapshots, revision refresh, account privacy, revocation and scope cleanup passed',
    );
  } finally {
    admin.setConfig({ realmName: 'master' });
    await admin.realms.del({ realm });
  }
}
