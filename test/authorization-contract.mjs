import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { masterAdmin, tenant, post } from './fixture.mjs';
export const grant_type = 'urn:ietf:params:oauth:grant-type:uma-ticket';
export async function authorizationContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'permissions-' + randomUUID(),
    issuer = baseUrl + '/realms/' + realm;
  const alice = await tenant(admin, realm);
  try {
    const clients = admin.clients,
      clientId = 'invoice-api',
      secret = randomUUID();
    const { id } = await clients.create({
      clientId,
      secret,
      authorizationServicesEnabled: true,
      serviceAccountsEnabled: true,
    });
    const portal = await clients.create({
      clientId: 'portal',
      publicClient: true,
      directAccessGrantsEnabled: true,
    });
    const base = baseUrl + '/admin/realms/' + realm + '/clients/' + id + '/authz/resource-server';
    const api = async (path, body, status = body ? 201 : 200) => {
      const res = await fetch(base + path, {
        method: body ? 'POST' : 'GET',
        headers: {
          authorization: 'Bearer ' + (await admin.getAccessToken()),
          'content-type': 'application/json',
        },
        body: body ? JSON.stringify(body) : undefined,
      });
      assert.equal(res.status, status, path);
      return res.json();
    };
    const server = await clients.getResourceServer({ id });
    assert.equal(server.policyEnforcementMode, 'ENFORCING');
    assert.equal(server.decisionStrategy, 'UNANIMOUS');
    assert.equal(server.clientId, id);
    await clients.updateResourceServer({ id }, { ...server, decisionStrategy: 'AFFIRMATIVE' });
    assert.equal((await clients.getResourceServer({ id })).decisionStrategy, 'AFFIRMATIVE');
    assert.deepEqual(await clients.listResources({ id }), []);
    const view = await clients.createAuthorizationScope({ id }, { name: 'view' });
    const edit = await clients.createAuthorizationScope({ id }, { name: 'edit' });
    await clients.updateAuthorizationScope(
      { id, scopeId: view.id },
      { ...view, displayName: 'Read invoices' },
    );
    assert.equal(
      (await clients.getAuthorizationScope({ id, scopeId: view.id })).displayName,
      'Read invoices',
    );
    assert.equal((await clients.listAllScopes({ id })).length, 2);
    assert.equal((await api('/scope/search?name=view')).id, view.id);
    const resource = await clients.createResource(
      { id },
      { name: 'Invoice', type: 'invoice', uris: ['/invoices/*'], scopes: [view, edit] },
    );
    const resourceId = resource._id;
    await clients.updateResource(
      { id, resourceId },
      { ...resource, attributes: { department: ['billing'] } },
    );
    assert.deepEqual((await api('/resource/' + resourceId + '/attributes')).department, ['billing']);
    assert.equal((await clients.getResource({ id, resourceId })).owner.id, id);
    assert.equal((await api('/resource/search?name=Invoice'))._id, resourceId);
    assert.equal((await clients.listAllResourcesByScope({ id, scopeId: view.id }))[0]._id, resourceId);
    assert.equal((await clients.listScopesByResource({ id, resourceName: resourceId })).length, 2);
    for (const type of ['policy', 'permission']) {
      const providers = await api('/' + type + '/providers');
      assert.ok(providers.some((p) => p.type === 'role'));
      assert.ok(providers.some((p) => p.type === 'scope'));
    }
    const role = await admin.roles.findOneByName({ name: 'offline_access' });
    const readers = await clients.createPolicy(
      { id, type: 'role' },
      { name: 'Readers', type: 'role', roles: [{ id: role.id, required: true }] },
    );
    const permission = await clients.createPermission(
      { id, type: 'scope' },
      { name: 'Read', type: 'scope', scopes: [view.id], resources: [resourceId], policies: [readers.id] },
    );
    assert.equal((await clients.findPolicyByName({ id, name: 'Readers' })).id, readers.id);
    assert.equal((await api('/permission/search?name=Read')).id, permission.id);
    assert.ok((await clients.listPolicies({ id })).some((x) => x.id === readers.id));
    assert.equal((await clients.findPermissions({ id }))[0].id, permission.id);
    assert.equal((await clients.listAllPermissionsByScope({ id, scopeId: view.id }))[0].id, permission.id);
    assert.equal((await clients.listPermissionsByResource({ id, resourceId }))[0].id, permission.id);
    const links = { id, permissionId: permission.id };
    assert.equal((await clients.getAssociatedPolicies(links))[0].id, readers.id);
    assert.equal((await clients.getAssociatedScopes(links))[0].id, view.id);
    assert.equal((await clients.getAssociatedResources(links))[0]._id, resourceId);
    for (const [route, name, status] of [
      ['policy', 'view', 'PERMIT'],
      ['permission', 'edit', 'DENY'],
    ]) {
      const result = await api(
        '/' + route + '/evaluate',
        {
          userId: alice.id,
          clientId: portal.id,
          resources: [{ _id: resourceId, scopes: [{ name }] }],
          context: { attributes: {} },
        },
        200,
      );
      assert.equal(result.status, status);
      assert.equal(result.results[0].status, status);
      if (status === 'PERMIT') assert.deepEqual(result.rpt.authorization.permissions[0].scopes, ['view']);
    }
    const doc = await (await fetch(issuer + '/.well-known/uma2-configuration')).json();
    assert.equal(doc.issuer, issuer);
    assert.ok(doc.grant_types_supported.includes(grant_type));
    const endpoint = doc.token_endpoint;
    const login = await (
      await post(endpoint, {
        client_id: 'portal',
        grant_type: 'password',
        username: 'alice',
        password: alice.password,
      })
    ).json();
    assert.ok(login.access_token);
    const grant = async (fields, status = 200) => {
      const response = await post(
        endpoint,
        { grant_type, ...fields },
        { authorization: 'Bearer ' + login.access_token },
      );
      assert.equal(response.status, status);
      return response.json();
    };
    const target = { audience: clientId, permission: 'Invoice#view' };
    assert.equal((await grant({ ...target, response_mode: 'decision' })).result, true);
    assert.equal(
      (await grant({ ...target, permission: 'Invoice#edit', response_mode: 'decision' }, 403)).error,
      'access_denied',
    );
    assert.equal((await grant({ ...target, permission: 'Invoice#unknown' }, 400)).error, 'invalid_scope');
    const expected = [{ rsid: resourceId, rsname: 'Invoice', scopes: ['view'] }];
    assert.deepEqual(
      await grant({ ...target, permission: 'Invoice#view,edit', response_mode: 'permissions' }),
      expected,
    );
    const issued = await grant(target);
    const keys = createRemoteJWKSet(new URL(doc.jwks_uri));
    const { payload } = await jwtVerify(issued.access_token, keys, { issuer, audience: clientId });
    assert.equal(payload.sub, alice.id);
    assert.equal(payload.azp, 'portal');
    assert.deepEqual(payload.authorization.permissions, expected);
    const introspect = await (
      await post(doc.introspection_endpoint, {
        client_id: clientId,
        client_secret: secret,
        token: issued.access_token,
        token_type_hint: 'requesting_party_token',
      })
    ).json();
    assert.equal(introspect.active, true);
    assert.equal(introspect.permissions[0].resource_id, resourceId);
    const refreshed = await (
      await post(endpoint, {
        grant_type: 'refresh_token',
        client_id: 'portal',
        refresh_token: issued.refresh_token,
      })
    ).json();
    assert.deepEqual(
      (await jwtVerify(refreshed.access_token, keys, { issuer })).payload.authorization.permissions,
      expected,
    );
    const { access_token: pat } = await (
      await post(endpoint, { grant_type: 'client_credentials', client_id: clientId, client_secret: secret })
    ).json();
    const protect = async (url, method, status, body) => {
      const result = await fetch(url, {
        method,
        headers: { authorization: 'Bearer ' + pat, 'content-type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
      });
      assert.equal(result.status, status, method + ' protection endpoint');
      if (status !== 204) return result.json();
    };
    const registration = doc.resource_registration_endpoint;
    assert.ok((await protect(registration, 'GET', 200)).includes(resourceId));
    const managed = await protect(registration, 'POST', 201, {
      name: 'Receipt',
      resource_scopes: ['view'],
      uris: ['/receipts'],
    });
    const managedUrl = registration + '/' + managed._id;
    assert.equal((await protect(managedUrl, 'GET', 200)).resource_scopes[0].name, 'view');
    await protect(managedUrl, 'PUT', 204, { ...managed, displayName: 'Order receipt' });
    assert.equal((await protect(managedUrl, 'GET', 200)).displayName, 'Order receipt');
    await protect(managedUrl, 'DELETE', 204);
    const { ticket } = await protect(doc.permission_endpoint, 'POST', 201, [
      { resource_id: resourceId, resource_scopes: ['view'] },
    ]);
    assert.deepEqual(await grant({ ticket, response_mode: 'permissions' }), expected);
    const settings = await clients.exportResource({ id });
    assert.equal(settings.resources[0].name, 'Invoice');
    assert.equal(
      JSON.parse(settings.policies.find((p) => p.name === 'Readers').config.roles)[0].id,
      'offline_access',
    );
    const copy = await clients.create({
      clientId: 'copy',
      serviceAccountsEnabled: true,
      authorizationServicesEnabled: true,
    });
    await clients.importResource(copy, settings);
    const copied = await clients.listResources(copy);
    assert.equal(copied[0].name, 'Invoice');
    assert.notEqual(copied[0]._id, resourceId);
    assert.equal(
      (await grant({ audience: 'copy', permission: 'Invoice#view', response_mode: 'decision' })).result,
      true,
    );
    const user = await api('/policy', {
      name: 'Alice',
      type: 'user',
      config: { users: JSON.stringify([alice.id]) },
    });
    const other = await api('/permission', {
      name: 'Write',
      type: 'scope',
      config: {
        resources: JSON.stringify([resourceId]),
        scopes: JSON.stringify([edit.id]),
        applyPolicies: JSON.stringify([user.id]),
      },
    });
    assert.equal(
      (await grant({ ...target, permission: 'Invoice#edit', response_mode: 'decision' })).result,
      true,
    );
    await clients.delPermission({ id, type: 'scope', permissionId: other.id });
    await clients.delPolicy({ id, policyId: user.id });
    await clients.delResource({ id, resourceId });
    await clients.delAuthorizationScope({ id, scopeId: view.id });
    await clients.delAuthorizationScope({ id, scopeId: edit.id });
    assert.deepEqual(await clients.findPermissions({ id }), []);
    return 'Authorization settings, role and scope decisions, signed permission grants, refresh and protection tickets passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
