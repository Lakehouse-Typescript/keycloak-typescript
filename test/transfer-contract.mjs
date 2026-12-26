import { randomUUID } from 'node:crypto';
import { strict as assert } from 'node:assert';
import { decodeJwt } from 'jose';
import { masterAdmin, post } from './fixture.mjs';

export async function transferContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'transfer-' + randomUUID();
  const api = admin.realms;
  await api.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  const apply = (rep) => api.partialImport({ realm, rep });
  const lookup = (path) => api.getGroupByPath({ realm, path });
  const snapshot = (exportClients, exportGroupsAndRoles) =>
    api.export({ realm, exportClients, exportGroupsAndRoles });
  const { data, secret, userPassword, providerSecret, user } = transferData();
  const summary = (r) => [r.added, r.overwritten, r.skipped, r.results.length];
  const expected = [
    'CLIENT portal',
    'REALM_ROLE staff',
    'REALM_ROLE basic-reader',
    'CLIENT_ROLE portal-->submit',
    'CLIENT_ROLE portal-->report',
    'GROUP HQ',
    'USER mira',
    'IDP partner',
    'IDP_MAPPER cost center',
  ].sort();
  try {
    const empty = await apply({});
    assert.deepEqual(summary(empty), [0, 0, 0, 0]);
    const added = await apply({ ...data, ifResourceExists: 'FAIL' });
    assert.deepEqual(summary(added), [9, 0, 0, 9]);
    assert.ok(added.results.every((r) => r.action === 'ADDED' && r.id));
    assert.deepEqual(added.results.map((r) => r.resourceType + ' ' + r.resourceName).sort(), expected);
    const clientId = added.results.find((r) => r.resourceType === 'CLIENT').id;
    assert.ok(added.results.filter((r) => r.resourceType === 'CLIENT_ROLE').every((r) => r.id === clientId));
    const parent = await lookup('HQ'),
      child = await lookup('/HQ/Data');
    assert.equal(parent.subGroupCount, 1);
    assert.deepEqual(parent.subGroups, []);
    assert.deepEqual(parent.realmRoles, ['staff']);
    assert.equal(child.parentId, parent.id);
    assert.deepEqual(child.attributes.office, ['Bremen']);
    assert.deepEqual(child.clientRoles.portal, ['report']);
    assert.equal((await lookup('HQ/Data')).id, child.id);
    await assert.rejects(lookup('missing/Data'), (e) => e.response?.status === 404);
    await api.addDefaultGroup({ realm, id: parent.id });
    const id = added.results.find((r) => r.resourceType === 'USER').id;
    assert.equal((await admin.users.listGroups({ id }))[0].path, child.path);
    assert.ok(
      (await admin.users.listClientRoleMappings({ id, clientUniqueId: clientId })).some(
        (r) => r.name === 'submit',
      ),
    );
    const auth = await post(baseUrl + '/realms/' + realm + '/protocol/openid-connect/token', {
      grant_type: 'password',
      client_id: 'portal',
      client_secret: secret,
      username: 'mira',
      password: userPassword,
      scope: 'openid',
    });
    assert.equal(auth.status, 200);
    const claims = decodeJwt((await auth.json()).access_token);
    assert.ok(claims.realm_access.roles.includes('staff'));
    assert.ok(claims.resource_access.portal.roles.includes('report'));
    assert.ok(claims.resource_access.portal.roles.includes('submit'));

    const skipped = await apply({ ...data, ifResourceExists: 'SKIP' });
    assert.deepEqual(summary(skipped), [0, 0, 9, 9]);
    assert.ok(skipped.results.every((r) => r.action === 'SKIPPED'));
    await assert.rejects(
      apply({ clients: [{ clientId: 'rollback' }], users: [user] }),
      (e) => e.response?.status === 409,
    );
    assert.equal((await admin.clients.find({ clientId: 'rollback' })).length, 0);
    await assert.rejects(
      apply({ roles: { client: { absent: [{ name: 'role' }] } } }),
      (e) => e.response?.status === 412,
    );
    const mixed = await apply({
      ifResourceExists: 'SKIP',
      users: [
        { username: 'mira', firstName: 'Skipped' },
        { username: 'lev', enabled: false },
      ],
    });
    assert.deepEqual(summary(mixed), [1, 0, 1, 2]);
    assert.equal((await admin.users.findOne({ id })).firstName, 'Mira');
    const overwrite = await apply({
      ifResourceExists: 'OVERWRITE',
      users: [{ username: 'lev', enabled: true, firstName: 'Lev' }],
    });
    assert.deepEqual(summary(overwrite), [0, 1, 0, 1]);
    assert.equal(overwrite.results[0].action, 'OVERWRITTEN');
    assert.equal((await admin.users.findOne({ id: overwrite.results[0].id })).firstName, 'Lev');
    await apply({ roles: { realm: [{ name: 'spare' }] } });
    const replaced = await apply({
      roles: { realm: [{ name: 'spare', description: 'replaced' }] },
      ifResourceExists: 'OVERWRITE',
    });
    assert.deepEqual(summary(replaced), [1, 1, 0, 2]);
    assert.equal((await admin.roles.findOneByName({ name: 'spare' })).description, 'replaced');
    for (const [c, g] of [
      [false, false],
      [true, false],
      [false, true],
      [true, true],
    ]) {
      const view = await snapshot(c, g);
      assert.equal(view.realm, realm);
      assert.equal(view.users, undefined);
      assert.equal(!!view.roles, g);
      assert.equal(!!view.groups, g);
      assert.equal(!!view.clients, c);
      assert.ok(view.clientScopes.some((scope) => scope.name === 'profile'));
      assert.ok(view.authenticationFlows.some((flow) => flow.alias === 'browser'));
      assert.ok(view.identityProviderMappers.some((m) => m.name === 'cost center'));
      assert.equal(
        view.identityProviders.find((p) => p.alias === 'partner').config.clientSecret,
        '**********',
      );
      const serialized = JSON.stringify(view);
      for (const value of [secret, userPassword, providerSecret, user.email])
        assert.equal(serialized.includes(value), false);
      if (c) assert.equal(view.clients.find((x) => x.clientId === 'portal').secret, '**********');
      if (g) {
        assert.deepEqual(view.defaultGroups, ['/HQ']);
        assert.deepEqual(view.roles.realm.find((r) => r.name === 'staff').composites.realm, ['basic-reader']);
        assert.equal(view.groups.find((x) => x.name === 'HQ').subGroups[0].path, '/HQ/Data');
        if (c) assert.deepEqual(view.roles.client.portal.map((r) => r.name).sort(), ['report', 'submit']);
        else assert.equal(view.roles.client, undefined);
      }
    }
    return 'Realm transfer, conflict results, nested group paths, inherited access and masked exports passed';
  } finally {
    admin.setConfig({ realmName: 'master' });
    await api.del({ realm });
  }
}

export function transferData() {
  const secret = randomUUID(),
    userPassword = randomUUID(),
    providerSecret = randomUUID();
  const user = {
    username: 'mira',
    email: 'mira@example.org',
    firstName: 'Mira',
    lastName: 'Example',
    enabled: true,
    emailVerified: true,
    credentials: [{ type: 'password', value: userPassword, temporary: false }],
    groups: ['/HQ/Data'],
    realmRoles: ['basic-reader'],
    clientRoles: { portal: ['submit'] },
  };
  const data = {
    clients: [
      {
        clientId: 'portal',
        secret,
        enabled: true,
        protocol: 'openid-connect',
        directAccessGrantsEnabled: true,
        fullScopeAllowed: true,
      },
    ],
    roles: {
      realm: [
        {
          name: 'staff',
          composite: true,
          composites: { realm: ['basic-reader'], client: { portal: ['report'] } },
        },
        { name: 'basic-reader' },
      ],
      client: { portal: [{ name: 'submit' }, { name: 'report' }] },
    },
    groups: [
      {
        name: 'HQ',
        path: '/HQ',
        realmRoles: ['staff'],
        subGroups: [
          {
            name: 'Data',
            path: '/HQ/Data',
            attributes: { office: ['Bremen'] },
            clientRoles: { portal: ['report'] },
          },
        ],
      },
    ],
    users: [user],
    identityProviders: [
      {
        providerId: 'oidc',
        alias: 'partner',
        enabled: false,
        config: { clientId: 'remote', clientSecret: providerSecret },
      },
    ],
    identityProviderMappers: [
      {
        name: 'cost center',
        identityProviderAlias: 'partner',
        identityProviderMapper: 'oidc-user-attribute-idp-mapper',
        config: { claim: 'cost', 'user.attribute': 'cost' },
      },
    ],
  };
  return { data, secret, userPassword, providerSecret, user };
}
