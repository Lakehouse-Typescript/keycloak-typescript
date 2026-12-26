import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { masterAdmin, post } from './fixture.mjs';
import { submit } from './forms.mjs';
import { execution } from './post-broker-contract.mjs';
import { copyBinding } from './client-flow-contract.mjs';
import { claimsFixture } from './requested-claims-contract.mjs';

export async function branch(admin, flow, alias, predicates, provider, config) {
  const api = admin.authenticationManagement;
  await api.addFlowToFlow({ flow, alias, type: 'basic-flow', provider: 'basic-flow' });
  const sub = (await api.getExecutions({ flow })).find((s) => s.displayName === alias);
  await api.updateExecution({ flow }, { ...sub, requirement: 'CONDITIONAL' });
  for (const [kind, settings] of predicates) await execution(admin, alias, kind, 'REQUIRED', settings);
  return execution(admin, alias, provider, 'REQUIRED', config);
}

export async function formsFlow(admin, alias) {
  const rows = await admin.authenticationManagement.getExecutions({ flow: alias });
  return rows.find((r) => r.level === 0 && r.displayName.endsWith('forms')).displayName;
}

export function accessCheck(issuer, alice, app, message) {
  const root = issuer + '/protocol/openid-connect/';
  const credentials = { username: 'alice', password: alice.password };
  return async function check(scope, denied) {
    const page = await fetch(
      root +
        'auth?' +
        new URLSearchParams({
          client_id: 'dashboard',
          redirect_uri: 'https://portal.example.org/finish',
          response_type: 'code',
          scope,
        }),
      { redirect: 'manual' },
    );
    const ui = await submit(page, credentials);
    const api = await post(root + 'token', {
      ...app.credentials,
      ...credentials,
      grant_type: 'password',
      scope,
    });
    assert.equal(ui.status, denied ? 401 : 302);
    assert.equal(api.status, denied ? 401 : 200);
    if (denied) {
      assert.match(await ui.text(), message);
      assert.match(await api.text(), message);
    }
  };
}

export async function conditionalFlowContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'rule-' + randomUUID();
  try {
    const { issuer, alice, app } = await claimsFixture(admin, realm, []);
    const api = admin.authenticationManagement;
    const metadata = await api.getConfigDescription({ providerId: 'conditional-client-scope' });
    assert.deepEqual(
      metadata.properties.map((p) => p.name),
      ['client_scope', 'negate'],
    );
    const browser = await copyBinding(admin, 'browser', 'Portal');
    const direct = await copyBinding(admin, 'direct grant', 'Grant');
    const scope = await admin.clientScopes.create({ name: 'review', protocol: 'openid-connect' });
    await admin.clients.addOptionalClientScope({ id: app.id, clientScopeId: scope.id });
    await admin.roles.create({ name: 'reviewer' });
    const role = await admin.roles.findOneByName({ name: 'reviewer' });
    const parent = await admin.groups.create({ name: 'Work', attributes: { office: ['NY002', 'DE101'] } });
    const child = await admin.groups.createChildGroup({ id: parent.id }, { name: 'Team' });
    await admin.users.addToGroup({ id: alice.id, groupId: child.id });
    for (const [flow, alias] of [
      [await formsFlow(admin, browser.alias), 'UI rule'],
      [direct.alias, 'API rule'],
    ]) {
      await branch(
        admin,
        flow,
        alias,
        [
          ['conditional-user-role', { condUserRole: 'reviewer' }],
          [
            'conditional-user-attribute',
            {
              attribute_name: 'office',
              attribute_expected_value: 'DE[0-9]+',
              regex: 'true',
              include_group_attributes: 'true',
            },
          ],
          ['conditional-client-scope', { client_scope: 'review' }],
        ],
        'deny-access-authenticator',
        { denyErrorMessage: 'Restricted area' },
      );
    }
    await admin.clients.update(
      { id: app.id },
      { authenticationFlowBindingOverrides: { browser: browser.id, direct_grant: direct.id } },
    );
    const root = issuer + '/protocol/openid-connect/';
    const credentials = { username: 'alice', password: alice.password };
    const check = accessCheck(issuer, alice, app, /Restricted area/);
    for (const grant_type of ['password', 'client_credentials']) {
      for (const [scope, status] of [
        [undefined, 200],
        ['', 400],
        [' ', 200],
        [' openid', 400],
        ['openid  review', 400],
        ['openid ', 200],
        ['openid openid', 200],
        ['openid\tprofile', 400],
      ]) {
        const response = await post(root + 'token', {
          ...app.credentials,
          grant_type,
          ...(grant_type === 'password' ? credentials : {}),
          ...(scope === undefined ? {} : { scope }),
        });
        assert.equal(response.status, status);
        if (status === 400) {
          const body = await response.json();
          assert.equal(body.error, 'invalid_scope');
          assert.equal(body.error_description, 'Invalid scopes: ' + scope.replace('\t', ''));
        }
      }
    }
    await check('openid review', false);
    await admin.groups.addRealmRoleMappings({ id: parent.id, roles: [role] });
    await check('openid', false);
    await check('openid review', true);
    await admin.clients.delOptionalClientScope({ id: app.id, clientScopeId: scope.id });
    await admin.clients.addDefaultClientScope({ id: app.id, clientScopeId: scope.id });
    await check('openid', true);
    return 'Browser and password grant access rules with inherited roles, group attributes and client scopes passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
