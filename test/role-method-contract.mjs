import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, post } from './fixture.mjs';
import { claimsFixture, mapper } from './requested-claims-contract.mjs';

const on = {
  'id.token.claim': 'true',
  'access.token.claim': 'true',
  'introspection.token.claim': 'true',
  'userinfo.token.claim': 'true',
};
export const methodMapper = mapper('amr', on);
export async function configureReference(admin, realm, source, provider, value) {
  const api = admin.authenticationManagement;
  const flow = 'Tracked ' + source;
  await api.copyFlow({ flow: source, newName: flow });
  const { id } = (await api.getExecutions({ flow })).find((x) => x.providerId === provider);
  const config = { 'default.reference.value': value, 'default.reference.maxAge': '3600' };
  const ref = await api.createConfig({ id, alias: flow, config });
  await admin.realms.update({ realm }, { [source === 'browser' ? 'browserFlow' : 'directGrantFlow']: flow });
  return (changes) => api.updateConfig({ id: ref.id, alias: flow, config: { ...config, ...changes } });
}

export async function roleMethodContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'methods-' + randomUUID();
  const mappers = [
    methodMapper,
    mapper('hardcoded-role', { role: 'review' }, 'add review'),
    mapper('role-name', { role: 'review', 'new.role.name': 'ledger.viewer' }),
    mapper('hardcoded-role', { role: 'another.api.reader' }, 'add reader'),
    mapper('role-name', { role: 'dashboard.manage', 'new.role.name': 'operator' }, 'move client role'),
    mapper('audience', { ...on, 'included.client.audience': 'dashboard' }),
    mapper('usermodel-realm-role', { ...on, multivalued: 'true', 'claim.name': 'labels' }),
    mapper('usermodel-client-role', { ...on, multivalued: 'true', 'claim.name': 'apps.${client_id}.roles' }),
  ];
  try {
    const { app, login, renew, info, issuer, grant, alice } = await claimsFixture(admin, realm, mappers, [
      'basic',
      'roles',
    ]);
    const { id } = app;
    const update = await configureReference(admin, realm, 'browser', 'auth-username-password-form', 'pwd');
    await configureReference(admin, realm, 'direct grant', 'direct-grant-validate-password', 'direct');
    const ledger = await admin.clients.create({ clientId: 'ledger' });
    await admin.clients.create({ clientId: 'another.api' });
    await admin.clients.createRole({ id, name: 'manage' });
    const role = await admin.clients.findRole({ id, roleName: 'manage' });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: id, roles: [role] });
    await admin.roles.create({ name: 'review' });
    const review = await admin.roles.findOneByName({ name: 'review' });
    const preview = () =>
      admin.clients.evaluateGenerateAccessToken({ id, userId: alice.id, scope: 'openid' });
    const before = await preview();
    assert.deepEqual(before.amr, []);
    assert.ok(before.labels.includes('review'));
    assert.equal(before.resource_access.ledger, undefined);
    await admin.users.addRealmRoleMappings({ id: alice.id, roles: [review] });
    const mapped = await preview();
    assert.deepEqual(mapped.resource_access.ledger.roles, ['viewer']);
    const { tokens, cookie } = await login();
    const direct = await grant({
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid',
    });
    const silent = await login(undefined, app, cookie);
    for (const [issued, method] of [
      [tokens, 'pwd'],
      [direct, 'direct'],
      [silent.tokens, 'pwd'],
      [await renew(silent.tokens), 'pwd'],
    ]) {
      const access = decodeJwt(issued.access_token);
      const identity = decodeJwt(issued.id_token);
      const details = await info(issued);
      const introspected = await (
        await post(issuer + '/protocol/openid-connect/token/introspect', {
          ...app.credentials,
          token: issued.access_token,
        })
      ).json();
      assert.equal(introspected.active, true);
      for (const token of [identity, access]) assert.deepEqual(token.amr, [method]);
      assert.equal(details.amr, undefined);
      assert.equal(introspected.amr, undefined);
      for (const token of [access, identity, details, introspected]) {
        assert.ok(token.labels.includes('operator') && token.labels.includes('review'));
        assert.deepEqual(token.apps.ledger.roles, ['viewer']);
        assert.equal(token.apps.dashboard, undefined);
      }
      for (const token of [access, introspected]) {
        assert.ok(token.aud.includes('ledger') && token.aud.includes('another.api'));
        assert.deepEqual(token.resource_access['another.api'].roles, ['reader']);
        assert.deepEqual(token.resource_access.ledger.roles, ['viewer']);
      }
    }
    assert.ok((await admin.users.listRealmRoleMappings({ id: alice.id })).some((x) => x.id === review.id));
    assert.deepEqual(
      await admin.users.listClientRoleMappings({ id: alice.id, clientUniqueId: ledger.id }),
      [],
    );
    assert.ok(
      (await admin.users.listClientRoleMappings({ id: alice.id, clientUniqueId: id })).some(
        (x) => x.id === role.id,
      ),
    );
    await update({ 'default.reference.value': 'password' });
    const renamed = await renew(tokens);
    assert.deepEqual(decodeJwt(renamed.id_token).amr, ['password']);
    await update({ 'default.reference.maxAge': '-1' });
    assert.deepEqual(decodeJwt((await renew(renamed)).id_token).amr, []);
    return 'Role names, hardcoded roles, mapped audiences and expiring authentication references passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
