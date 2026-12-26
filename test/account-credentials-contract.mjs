import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { post, tenant } from './fixture.mjs';

export function credentialApi(issuer, token) {
  return async (path = '', method = 'GET', body, status = method === 'GET' ? 200 : 204) => {
    const res = await fetch(issuer + '/account/credentials' + path, {
      method,
      headers: {
        accept: 'application/json',
        authorization: 'Bearer ' + token,
        'content-type': 'application/json',
      },
      body: JSON.stringify(body),
    });
    assert.equal(res.status, status, method + ' ' + path);
    if (res.ok) assert.match(res.headers.get('cache-control'), /no-cache/);
    if (res.status === 200) return res.json();
  };
}

export async function credentialContract(admin) {
  const realm = 'credential-' + randomUUID();
  const { id, password } = await tenant(admin, realm);
  try {
    const issuer = admin.baseUrl + '/realms/' + realm;
    const login = async () => {
      const res = await post(issuer + '/protocol/openid-connect/token', {
        grant_type: 'password',
        username: 'alice',
        password,
        client_id: 'admin-cli',
      });
      assert.equal(res.status, 200);
      return credentialApi(issuer, (await res.json()).access_token);
    };
    const api = await login();
    const types = async (query = '') => (await api(query)).map((c) => c.type);
    assert.deepEqual(await types(), ['password', 'otp']);
    assert.deepEqual(await types('/?type=otp'), ['otp']);
    assert.deepEqual(await types('?type=password-history'), []);
    assert.deepEqual(await types('?type=unknown'), []);
    const [pass, otp] = await api();
    assert.equal(pass.updateAction, 'UPDATE_PASSWORD');
    assert.equal(pass.removeable, false);
    assert.equal(otp.createAction, 'CONFIGURE_TOTP');
    assert.equal(otp.removeable, true);
    assert.deepEqual(otp.userCredentialMetadatas, []);
    const compact = await api('?user-credentials=false');
    assert.deepEqual(
      compact,
      [pass, otp].map(({ userCredentialMetadatas, ...rest }) => rest),
    );
    const [{ credential }] = pass.userCredentialMetadatas;
    assert.ok(credential.id && credential.credentialData && !credential.secretData && !credential.value);
    assert.equal(credential.id, (await admin.users.getCredentials({ id }))[0].id);
    const path = '/' + credential.id;
    const label = path + '/label';
    const read = async () =>
      (await api('?type=password&user-credentials=true'))[0].userCredentialMetadatas[0].credential.userLabel;
    for (const value of ['Desk "A" Ω', '', null, 12]) {
      await api(label, 'PUT', value);
      assert.equal(await read(), value === null ? undefined : String(value));
    }
    await api(label, 'PUT', { label: 'unsupported' }, 400);
    assert.equal(await read(), '12');
    await api(path, 'DELETE', undefined, 400);
    const bob = await admin.users.create({
      username: 'bob',
      enabled: true,
      credentials: [{ type: 'password', value: randomUUID(), temporary: false }],
    });
    const [other] = await admin.users.getCredentials({ id: bob.id });
    await api('/' + other.id + '/label', 'PUT', 'new', 404);
    await api('/' + other.id, 'DELETE', undefined, 404);
    assert.equal((await admin.users.getCredentials({ id: bob.id }))[0].userLabel, undefined);

    const auth = admin.authenticationManagement;
    const flow = 'Additional methods';
    await auth.copyFlow({ flow: 'browser', newName: flow });
    const steps = () => auth.getExecutions({ flow });
    for (const kind of ['webauthn-authenticator', 'auth-recovery-authn-code-form']) {
      const step = (await steps()).find((s) => s.providerId === kind);
      await auth.updateExecution({ flow }, { ...step, requirement: 'ALTERNATIVE' });
    }
    const active = ['password', 'otp', 'recovery-authn-codes', 'webauthn'];
    assert.deepEqual(await types(), active);
    const parent = (await steps()).find((s) => s.displayName.endsWith('Conditional 2FA'));
    assert.ok(parent);
    await auth.updateExecution({ flow }, { ...parent, requirement: 'DISABLED' });
    assert.deepEqual(await types(), ['password', 'otp']);
    await auth.updateExecution({ flow }, parent);
    const settings = await admin.realms.findOne({ realm });
    await admin.realms.update({ realm }, { ...settings, webAuthnPolicyPasswordlessPasskeysEnabled: true });
    assert.deepEqual(await types(), [...active, 'webauthn-passwordless']);
    const roles = await admin.users.listRealmRoleMappings({ id });
    await admin.users.delRealmRoleMappings({ id, roles });
    const [account] = await admin.clients.find({ clientId: 'account' });
    const view = await admin.clients.findRole({ id: account.id, roleName: 'view-profile' });
    await admin.users.addClientRoleMappings({ id, clientUniqueId: account.id, roles: [view] });
    const viewer = await login();
    assert.equal((await viewer('?type=password')).length, 1);
    await viewer(label, 'PUT', 'read only', 403);
    await viewer(path, 'DELETE', undefined, 403);
    for (const alias of ['UPDATE_PASSWORD', 'CONFIGURE_TOTP', 'webauthn-register']) {
      const action = await auth.getRequiredActionForAlias({ alias });
      await auth.updateRequiredAction({ alias }, { ...action, enabled: false });
    }
    const limited = await viewer();
    assert.deepEqual(
      limited.map((c) => c.type),
      ['password', 'recovery-authn-codes', 'webauthn-passwordless'],
    );
    assert.equal(limited[0].updateAction, undefined);
    assert.equal(limited[0].userCredentialMetadatas[0].credential.userLabel, '12');
    const [disabled] = await viewer('?type=otp&user-credentials=false');
    assert.equal(disabled.type, 'otp');
    assert.equal(disabled.createAction, undefined);
    assert.ok(!('userCredentialMetadatas' in disabled));
  } finally {
    admin.setConfig({ realmName: 'master' });
    await admin.realms.del({ realm });
  }
}
