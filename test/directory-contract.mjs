import { masterAdmin } from './fixture.mjs';
import { localizationContract } from './localization.mjs';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { audienceMapper } from './exchange.mjs';

export async function directoryContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'directory-' + randomUUID();
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  const origin = baseUrl + '/admin/realms/' + realm;
  async function call(path, method = 'GET', body) {
    const response = await fetch(origin + path, {
      method,
      headers: {
        authorization: 'Bearer ' + (await admin.getAccessToken()),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      body: JSON.stringify(body),
    });
    const raw = await response.text();
    assert.ok(response.ok, method + ' ' + path + ' returned ' + response.status + ' ' + raw.slice(0, 150));
    return raw ? JSON.parse(raw) : undefined;
  }
  const has = (rows, id) => rows.some((r) => r.id === id);
  try {
    assert.ok((await admin.realms.find()).some((r) => r.realm === realm));
    await localizationContract(admin, baseUrl, realm);
    await call('', 'PUT', { displayName: 'Company' });
    assert.equal((await call('')).displayName, 'Company');
    const { id: uid } = await admin.users.create({ username: 'staff', enabled: true });
    const { id: gid } = await admin.groups.create({ name: 'docs' });
    const { id: cid } = await admin.clients.create({
      clientId: 'reports',
      enabled: true,
      fullScopeAllowed: false,
    });
    const { id: sid } = await admin.clientScopes.create({ name: 'finance', protocol: 'openid-connect' });
    const user = '/users/' + uid,
      group = '/groups/' + gid,
      client = '/clients/' + cid,
      scope = '/client-scopes/' + sid;
    await call(group, 'PUT', { name: 'accounting' });
    assert.equal((await call(group)).path, '/accounting');
    assert.equal((await call('/groups/count')).count, 1);
    assert.ok(has(await call('/groups?search=accounting'), gid));
    const child = await admin.groups.createChildGroup({ id: gid }, { name: 'accounts' });
    assert.ok(has(await call(group + '/children'), child.id));
    await call(user + '/groups/' + gid, 'PUT');
    assert.ok(has(await call(group + '/members'), uid));
    assert.equal((await call(user + '/groups/count')).count, 1);
    assert.equal((await call(user + '/sessions')).length, 0);
    assert.equal((await call(client + '/session-count')).count, 0);
    assert.equal((await call(client + '/user-sessions')).length, 0);
    assert.equal((await call(user + '/credentials')).length, 0);
    assert.ok(Array.isArray(await call(user + '/configured-user-storage-credential-types')));
    assert.ok((await call('/users/profile')).attributes.some((a) => a.name === 'email'));
    assert.ok((await call('/users/profile/metadata')).attributes.some((a) => a.name === 'username'));
    assert.ok((await call('/authentication/required-actions')).some((a) => a.alias === 'UPDATE_PASSWORD'));
    assert.equal((await call('/authentication/required-actions/UPDATE_PASSWORD')).enabled, true);
    const detection = '/attack-detection/brute-force/users';
    assert.equal((await call(detection + '/' + uid)).disabled, false);
    await call(detection + '/' + uid, 'DELETE');
    await call(detection, 'DELETE');
    await call(client, 'PUT', { name: 'Reports' });
    assert.equal((await call(client)).name, 'Reports');
    const secret = await call(client + '/client-secret');
    assert.notEqual((await call(client + '/client-secret', 'POST')).value, secret.value);
    assert.ok(has(await call('/client-scopes'), sid));
    await call(scope, 'PUT', { name: 'finance', description: 'Revenue', protocol: 'openid-connect' });
    assert.equal((await call(scope)).description, 'Revenue');
    await call(client + '/default-client-scopes/' + sid, 'PUT');
    assert.ok(has(await call(client + '/default-client-scopes'), sid));
    await call(client + '/default-client-scopes/' + sid, 'DELETE');
    assert.equal(has(await call(client + '/default-client-scopes'), sid), false);
    for (const subject of [client, scope]) {
      const path = subject + '/protocol-mappers';
      const mapper = audienceMapper('account');
      await call(path + '/models', 'POST', mapper);
      const rows = await call(path + '/models');
      const match = rows.find((r) => r.name === mapper.name);
      assert.ok(match?.id);
      const item = path + '/models/' + match.id;
      assert.equal((await call(item)).protocolMapper, mapper.protocolMapper);
      await call(item, 'PUT', {
        ...match,
        name: 'updated-audience',
        config: { ...match.config, 'id.token.claim': 'true' },
      });
      assert.equal((await call(item)).name, match.name);
      assert.equal((await call(item)).config['id.token.claim'], 'true');
      await call(path + '/add-models', 'POST', [audienceMapper('reports')]);
      assert.ok((await call(path + '/protocol/openid-connect')).some((m) => m.name === 'aud-reports'));
      await call(item, 'DELETE');
      assert.equal(has(await call(path + '/models'), match.id), false);
    }
    const roles = [];
    for (const base of ['/roles', client + '/roles']) {
      const name = 'auditor';
      await call(base, 'POST', { name });
      const role = await call(base + '/' + name);
      assert.ok(has(await call(base), role.id));
      await call(base + '/' + name, 'PUT', { ...role, description: 'Reads financial reports' });
      assert.equal((await call(base + '/' + name)).description, 'Reads financial reports');
      roles.push(role);
    }
    const [realmRole, clientRole] = roles;
    const consumer =
      '/clients/' + (await admin.clients.create({ clientId: 'consumer', fullScopeAllowed: false })).id;
    for (const subject of [user, group, consumer, scope]) {
      const mappings = subject + ([user, group].includes(subject) ? '/role-mappings' : '/scope-mappings');
      for (const [sub, role] of [
        ['realm', realmRole],
        ['clients/' + cid, clientRole],
      ]) {
        const route = mappings + '/' + sub;
        assert.ok(has(await call(route + '/available'), role.id), route);
        await call(route, 'POST', [role]);
        assert.ok(has(await call(route), role.id), route);
        assert.ok(has(await call(route + '/composite'), role.id), route);
        assert.equal(has(await call(route + '/available'), role.id), false);
        const mapped = await call(mappings);
        assert.ok(
          has(sub === 'realm' ? mapped.realmMappings : mapped.clientMappings.reports.mappings, role.id),
        );
        if ([user, group].includes(subject)) {
          const prefix = (sub === 'realm' ? '' : client) + '/roles/auditor';
          assert.ok(
            has(await call(prefix + (subject === user ? '/users' : '/groups')), subject === user ? uid : gid),
          );
        }
        await call(route, 'DELETE', [role]);
        assert.equal(has(await call(route), role.id), false);
      }
    }
    for (const base of ['/roles', client + '/roles']) {
      await call(base, 'POST', { name: 'reviewer' });
      const composite = await call(base + '/reviewer');
      const paths = [base + '/reviewer'];
      if (base === '/roles') {
        const byId = '/roles-by-id/' + composite.id;
        assert.equal((await call(byId)).name, 'reviewer');
        await call(byId, 'PUT', { ...composite, description: 'Reviewer' });
        assert.equal((await call(byId)).description, 'Reviewer');
        paths.push(byId);
      }
      for (const path of paths) {
        const sub = path + '/composites';
        await call(sub, 'POST', roles);
        assert.equal((await call(sub)).length, 2);
        assert.deepEqual(
          (await call(sub + '/realm')).map((r) => r.id),
          [realmRole.id],
        );
        assert.deepEqual(
          (await call(sub + '/clients/' + cid)).map((r) => r.id),
          [clientRole.id],
        );
        await call(sub, 'DELETE', roles);
        assert.equal((await call(sub)).length, 0);
      }
      await call(paths.at(-1), 'DELETE');
      assert.equal(has(await call(base), composite.id), false);
    }
    await call('/default-groups/' + gid, 'PUT');
    assert.ok(has(await call('/default-groups'), gid));
    const invited = await admin.users.create({ username: 'invited', enabled: true });
    assert.ok(has(await call('/users/' + invited.id + '/groups'), gid));
    await call('/default-groups/' + gid, 'DELETE');
    assert.equal(has(await call('/default-groups'), gid), false);
    for (const category of ['default', 'optional']) {
      const endpoint = '/default-' + category + '-client-scopes';
      await call(endpoint + '/' + sid, 'PUT');
      assert.ok(has(await call(endpoint), sid));
      const assigned = await admin.clients.create({ clientId: 'assigned-' + category, enabled: true });
      assert.ok(has(await call('/clients/' + assigned.id + '/' + category + '-client-scopes'), sid));
      await call(endpoint + '/' + sid, 'DELETE');
      assert.equal(has(await call(endpoint), sid), false);
    }
    await admin.users.resetPassword({
      id: uid,
      credential: { type: 'password', temporary: false, value: randomUUID() },
    });
    const [credential] = await call(user + '/credentials');
    assert.equal(credential.type, 'password');
    assert.notEqual(credential.id, uid);
    assert.equal(credential.secretData, undefined);
    await admin.users.updateCredentialLabel({ id: uid, credentialId: credential.id }, 'Initial password');
    assert.equal((await call(user + '/credentials'))[0].userLabel, 'Initial password');
    await call(user + '/credentials/' + credential.id + '/moveToFirst', 'POST');
    await call(user + '/credentials/' + credential.id, 'DELETE');
    assert.deepEqual(await call(user + '/credentials'), []);
    await call('/logout-all', 'POST');
    return { directory: 'ok', userProfile: 'ok', assignments: 'ok', mappers: 'ok', clientRoles: 'ok' };
  } finally {
    admin.setConfig({ realmName: 'master' });
    await admin.realms.del({ realm });
  }
}
