import { adminCall } from './client-policy-contract.mjs';
import { audienceMapper } from './exchange.mjs';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { masterAdmin, post } from './fixture.mjs';
import { claimsFixture, push } from './uma-claims-contract.mjs';

export function hardcoded(name, value, type = 'String') {
  return {
    name,
    protocol: 'openid-connect',
    protocolMapper: 'oidc-hardcoded-claim-mapper',
    config: {
      'claim.name': name,
      'claim.value': String(value),
      'jsonType.label': type,
      'access.token.claim': 'true',
      'id.token.claim': 'true',
      'userinfo.token.claim': 'true',
      'introspection.token.claim': 'true',
    },
  };
}

export async function attributeFixture(admin, realm) {
  const f = await claimsFixture(admin, realm);
  const { root, credentials, c, view, resource, gate, bob, bobpass } = f;
  const [app] = await admin.clients.find({ clientId: credentials.client_id });
  const add = (m) => admin.clients.addProtocolMapper({ id: app.id }, m);
  const login = async () => {
    const r = await post(root + 'token', {
      ...credentials,
      grant_type: 'password',
      username: 'bob',
      password: bobpass,
      scope: 'openid',
    });
    assert.equal(r.status, 200);
    return r.json();
  };
  const rule = (targetClaim, pattern, targetContextAttributes = false) =>
    admin.clients.updatePolicy(
      { ...c, type: 'regex', policyId: gate.id },
      { type: 'regex', name: 'Region', targetClaim, pattern, targetContextAttributes },
    );
  const preview = async (attributes = {}, extra = {}, route = 'policy', actor = admin) => {
    const r = await fetch(
      admin.baseUrl +
        '/admin/realms/' +
        realm +
        '/clients/' +
        c.id +
        '/authz/resource-server/' +
        route +
        '/evaluate',
      {
        method: 'POST',
        headers: {
          authorization: 'Bearer ' + (await actor.getAccessToken()),
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          userId: bob.id,
          clientId: app.id,
          resources: [{ _id: resource, scopes: [{ name: view.name }] }],
          context: { attributes },
          ...extra,
        }),
      },
    );
    return [r.status, await r.json()];
  };
  return { ...f, app, add, issue: login, rule, preview };
}

export async function attributesContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'attrs-' + randomUUID();
  try {
    const { add, issue, credentials, root, preview, rule, send, ticket, bob, alice } = await attributeFixture(
      admin,
      realm,
    );
    const billing = { region: 'eu', total: 42, verified: true, tags: ['red', 'blue'] },
      receipt = { status: 'paid', lines: [{ cost: 13 }] };
    for (const mapper of [
      hardcoded('billing.region', 'eu'),
      hardcoded('omitted.invalid', 'broken', 'JSON'),
      hardcoded('omitted.overflow', '2147483648', 'int'),
      hardcoded('billing.total', 42, 'int'),
      hardcoded('billing.verified', true, 'boolean'),
      hardcoded('billing.tags', JSON.stringify(billing.tags), 'JSON'),
      hardcoded('literal\\.key', 'dots'),
      hardcoded('receipt', JSON.stringify(receipt), 'JSON'),
    ])
      await add(mapper);
    await add(audienceMapper(credentials.client_id));
    const tokens = await issue();
    const info = await fetch(root + 'userinfo', {
      headers: { authorization: 'Bearer ' + tokens.access_token },
    });
    assert.equal(info.status, 200);
    const introspection = await post(root + 'token/introspect', {
      ...credentials,
      token: tokens.access_token,
    });
    assert.equal(introspection.status, 200);
    const refresh = await post(root + 'token', {
      ...credentials,
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token,
    });
    assert.equal(refresh.status, 200);
    for (const payload of [
      decodeJwt(tokens.access_token),
      decodeJwt(tokens.id_token),
      await info.json(),
      await introspection.json(),
      decodeJwt((await refresh.json()).access_token),
    ]) {
      assert.deepEqual(payload.billing, billing);
      assert.equal(Object.hasOwn(payload, 'omitted'), false);
      assert.deepEqual(payload.receipt, receipt);
      assert.equal(payload['literal.key'], 'dots');
      assert.equal(Object.hasOwn(payload, 'billing.region'), false);
    }
    const check = async (key, pattern, allowed = true) => {
      await rule(key, pattern);
      const [status] = await send({}, tokens.access_token);
      assert.equal(status, allowed ? 200 : 403, key);
      const [code, report] = await preview();
      assert.equal(code, 200, key);
      assert.equal(report.status, allowed ? 'PERMIT' : 'DENY', key);
      assert.deepEqual(report.rpt.billing, billing);
      assert.equal(report.rpt.azp, credentials.client_id);
      assert.equal(report.rpt.sub, bob.id);
    };
    await check('billing.region', 'eu');
    await check('billing.total', '42');
    await check('billing.verified', 'true');
    await check('billing.tags[1]', 'blue');
    await check('billing.tags', '\\[red, blue\\]');
    await check('receipt.lines[0].cost', '13');
    await check('receipt.lines[1].cost', '13', false);
    await check('email_verified', 'false');
    await rule('review.steps[0].approved', 'true', true);
    const approved = { review: [JSON.stringify({ steps: [{ approved: true }] })] };
    const rejected = { review: [JSON.stringify({ steps: [{ approved: false }] })] };
    assert.equal((await send(push(approved)))[0], 200);
    assert.equal((await send(push(rejected)))[0], 403);
    assert.equal((await send({ ticket: await ticket(approved) }))[0], 200);
    assert.equal((await send({ ...push(approved), ticket: await ticket(rejected) }))[0], 403);
    assert.equal((await preview({ review: approved.review[0] }))[1].status, 'PERMIT');
    await rule('decision', 'yes', true);
    const [status, report] = await preview(
      { decision: 'yes,no,yes', level: 'gold' },
      { userId: 'bob' },
      'permission',
    );
    assert.equal(status, 200);
    assert.equal(report.status, 'PERMIT');
    assert.equal(report.rpt.sub, bob.id);
    const claims = report.rpt.authorization.permissions[0].claims;
    assert.deepEqual(claims.decision.sort(), ['no', 'yes']);
    assert.deepEqual(claims.level, ['gold']);
    assert.equal((await preview({ decision: 'no,yes' }))[1].status, 'DENY');
    assert.equal((await preview({ decision: ['yes', 'no'] }))[0], 400);
    const [management] = await admin.clients.find({ clientId: 'realm-management' });
    for (const [roleName, ownClient, otherClient] of [
      ['view-authorization', 403, 403],
      ['view-users', 200, 403],
      ['view-clients', 200, 200],
    ]) {
      const role = await admin.clients.findRole({ id: management.id, roleName });
      await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: management.id, roles: [role] });
      const signIn = await post(root + 'token', {
        client_id: 'admin-cli',
        grant_type: 'password',
        username: 'alice',
        password: alice.password,
      });
      assert.equal(signIn.status, 200);
      const login = await signIn.json();
      const actor = { getAccessToken: async () => login.access_token };
      for (const route of ['permission', 'policy']) {
        const attrs = { decision: 'yes' };
        assert.equal((await preview(attrs, { clientId: undefined }, route, actor))[0], ownClient, roleName);
        assert.equal((await preview(attrs, { userId: 'bob' }, route, actor))[0], otherClient, roleName);
      }
    }
    return 'Typed nested claims, indexed policy conditions, ticket context and mapped permission previews passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

export async function scopedPreview(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'preview-' + randomUUID();
  try {
    const { app, alice, bob, rule, preview, root } = await attributeFixture(admin, realm);
    await rule('email', 'bob@example[.]org');
    const [management] = await admin.clients.find({ clientId: 'realm-management' });
    const group = await admin.groups.create({ name: 'Reporting' });
    await admin.users.addToGroup({ id: bob.id, groupId: group.id });
    const enable = async (path) => {
      const result = await adminCall(admin, realm, path + '/management/permissions', { enabled: true });
      assert.equal(result.status, 200);
      return result.data.scopePermissions;
    };
    const clientPermissions = await enable('clients/' + app.id),
      groupPermissions = await enable('groups/' + group.id);
    const adminRoot = 'clients/' + management.id + '/authz/resource-server';
    const policy = await adminCall(
      admin,
      realm,
      adminRoot + '/policy/user',
      { name: 'Previewers', users: [alice.id] },
      'POST',
    );
    assert.equal(policy.status, 201);
    const assign = async (id, allow) => {
      const path = adminRoot + '/permission/scope/' + id;
      const { data } = await adminCall(admin, realm, path);
      const updated = await adminCall(admin, realm, path, {
        ...data,
        policies: allow ? [policy.data.id] : [],
      });
      assert.equal(updated.status, 201);
    };
    const role = await admin.clients.findRole({ id: management.id, roleName: 'view-authorization' });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: management.id, roles: [role] });
    const signed = await post(root + 'token', {
      client_id: 'admin-cli',
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
    });
    assert.equal(signed.status, 200);
    const token = (await signed.json()).access_token;
    const actor = { getAccessToken: async () => token };
    const run = async (expected, fields = {}) => {
      const [code, report] = await preview({}, fields, 'policy', actor);
      assert.equal(code, expected);
      if (expected === 200) {
        assert.equal(report.status, 'PERMIT');
        assert.equal(report.rpt.sub, bob.id);
      }
    };
    await run(403);
    await assign(clientPermissions.view, true);
    await run(403);
    await assign(groupPermissions['view-members'], true);
    await run(200);
    await run(200, { userId: 'bob' });
    await run(403, { userId: alice.id });
    await assign(clientPermissions.view, false);
    await run(403);
    await assign(clientPermissions.view, true);
    await admin.users.delFromGroup({ id: bob.id, groupId: group.id });
    await run(403, { userId: 'bob' });
    return 'Policy previews recheck delegated client and group visibility';
  } finally {
    await admin.realms.del({ realm });
  }
}
