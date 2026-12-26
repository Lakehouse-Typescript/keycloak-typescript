import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { setTimeout as wait } from 'node:timers/promises';
import { parse } from 'yaml';
import { masterAdmin, post, tenant } from './fixture.mjs';
const rejects = (promise, code = 400) => assert.rejects(promise, (e) => e.response?.status === code);
async function eventually(fn) {
  const end = Date.now() + 10000;
  do {
    const result = await fn();
    if (result) return result;
    await wait(80);
  } while (Date.now() < end);
  assert.fail('Timed out waiting for workflow execution');
}
export async function workflowContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'workflows-' + randomUUID();
  const alice = await tenant(admin, realm);
  const wf = admin.workflows,
    root = baseUrl + '/admin/realms/' + realm + '/workflows';
  const request = async (suffix, expected = 204, token, method = 'POST', accept = 'application/json') => {
    const r = await fetch(root + suffix, {
      method,
      headers: {
        accept,
        'content-type': 'application/json',
        authorization: 'Bearer ' + (token ?? (await admin.getAccessToken())),
      },
    });
    const text = await r.text();
    assert.equal(r.status, expected, method + ' ' + suffix + ' ' + text.slice(0, 100));
    return text;
  };
  const schedule = async (userId) => wf.scheduled({ userId });
  try {
    assert.deepEqual(await wf.find(), []);
    const data = {
      name: 'Review access',
      enabled: true,
      on: 'user-created',
      steps: [
        { uses: 'add-required-action', with: { action: 'UPDATE_PASSWORD' } },
        { uses: 'disable-user', after: '2h' },
        { uses: 'remove-required-action', after: '10m', with: { action: 'UPDATE_PASSWORD' } },
      ],
    };
    const { id } = await wf.create(data);
    const source = await wf.findOne({ id });
    assert.equal(source.id, id);
    assert.equal(new Set(source.steps.map((s) => s.id)).size, 3);
    assert.deepEqual(await wf.findOne({ id, includeId: false }), data);
    const yaml = await request('/' + id + '?includeId=false', 200, undefined, 'GET', 'application/yaml');
    assert.deepEqual(parse(yaml), data);
    await rejects(wf.create(data));
    await rejects(wf.create({ name: 'unknown', steps: [{ uses: 'missing' }] }));
    await rejects(
      wf.create({ name: 'mixed', steps: [{ uses: 'disable-client' }, { uses: 'disable-user' }] }),
    );
    await rejects(wf.create({ name: 'invalid', steps: [{ uses: 'disable-user', after: 'invalid' }] }));
    const target = await wf.createAsYaml({
      yaml: 'name: Transfer review\nsteps:\n  - uses: disable-user\n    after: 1d\n',
    });
    const dest = await wf.findOne(target);
    assert.equal(dest.steps[0].after, '1d');
    assert.deepEqual(
      (await wf.find({ search: 'REVIEW', first: 1, max: 1 })).map((r) => r.id),
      [target.id],
    );
    assert.deepEqual(
      (await wf.find({ search: 'Review access', exact: true })).map((w) => w.id),
      [id],
    );
    const checkUser = async (userId) => {
      const current = await eventually(async () => {
        const [job] = await schedule(userId);
        return job?.steps[0]?.status === 'COMPLETED' && job;
      });
      assert.equal(current.id, id);
      assert.deepEqual(
        current.steps.map((s) => s.status),
        ['COMPLETED', 'PENDING', 'PENDING'],
      );
      assert.equal(current.steps[0]['scheduled-at'], undefined);
      assert.equal(current.steps[2]['scheduled-at'] - current.steps[1]['scheduled-at'], 600000);
      assert.ok(Math.abs(current.steps[1]['scheduled-at'] - Date.now() - 7200000) < 20000);
      assert.ok((await admin.users.findOne({ id: userId })).requiredActions.includes('UPDATE_PASSWORD'));
    };
    const snapshot = await admin.realms.export({ realm, exportGroupsAndRoles: true, exportClients: false });
    const components = snapshot.components['org.keycloak.models.workflow.WorkflowProvider'];
    const entry = components.find((c) => c.id === id);
    assert.equal(entry.providerId, 'default');
    assert.deepEqual(entry.config, {});
    const providers = entry.subComponents['org.keycloak.models.workflow.WorkflowStepProvider'];
    assert.deepEqual(providers.map((p) => p.id).sort(), source.steps.map((s) => s.id).sort());
    for (const p of providers) assert.deepEqual(p.config, {});
    const member = await admin.users.create({ username: 'member', enabled: true });
    await checkUser(member.id);
    const manual = '/' + id + '/activate/USERS/' + alice.id;
    const [management] = await admin.clients.find({ clientId: 'realm-management' });
    await request('/' + id + '/activate/CLIENTS/' + management.id, 400);
    await request('/' + id + '/activate/USERS/' + randomUUID(), 400);
    await request(manual);
    await checkUser(alice.id);
    await rejects(wf.update({ id }, { ...source, steps: source.steps.slice(1) }));
    await wf.update({ id }, { ...source, name: 'Revised', enabled: false });
    const updated = await wf.findOne({ id });
    assert.equal(updated.enabled, false);
    assert.deepEqual(updated.steps, source.steps);
    await wf.update({ id }, { ...updated, enabled: true });
    await request('/migrate?from=' + source.steps[1].id + '&to=' + dest.steps[0].id);
    for (const userId of [alice.id, member.id]) {
      const job = await eventually(async () => {
        const [job] = await schedule(userId);
        return job?.id === dest.id && job;
      });
      assert.ok(Math.abs(job.steps[0]['scheduled-at'] - Date.now() - 86400000) < 20000);
      await request('/' + dest.id + '/deactivate/USERS/' + userId);
      assert.deepEqual(await schedule(userId), []);
    }
    await request(manual + '?notBefore=3600');
    const ahead = await eventually(async () => (await schedule(alice.id))[0]);
    assert.equal(ahead.steps[0].status, 'PENDING');
    assert.ok(Math.abs(ahead.steps[0]['scheduled-at'] - Date.now() - 3600000) < 20000);
    await wf.delById({ id });
    assert.deepEqual(await schedule(alice.id), []);
    assert.equal(await wf.findOne({ id }), null);
    await wf.delById(target);
    assert.deepEqual(await wf.find(), []);
    const client = await admin.clients.create({ clientId: 'demo' });
    const shutdown = await wf.create({ name: 'Retire', steps: [{ uses: 'disable-client' }] });
    await request('/' + shutdown.id + '/activate/CLIENTS/' + client.id);
    await eventually(async () => (await admin.clients.findOne(client)).enabled === false);
    await wf.delById(shutdown);
    await admin.users.update({ id: alice.id }, { requiredActions: [] });
    for (const name of ['manage-realm', 'realm-admin']) {
      const role = await admin.clients.findRole({ id: management.id, roleName: name });
      const link = { id: alice.id, clientUniqueId: management.id, roles: [role] };
      await admin.users.addClientRoleMappings(link);
      const response = await post(baseUrl + '/realms/' + realm + '/protocol/openid-connect/token', {
        username: 'alice',
        password: alice.password,
        grant_type: 'password',
        client_id: 'admin-cli',
      });
      assert.equal(response.status, 200);
      await request('', name === 'realm-admin' ? 200 : 403, (await response.json()).access_token, 'GET');
      await admin.users.delClientRoleMappings(link);
    }
    await admin.roles.create({ name: 'team' });
    await admin.groups.create({ name: 'London' });
    for (const [on, action] of [
      ['user-role-granted(team)', 'UPDATE_PASSWORD'],
      ['user-group-membership-added(/London)', 'UPDATE_PROFILE'],
    ]) {
      await wf.create({ name: on, on, steps: [{ uses: 'add-required-action', with: { action } }] });
    }
    await wf.create({
      name: 'Assign membership',
      on: 'user-created',
      steps: [
        { uses: 'grant-role', with: { role: 'team' } },
        { uses: 'join-group', with: { group: '/London' } },
      ],
    });
    const joined = await admin.users.create({ username: 'joined', enabled: true });
    await eventually(async () => {
      const { requiredActions } = await admin.users.findOne(joined);
      return ['UPDATE_PASSWORD', 'UPDATE_PROFILE'].every((a) => requiredActions.includes(a));
    });
    return 'Workflow JSON and YAML, trigger execution, scheduling, migration, cancellation and permissions passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
