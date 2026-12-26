import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as wait } from 'node:timers/promises';
import { fixture, tenant, post } from './fixture.mjs';
const setup = async (t, options = {}) => {
  const s = await fixture(t, { workflowIntervalMs: 0, ...options });
  const user = await tenant(s.admin);
  return { ...s, user, wf: s.admin.workflows, run: () => s.server.runWorkflows() };
};
async function operation(s, path, status = 204) {
  const res = await fetch(s.baseUrl + '/admin/realms/teams/workflows/' + path, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + (await s.admin.getAccessToken()) },
  });
  assert.equal(res.status, status, await res.text());
}
const activate = (s, w, userId = s.user.id) => operation(s, w.id + '/activate/USERS/' + userId);
const scheduled = (s, userId = s.user.id) => s.wf.scheduled({ userId });
const action = { uses: 'add-required-action', with: { action: 'UPDATE_PASSWORD' } };

test('a delayed workflow survives closing SQLite and multiple runner calls share one execution', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'workflow-db-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'realm.sqlite') };
  const messages = [];
  const opts = {
    storage,
    workflowIntervalMs: 0,
    sendEmail: (m) => {
      messages.push(m);
    },
  };
  const first = await fixture(null, opts);
  let alice, job;
  try {
    alice = await tenant(first.admin);
    job = await first.admin.workflows.create({
      name: 'Greet',
      on: 'user-authenticated',
      steps: [
        { uses: 'set-user-attribute', with: { site: 'Berlin' } },
        {
          uses: 'notify-user',
          after: '80ms',
          with: { subject: 'Hello', message: 'Welcome to ${user.site}' },
        },
        action,
      ],
    });
    const login = await post(first.baseUrl + '/realms/teams/protocol/openid-connect/token', {
      username: 'alice',
      password: alice.password,
      grant_type: 'password',
      client_id: 'admin-cli',
    });
    assert.equal(login.status, 200);
    assert.equal(await first.server.runWorkflows(), 1);
    const [pending] = await first.admin.workflows.scheduled({ userId: alice.id });
    assert.equal(pending.id, job.id);
    assert.deepEqual(
      pending.steps.map((s) => s.status),
      ['COMPLETED', 'PENDING', 'PENDING'],
    );
  } finally {
    await first.server.close();
  }
  const second = await fixture(t, { ...opts, bootstrapAdmin: first.bootstrapAdmin });
  second.admin.setConfig({ realmName: 'teams' });
  await wait(100);
  await Promise.all(Array.from({ length: 8 }, () => second.server.runWorkflows()));
  assert.equal(messages.length, 1);
  assert.equal(messages[0].text, 'Welcome to Berlin');
  assert.deepEqual((await second.admin.users.findOne({ id: alice.id })).requiredActions, ['UPDATE_PASSWORD']);
  assert.deepEqual(await second.admin.workflows.scheduled({ userId: alice.id }), []);
  assert.equal(await second.server.runWorkflows(), 0);
});

test('group and role events filter, restart and cancel pending steps without event logging', async (t) => {
  const s = await setup(t);
  const { admin, wf, user } = s;
  const { id: groupId } = await admin.groups.create({ name: 'Engineering' });
  await admin.roles.create({ name: 'reviewer' });
  const role = await admin.roles.findOneByName({ name: 'reviewer' });
  const mapping = { id: user.id, roles: [role] };
  const rule = await wf.create({
    name: 'Access review',
    on: 'user-group-membership-added(/Engineering)',
    if: 'is-member-of(Engineering) and (has-role(reviewer) or has-user-attribute(site:Berlin))',
    concurrency: {
      'restart-in-progress': 'user-role-granted(reviewer)',
      'cancel-in-progress': 'user-group-membership-removed(Engineering)',
    },
    steps: [{ ...action, after: '1h' }],
  });
  const member = { id: user.id, groupId };
  await admin.users.addToGroup(member);
  assert.deepEqual(await scheduled(s), []);
  await admin.users.delFromGroup(member);
  await admin.users.addRealmRoleMappings(mapping);
  await admin.users.addToGroup(member);
  const [first] = await scheduled(s);
  assert.equal(first.id, rule.id);
  await admin.users.delRealmRoleMappings(mapping);
  await admin.users.addRealmRoleMappings(mapping);
  const [next] = await scheduled(s);
  assert.ok(next.steps[0]['scheduled-at'] > first.steps[0]['scheduled-at']);
  await admin.users.delFromGroup(member);
  assert.deepEqual(await scheduled(s), []);
});

test('workflow actions assign and revoke roles, groups, profile fields, required actions and client access', async (t) => {
  const s = await setup(t);
  const { admin, wf, user, run } = s;
  const { id: groupId } = await admin.groups.create({ name: 'north' });
  await admin.roles.create({ name: 'member' });
  const make = async (name, steps) => {
    const w = await wf.create({ name, steps });
    await activate(s, w);
    await run();
  };
  await make('Onboard', [
    { uses: 'grant-role', with: { role: 'member' } },
    { uses: 'join-group', with: { group: 'north' } },
    { uses: 'set-user-attribute', with: { region: 'north' } },
    action,
  ]);
  assert.ok((await admin.users.listRealmRoleMappings({ id: user.id })).some((r) => r.name === 'member'));
  assert.ok((await admin.users.listGroups({ id: user.id })).some((g) => g.id === groupId));
  assert.ok((await admin.users.findOne({ id: user.id })).requiredActions.includes('UPDATE_PASSWORD'));
  const off = await wf.create({
    name: 'Offboard',
    if: 'has-user-attribute(region:north) and not has-role(unrelated)',
    steps: [
      { uses: 'remove-user-attribute', with: { attribute: 'region' } },
      { uses: 'revoke-role', with: { role: 'member' } },
      { uses: 'leave-group', with: { group: '/north' } },
      { uses: 'remove-required-action', with: action.with },
    ],
  });
  await activate(s, off);
  assert.equal(await run(), 4);
  assert.ok(!(await admin.users.listRealmRoleMappings({ id: user.id })).some((r) => r.name === 'member'));
  assert.deepEqual(await admin.users.listGroups({ id: user.id }), []);
  assert.deepEqual((await admin.users.findOne({ id: user.id })).requiredActions, []);
  await activate(s, off);
  assert.equal(await run(), 0);
  await wf.create({ name: 'Quarantine', on: 'client-created', steps: [{ uses: 'disable-client' }] });
  const client = await admin.clients.create({ clientId: 'new-client' });
  await run();
  assert.equal((await admin.clients.findOne(client)).enabled, false);
});

test('migration is atomic across all resources and workflow IDs remain scoped to the realm', async (t) => {
  const s = await setup(t);
  const { admin, wf, user } = s;
  const other = await admin.users.create({ username: 'other', enabled: true });
  const source = await wf.create({ name: 'Origin', steps: [{ ...action, after: 'PT10M' }] });
  const dest = await wf.create({
    name: 'Selective',
    if: 'has-user-attribute(username:alice)',
    steps: [{ uses: 'disable-user', after: '2h' }],
  });
  await activate(s, source);
  await activate(s, source, other.id);
  const from = (await wf.findOne(source)).steps[0].id;
  const to = (await wf.findOne(dest)).steps[0].id;
  await operation(s, 'migrate?from=' + from + '&to=' + to, 400);
  for (const id of [user.id, other.id]) assert.equal((await scheduled(s, id))[0].id, source.id);
  admin.setConfig({ realmName: 'master' });
  assert.equal(await wf.findOne(source), null);
  assert.deepEqual(await scheduled(s), []);
  admin.setConfig({ realmName: 'teams' });
  await admin.users.del({ id: other.id });
  assert.deepEqual(await scheduled(s, other.id), []);
  await operation(s, 'migrate?from=' + from + '&to=' + to);
  assert.equal((await scheduled(s))[0].id, dest.id);
});

test('periodic scans apply conditions in batches and a delayed restart remains pending', async (t) => {
  const messages = [];
  const s = await setup(t, {
    sendEmail: (m) => {
      messages.push(m);
    },
  });
  const other = await s.admin.users.create({ username: 'other', enabled: true, email: 'other@example.org' });
  const scan = await s.wf.create({
    name: 'Recurring',
    schedule: { after: '20ms', 'batch-size': 1 },
    if: 'has-user-attribute(username:alice)',
    steps: [action],
  });
  await wait(35);
  assert.equal(await s.run(), 1);
  assert.deepEqual((await s.admin.users.findOne(other)).requiredActions, []);
  await s.wf.delById(scan);
  const loop = await s.wf.create({
    name: 'Follow up',
    steps: [
      { uses: 'notify-user', after: '1h' },
      { uses: 'restart', with: { position: 0 } },
    ],
  });
  await operation(s, loop.id + '/activate/USERS/' + s.user.id + '?notBefore=1ms');
  await wait(3);
  assert.equal(await s.run(), 2);
  assert.equal(messages.length, 1);
  const [remaining] = await scheduled(s);
  assert.ok(remaining.steps[0]['scheduled-at'] > Date.now() + 3500000);
  assert.equal(await s.run(), 0);
});

test('a failed step retains its position, isolates other jobs and accepts a corrected configuration', async (t) => {
  const errors = [];
  const s = await setup(t, {
    onError: (e) => {
      errors.push(e);
    },
  });
  const w = await s.wf.create({
    name: 'Retry',
    steps: [{ uses: 'join-group', with: { group: 'later' } }, action],
  });
  const other = await s.wf.create({
    name: 'Success',
    steps: [{ uses: 'set-user-attribute', with: { tag: 'ok' } }],
  });
  await activate(s, w);
  await activate(s, other);
  assert.equal(await s.run(), 1);
  assert.equal(errors.length, 1);
  const [pending] = await scheduled(s);
  assert.equal(pending.steps[0].status, 'PENDING');
  assert.ok(pending.steps[0]['scheduled-at'] > Date.now());
  assert.deepEqual((await s.admin.users.findOne({ id: s.user.id })).requiredActions, []);
  await s.admin.groups.create({ name: 'later' });
  await operation(s, w.id + '/deactivate/USERS/' + s.user.id);
  await activate(s, w);
  assert.equal(await s.run(), 2);
  assert.deepEqual(await scheduled(s), []);
});

test('independent SQLite workers coordinate workflow delivery', async (t) => {
  const { competingWorkers } = await import('./workflow-workers.mjs');
  const folder = await mkdtemp(join(tmpdir(), 'workflow-workers-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  await competingWorkers({ type: 'sqlite', filename: join(folder, 'realm.sqlite') });
});

test('each periodic scan fills one batch and skips users already scheduled', async (t) => {
  const s = await setup(t);
  const second = await s.admin.users.create({ username: 'other', enabled: true });
  const scan = await s.wf.create({
    name: 'Daily review',
    schedule: { after: '15ms', 'batch-size': 1 },
    steps: [{ ...action, after: '1d' }],
  });
  const pending = async () => [...(await scheduled(s)), ...(await scheduled(s, second.id))];
  await wait(25);
  await s.run();
  const once = await pending();
  assert.equal(once.length, 1);
  const at = once[0].steps[0]['scheduled-at'];
  await wait(25);
  await s.run();
  const twice = await pending();
  assert.equal(twice.length, 2);
  assert.ok(twice.some((w) => w.steps[0]['scheduled-at'] === at));
  await s.wf.delById(scan);
  assert.deepEqual(await pending(), []);
});

test('workflow validation rejects ambiguous YAML, incompatible conditions and immediate loops', async (t) => {
  const s = await setup(t);
  const reject = (work) => assert.rejects(work, (e) => e.response?.status === 400);
  await reject(s.wf.createAsYaml({ yaml: 'name: First\nname: Duplicate\nsteps: [{uses: disable-user}]' }));
  await reject(
    s.wf.create({
      name: 'Invalid condition',
      if: 'is-member-of(Example)',
      steps: [{ uses: 'disable-client' }],
    }),
  );
  await reject(s.wf.create({ name: 'Unknown event', on: 'unknown-event', steps: [action] }));
  await reject(s.wf.create({ name: 'Immediate loop', steps: [action, { uses: 'restart' }] }));
  await reject(
    s.wf.create({
      name: 'Wrong position',
      steps: [
        { ...action, after: '1d' },
        { uses: 'restart', with: { position: 5 } },
      ],
    }),
  );
  await reject(s.wf.create({ name: 'Invalid expression', if: 'not (has-role(member)', steps: [action] }));
  assert.deepEqual(await s.wf.find(), []);
});

test('federation events, invitations and terminal steps run on isolated resources', async (t) => {
  const messages = [];
  const s = await setup(t, {
    sendEmail: (message) => {
      messages.push(message);
    },
  });
  const { admin, user, wf, run } = s;
  const alias = 'campus';
  await admin.identityProviders.create({
    providerId: 'oidc',
    alias,
    enabled: true,
    config: { clientId: 'portal' },
  });
  await wf.create({
    name: 'Enrolled',
    on: 'user-federated-identity-added(campus)',
    if: 'has-identity-provider-link(campus)',
    steps: [
      {
        uses: 'notify-user',
        with: {
          message:
            '${realm.name} account for ${user.username}, review in ${workflow.daysUntilNextStep} days.',
        },
      },
      { ...action, after: '48h' },
    ],
  });
  const link = { id: user.id, federatedIdentityId: alias };
  await admin.users.addToFederatedIdentity({
    ...link,
    federatedIdentity: { identityProvider: alias, userId: '100', userName: 'alice' },
  });
  await run();
  assert.equal(messages[0].text, 'teams account for alice, review in 2 days.');
  const invitation = await wf.create({ name: 'Invite', steps: [{ uses: 'invite-user' }] });
  await activate(s, invitation);
  await run();
  assert.ok(messages[1].text.includes('/login-actions/action-token'));
  await wf.create({
    name: 'Review after unlink',
    on: 'user-federated-identity-removed(campus)',
    if: 'not has-identity-provider-link(campus)',
    steps: [action],
  });
  const unlink = await wf.create({
    name: 'Remove link',
    steps: [{ uses: 'unlink-user', with: { idp: alias } }],
  });
  await activate(s, unlink);
  await run();
  assert.deepEqual(await admin.users.listFederatedIdentities({ id: user.id }), []);
  assert.ok((await admin.users.findOne({ id: user.id })).requiredActions.includes('UPDATE_PASSWORD'));
  const remove = await wf.create({ name: 'Remove', steps: [{ uses: 'delete-user' }] });
  await activate(s, remove);
  await run();
  assert.equal(await admin.users.findOne({ id: user.id }), null);
  assert.deepEqual(await scheduled(s), []);
  const client = await admin.clients.create({ clientId: 'spare' });
  const drop = await wf.create({ name: 'Remove client', steps: [{ uses: 'delete-client' }] });
  await operation(s, drop.id + '/activate/CLIENTS/' + client.id);
  await run();
  assert.equal(await admin.clients.findOne(client), null);
});
