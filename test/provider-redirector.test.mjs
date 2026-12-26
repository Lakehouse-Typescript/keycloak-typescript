import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { fixture, tenant } from './fixture.mjs';

const redirector = 'identity-provider-redirector';
test('Redirector upgrade adds the built-in execution once and preserves custom bindings and execution IDs', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'redirector-upgrade-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(directory, 'realm.sqlite') };
  const first = await fixture(null, { storage });
  const flow = 'Existing browser';
  const realm = 'teams';
  const executions = (admin) => admin.authenticationManagement.getExecutions({ flow });
  let original;
  try {
    await tenant(first.admin, realm);
    await first.admin.authenticationManagement.copyFlow({ flow: 'browser', newName: flow });
    await first.admin.realms.update({ realm }, { browserFlow: flow });
    original = (await executions(first.admin)).filter((s) => s.providerId !== redirector);
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    assert.equal(
      db.prepare('DELETE FROM knex_migrations WHERE name=?').run('055-provider-redirector').changes,
      1,
    );
    for (const row of db.prepare('SELECT realm,data FROM realm_authentication').all()) {
      const state = JSON.parse(row.data);
      if (!state.flows.some((f) => f.alias === flow)) continue;
      for (const f of state.flows) f.steps = f.steps.filter((s) => s.providerId !== redirector);
      db.prepare('UPDATE realm_authentication SET data=? WHERE realm=?').run(
        JSON.stringify(state),
        row.realm,
      );
    }
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, { storage, bootstrapAdmin: first.bootstrapAdmin });
  for (const realmName of ['master', realm]) {
    admin.setConfig({ realmName });
    const steps = await admin.authenticationManagement.getExecutions({ flow: 'browser' });
    const added = steps.filter((s) => s.providerId === redirector);
    assert.equal(added.length, 1);
    assert.equal(added[0].priority, 25);
    assert.equal(added[0].requirement, 'ALTERNATIVE');
  }
  assert.equal((await admin.realms.findOne({ realm })).browserFlow, flow);
  assert.deepEqual(
    (await executions(admin)).map((s) => s.id),
    original.map((s) => s.id),
  );
});
