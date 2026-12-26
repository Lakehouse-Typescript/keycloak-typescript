import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { migrateRealms } from '../dist/index.js';
import { fixture } from '../test/fixture.mjs';
import { checkAccount, sample, write } from '../test/realm-files-contract.mjs';

const { TEST_DB_TYPE: type, TEST_DB_URL: url, TEST_ADMIN_PASSWORD: password } = process.env;
if (!['mysql', 'postgres'].includes(type) || !url || !new URL(url).pathname.endsWith('_test') || !password)
  throw Error('Use a dedicated SQL test database and administrator');
const options = { storage: { type, url }, bootstrapAdmin: { username: 'local-check', password } };
const root = await mkdtemp(join(tmpdir(), 'offline-sql-'));
const realm = 'offline-' + randomUUID();
let created = false;
try {
  const file = join(root, 'input.json'),
    dir = join(root, 'export');
  const model = sample(realm);
  await write(file, model);
  const imported = await migrateRealms(options, { action: 'import', options: { file, override: false } });
  assert.deepEqual(imported.realms, [realm]);
  created = true;
  await migrateRealms(options, { action: 'export', options: { realm, dir, usersPerFile: 2 } });
  const restore = () => migrateRealms(options, { action: 'import', options: { dir } });
  assert.equal((await restore()).users, 4);
  await write(join(dir, realm + '-users-2.json'), { realm, users: [{ username: 'alice' }] });
  await assert.rejects(restore);
  await checkAccount(options, model);
  console.log('Realm migration and rollback passed on ' + type);
} finally {
  await rm(root, { recursive: true, force: true });
  if (created) {
    const { admin, server } = await fixture(null, options);
    try {
      await admin.realms.del({ realm });
    } finally {
      await server.close();
    }
  }
}
