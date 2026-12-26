import { fixture, masterAdmin } from '../test/fixture.mjs';
import { microprofileConsole } from './microprofile-console.mjs';
import { microprofile } from '../test/microprofile-contract.mjs';
const {
  REFERENCE_URL: url,
  REFERENCE_USER: user,
  REFERENCE_PASSWORD: password,
  TEST_DB_TYPE: type,
  TEST_DB_URL: db,
  TEST_ADMIN_PASSWORD: bootstrap,
} = process.env;
const consoleCheck = process.argv.includes('--console');
const check = consoleCheck ? microprofileConsole : microprofile;
let local;
try {
  if (url) {
    if (!['localhost', '127.0.0.1'].includes(new URL(url).hostname) || !user || !password)
      throw Error('Use a disposable loopback reference server');
    await check(await masterAdmin(url, user, password), { username: user, password });
  } else {
    if (
      (type || db) &&
      (!['postgres', 'mysql'].includes(type) || !db || !new URL(db).pathname.endsWith('_test') || !bootstrap)
    )
      throw Error('Use a dedicated SQL test database and administrator');
    local = await fixture(
      null,
      consoleCheck
        ? { consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles' }
        : type
          ? { storage: { type, url: db }, bootstrapAdmin: { username: 'local-check', password: bootstrap } }
          : {},
    );
    await check(local.admin, local.bootstrapAdmin);
  }
} finally {
  await local?.server.close();
}
