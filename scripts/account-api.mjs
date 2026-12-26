import { fixture, masterAdmin } from '../test/fixture.mjs';
import { accountProfileContract } from '../test/account-profile-contract.mjs';
import { accountApiContract } from '../test/account-api-contract.mjs';
const {
  REFERENCE_URL: url,
  REFERENCE_USER: user,
  REFERENCE_PASSWORD: password,
  TEST_DB_TYPE: type,
  TEST_DB_URL: db,
  TEST_ADMIN_PASSWORD: bootstrap,
} = process.env;
const consoleCheck = process.argv.includes('--console');
async function check(admin, withConsole) {
  await accountApiContract(admin, withConsole);
  await accountProfileContract(admin);
}
let local;
try {
  if (url) {
    if (!['localhost', '127.0.0.1'].includes(new URL(url).hostname) || !user || !password)
      throw Error('Use a disposable loopback reference server');
    await check(await masterAdmin(url, user, password), consoleCheck);
  } else {
    if (
      (type || db) &&
      (!['postgres', 'mysql'].includes(type) || !db || !new URL(db).pathname.endsWith('_test') || !bootstrap)
    )
      throw Error('Use a dedicated SQL test database and administrator');
    local = await fixture(null, {
      ...(type
        ? { storage: { type, url: db }, bootstrapAdmin: { username: 'local-check', password: bootstrap } }
        : {}),
      ...(consoleCheck ? { consoleDirectory: process.env.KC_CONSOLE_DIR ?? 'data/consoles' } : {}),
    });
    await check(local.admin, consoleCheck);
  }
} finally {
  await local?.server.close();
}
