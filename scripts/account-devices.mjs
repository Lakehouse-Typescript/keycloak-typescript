import { deviceConsole } from './device-console.mjs';
import { fixture, masterAdmin } from '../test/fixture.mjs';
import { deviceActivityContract } from '../test/account-devices-contract.mjs';
const {
  REFERENCE_URL: url,
  REFERENCE_USER: user,
  REFERENCE_PASSWORD: password,
  TEST_DB_TYPE: type,
  TEST_DB_URL: db,
  TEST_ADMIN_PASSWORD: bootstrap,
} = process.env;
const consoleCheck = process.argv.includes('--console');
const check = consoleCheck ? deviceConsole : deviceActivityContract;
let local;
try {
  if (url) {
    if (!['localhost', '127.0.0.1'].includes(new URL(url).hostname) || !user || !password)
      throw Error('Use a disposable loopback reference server');
    await check(await masterAdmin(url, user, password));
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
          ? {
              storage: { type, url: db },
              bootstrapAdmin: { username: 'local-check', password: bootstrap },
            }
          : {},
    );
    await check(local.admin);
  }
} finally {
  await local?.server.close();
}
