import { fixture, masterAdmin } from '../test/fixture.mjs';
import { authority, federatedContract, concurrentFederated } from '../test/federated-client-contract.mjs';
const {
  REFERENCE_URL: url,
  REFERENCE_USER: user,
  REFERENCE_PASSWORD: password,
  TEST_DB_TYPE: type,
  TEST_DB_URL: db,
} = process.env;
const keys = await authority();
let local;
try {
  if (url) {
    if (!['localhost', '127.0.0.1'].includes(new URL(url).hostname) || !user || !password)
      throw Error('Use a dedicated loopback reference server');
    await federatedContract(await masterAdmin(url, user, password), keys);
  } else {
    if (
      (type || db) &&
      (!['postgres', 'mysql'].includes(type) || !db || !new URL(db).pathname.endsWith('_test'))
    )
      throw Error('Use a dedicated test database');
    local = await fixture(null, {
      identityProviderOrigins: [keys.origin],
      ...(type ? { storage: { type, url: db } } : {}),
    });
    await federatedContract(local.admin, keys);
    if (type) console.log(await concurrentFederated({ type, url: db }, local.bootstrapAdmin));
  }
} finally {
  await local?.server.close();
  await keys.close();
}
