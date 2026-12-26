import { randomUUID } from 'node:crypto';
import { fixture, masterAdmin } from '../test/fixture.mjs';
import { receiver, samlBackchannelContract } from '../test/saml-backchannel-contract.mjs';
const {
  REFERENCE_URL: baseUrl,
  REFERENCE_PASSWORD,
  REFERENCE_USER,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
  TEST_ADMIN_PASSWORD,
} = process.env;
if (baseUrl && !['localhost', '127.0.0.1', '[::1]'].includes(new URL(baseUrl).hostname))
  throw Error('Use an isolated loopback server');
if (type && (!['mysql', 'postgres'].includes(type) || !new URL(url).pathname.endsWith('_test')))
  throw Error('Use a dedicated test database');
const app = await receiver();
let local;
try {
  const errors = [];
  if (!baseUrl)
    local = await fixture(null, {
      clientAdminOrigins: [app.origin],
      onError: (e) => errors.push(e),
      ...(type
        ? {
            storage: { type, url },
            bootstrapAdmin: { username: 'local-check', password: TEST_ADMIN_PASSWORD || randomUUID() },
          }
        : {}),
    });
  const result = await samlBackchannelContract(
    app,
    local ?? { baseUrl, admin: await masterAdmin(baseUrl, REFERENCE_USER, REFERENCE_PASSWORD) },
  );
  if (errors.length) throw errors[0];
  console.log(result);
} finally {
  await local?.server.close();
  await app.close();
}
