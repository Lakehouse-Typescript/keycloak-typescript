import { randomUUID } from 'node:crypto';
import { directoryFixture } from '../test/ldap-fixture.mjs';
import { ldapContract, competingDirectorySync } from '../test/ldap-contract.mjs';
import { fixture } from '../test/fixture.mjs';

const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
const service = await directoryFixture();
try {
  if (REFERENCE_URL) {
    if (
      !['localhost', '127.0.0.1', '[::1]'].includes(new URL(REFERENCE_URL).hostname) ||
      !REFERENCE_USER ||
      !REFERENCE_PASSWORD
    )
      throw Error('Use a loopback reference server with test credentials');
    console.log(await ldapContract(REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD, service));
  } else {
    const { TEST_DB_TYPE: type, TEST_DB_URL: url } = process.env;
    if (type && (!['mysql', 'postgres'].includes(type) || !url || !new URL(url).pathname.endsWith('_test')))
      throw Error('Use a dedicated test database');
    const options = type
      ? {
          storage: { type, url },
          bootstrapAdmin: {
            username: 'local-check',
            password: process.env.TEST_ADMIN_PASSWORD || randomUUID(),
          },
        }
      : {};
    if (type) console.log(await competingDirectorySync(options.storage, options.bootstrapAdmin, service));
    const { server, baseUrl, bootstrapAdmin } = await fixture(null, {
      ...options,
      ldapOrigins: [service.url],
    });
    try {
      console.log(await ldapContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password, service));
    } finally {
      await server.close();
    }
  }
} finally {
  await service.close();
}
