import { observabilityContract, settings } from '../test/observability-contract.mjs';
import { createKeycloakServer } from '../dist/index.js';
import { randomUUID } from 'node:crypto';
const {
  REFERENCE_URL,
  REFERENCE_MANAGEMENT_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
  TEST_ADMIN_PASSWORD,
} = process.env;
if (REFERENCE_URL) {
  if (
    !REFERENCE_USER ||
    !REFERENCE_PASSWORD ||
    !REFERENCE_MANAGEMENT_URL ||
    ![REFERENCE_URL, REFERENCE_MANAGEMENT_URL].every((u) =>
      ['localhost', '127.0.0.1', '[::1]'].includes(new URL(u).hostname),
    )
  )
    throw Error('Configure an isolated loopback reference and its management URL');
  console.log(
    await observabilityContract(REFERENCE_URL, REFERENCE_MANAGEMENT_URL, REFERENCE_USER, REFERENCE_PASSWORD),
  );
} else {
  if (
    type &&
    (!['postgres', 'mysql'].includes(type) ||
      !url ||
      !new URL(url).pathname.endsWith('_test') ||
      !TEST_ADMIN_PASSWORD)
  )
    throw Error('Use a dedicated test database');
  const bootstrapAdmin = { username: 'local-check', password: TEST_ADMIN_PASSWORD ?? randomUUID() };
  const app = await createKeycloakServer({
    port: 0,
    bootstrapAdmin,
    management: settings,
    ...(type ? { storage: { type, url } } : {}),
  });
  try {
    console.log(
      await observabilityContract(
        await app.listen(),
        app.managementAddress,
        bootstrapAdmin.username,
        bootstrapAdmin.password,
      ),
    );
  } finally {
    await app.close();
  }
}
