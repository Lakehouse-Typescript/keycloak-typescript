import { fixture, masterAdmin } from '../test/fixture.mjs';
import { roundTrip } from '../test/realm-roundtrip.mjs';
const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
if (
  !REFERENCE_URL ||
  !['localhost', '127.0.0.1', '[::1]'].includes(new URL(REFERENCE_URL).hostname) ||
  !REFERENCE_USER ||
  !REFERENCE_PASSWORD
)
  throw Error('Use a loopback reference server with test credentials');
const reference = await masterAdmin(new URL(REFERENCE_URL).origin, REFERENCE_USER, REFERENCE_PASSWORD);
const local = await fixture(null);
try {
  const admin = await masterAdmin(
    local.baseUrl,
    local.bootstrapAdmin.username,
    local.bootstrapAdmin.password,
  );
  await roundTrip(reference, admin);
  console.log('Java realm restored on TypeScript with inherited access');
  await roundTrip(admin, reference);
  console.log('TypeScript realm restored on Java with inherited access');
} finally {
  await local.server.close();
}
