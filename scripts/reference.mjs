import { scopedPreview } from '../test/authorization-attributes-contract.mjs';
import { managementContract } from '../test/management-contract.mjs';
import { clientTypeContract } from '../test/client-type-contract.mjs';
import { suites } from '../test/suites.mjs';
const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
if (!REFERENCE_URL || !REFERENCE_USER || !REFERENCE_PASSWORD)
  throw new Error('Set REFERENCE_URL, REFERENCE_USER and REFERENCE_PASSWORD for a local development server');
const url = new URL(REFERENCE_URL);
if (!['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname))
  throw new Error('Choose a loopback reference server');
for (const suite of suites.values()) console.log(await suite(url.origin, REFERENCE_USER, REFERENCE_PASSWORD));

if (process.argv.includes('--client-types'))
  console.log(await clientTypeContract(url.origin, REFERENCE_USER, REFERENCE_PASSWORD));

if (process.argv.includes('--management-permissions')) {
  console.log(await managementContract(url.origin, REFERENCE_USER, REFERENCE_PASSWORD));
  console.log(await scopedPreview(url.origin, REFERENCE_USER, REFERENCE_PASSWORD));
}
