import { passkeyContract } from '../test/passkey-contract.mjs';
await passkeyContract(
  process.env,
  undefined,
  process.argv.includes('--migrate') ? async ({ file }) => file : undefined,
);
