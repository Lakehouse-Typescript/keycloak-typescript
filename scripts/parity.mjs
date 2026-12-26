import { scopedPreview } from '../test/authorization-attributes-contract.mjs';
import { managementContract, legacy } from '../test/management-contract.mjs';
import { clientTypeContract } from '../test/client-type-contract.mjs';
import { suites } from '../test/suites.mjs';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { fixture } from '../test/fixture.mjs';

const spec = 'https://www.keycloak.org/docs-api/26.8.4/rest-api/openapi.json';
const raw = process.env.KEYCLOAK_OPENAPI
  ? await readFile(process.env.KEYCLOAK_OPENAPI)
  : Buffer.from(await (await fetch(spec)).arrayBuffer());
if (
  createHash('sha256').update(raw).digest('hex') !==
  '55ee770bb51ef4bdd4dd934df735c15495bbe2f9c1ff657cd9a374a7c2c86fb0'
)
  throw Error('Check the Keycloak 26.8.4 OpenAPI document');
const paths = JSON.parse(raw.toString()).paths;
const operations = [];
for (const [path, details] of Object.entries(paths)) {
  for (const method of Object.keys(details).filter((m) =>
    ['get', 'post', 'delete', 'put', 'patch'].includes(m),
  )) {
    const parts = path.split('/');
    operations.push({
      name: method.toUpperCase() + ' ' + path,
      method: method.toUpperCase(),
      parts,
      literals: parts.filter((s) => !s.startsWith('{')).length,
    });
  }
}
operations.sort((a, b) => b.literals - a.literals);
async function run(url, user, password, reference = false) {
  let activeOrigin = url;
  const original = globalThis.fetch;
  const observed = new Map();
  globalThis.fetch = async (input, options) => {
    const res = await original(input, options);
    const target = new URL(res.url);
    if (target.origin !== activeOrigin || !res.ok || !target.pathname.startsWith('/admin/')) return res;
    const method = (options?.method ?? input.method ?? 'GET').toUpperCase();
    const parts = target.pathname.replace(/\/$/, '').split('/');
    const op = operations.find(
      (o) =>
        o.method === method &&
        o.parts.length === parts.length &&
        o.parts.every((p, i) => p.startsWith('{') || p === parts[i]),
    );
    if (op) {
      if (!observed.has(op.name)) observed.set(op.name, new Set());
      observed.get(op.name).add(res.status);
    }
    return res;
  };
  try {
    for (const suite of suites.values()) await suite(url, user, password);
    if (clientTypes) await clientTypeContract(url, user, password);
    if (fineGrained) {
      await managementContract(url, user, password);
      await scopedPreview(url, user, password);
    }
    if (process.argv.includes('--passkeys')) {
      const { passkeyContract } = await import('../test/passkey-contract.mjs');
      await passkeyContract(
        reference ? { REFERENCE_URL: url, REFERENCE_USER: user, REFERENCE_PASSWORD: password } : {},
        (origin) => {
          activeOrigin = origin;
        },
      );
    }
    return observed;
  } finally {
    globalThis.fetch = original;
  }
}
const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
const clientTypes = process.argv.includes('--client-types');
const fineGrained = process.argv.includes('--management-permissions');
const server = await fixture(null, {
  features: [...(clientTypes ? ['client-types'] : []), ...(fineGrained ? [legacy] : [])],
});
let local;
try {
  local = await run(server.baseUrl, server.bootstrapAdmin.username, server.bootstrapAdmin.password);
} finally {
  await server.server.close();
}
let reference;
if (REFERENCE_URL) {
  const url = new URL(REFERENCE_URL);
  if (!['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) || !REFERENCE_USER || !REFERENCE_PASSWORD)
    throw Error('Use a loopback reference server with test credentials');
  reference = await run(url.origin, REFERENCE_USER, REFERENCE_PASSWORD, true);
}
const sorted = (set) => [...(set ?? [])].sort().join(',');
const rows = operations
  .map(({ name }) => [name, sorted(local.get(name)), sorted(reference?.get(name))])
  .sort();
const differences = reference ? rows.filter(([, a, b]) => a !== b) : [];
await mkdir('coverage', { recursive: true });
await writeFile(
  'coverage/admin-operations.tsv',
  ['Operation\tTypeScript\tJava', ...rows.map((r) => r.join('\t'))].join('\n') + '\n',
);
console.log(
  'Shared client workflows exercised ' +
    local.size +
    ' of ' +
    rows.length +
    ' Admin REST operations successfully.',
);
if (reference) {
  console.log('Status differences against Java 26.8.4', differences);
  if (differences.length) process.exitCode = 1;
}
