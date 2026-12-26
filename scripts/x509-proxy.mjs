import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { certificates, readCertificates } from '../test/mtls-fixture.mjs';
import { fixture, masterAdmin } from '../test/fixture.mjs';
import { providers, proxyContract, lookupOptions } from '../test/x509-proxy-contract.mjs';

const {
  TEST_TLS_DIR,
  REFERENCE_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
} = process.env;
const live = process.argv.includes('--gateways');
if (live && (process.argv.includes('--java') || REFERENCE_URL))
  throw Error('Run the gateway and Java comparisons separately');
const selected = process.argv.slice(2).filter((a) => !['--java', '--gateways'].includes(a));
if (selected.some((a) => !providers.includes(a))) throw Error('Select a certificate lookup provider');
const run = selected.length ? selected : providers;
if (!TEST_TLS_DIR) {
  if (REFERENCE_URL) throw Error('Select a dedicated TLS reference fixture');
  const certs = await certificates();
  try {
    const java = process.argv.includes('--java');
    for (const group of java
      ? run.map((p) => [fileURLToPath(new URL('./java.mjs', import.meta.url)), '--mtls', '--x509-proxy=' + p])
      : [[process.argv[1], ...(live ? ['--gateways'] : []), ...run]]) {
      const child = spawn(process.execPath, group, {
        stdio: 'inherit',
        env: {
          ...process.env,
          TEST_TLS_DIR: certs.folder,
          NODE_EXTRA_CA_CERTS: join(certs.folder, 'ca.pem'),
        },
      });
      if ((await once(child, 'exit'))[0] !== 0) throw Error('Certificate proxy workflow failed');
    }
  } finally {
    await certs.cleanup();
  }
} else {
  const certs = await readCertificates(TEST_TLS_DIR);
  if (REFERENCE_URL) {
    const base = new URL(REFERENCE_URL);
    if (
      base.protocol !== 'https:' ||
      !['localhost', '127.0.0.1'].includes(base.hostname) ||
      !REFERENCE_USER ||
      !REFERENCE_PASSWORD ||
      run.length !== 1
    )
      throw Error('Select one TLS reference fixture on loopback');
    await proxyContract(
      await masterAdmin(base.origin, REFERENCE_USER, REFERENCE_PASSWORD),
      base.origin,
      certs,
      run[0],
      true,
    );
  } else {
    if (
      (type || url) &&
      (!['postgres', 'mysql'].includes(type) || !url || !new URL(url).pathname.endsWith('_test'))
    )
      throw Error('Use a dedicated test database');
    const bootstrapAdmin = {
      username: 'local-check',
      password: process.env.TEST_ADMIN_PASSWORD ?? randomUUID(),
    };
    const edge = live ? (await import('./x509-gateways.mjs')).gateway : undefined;
    for (const provider of run) {
      const { admin, server, baseUrl } = await fixture(null, {
        bootstrapAdmin,
        ...(type ? { storage: { type, url } } : {}),
        https: { ...certs.server, ca: certs.ca, clientAuth: 'request' },
        x509CertificateLookup: lookupOptions(provider, certs),
      });
      try {
        await proxyContract(admin, baseUrl, certs, provider, false, edge);
      } finally {
        await server.close();
      }
    }
  }
}
