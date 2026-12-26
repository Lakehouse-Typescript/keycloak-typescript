import { revocationFixture } from '../test/x509-revocation.mjs';
import { certificateFlowChecks } from '../test/x509-checks.mjs';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { join } from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createKeycloakServer } from '../dist/index.js';
import { certificates, readCertificates } from '../test/mtls-fixture.mjs';
import { mtlsContract } from '../test/mtls-contract.mjs';

const {
  TEST_TLS_DIR,
  REFERENCE_URL,
  REFERENCE_USER,
  REFERENCE_PASSWORD,
  TEST_DB_TYPE: type,
  TEST_DB_URL: url,
} = process.env;

const consoleCheck = process.argv.includes('--console');
if (!TEST_TLS_DIR) {
  if (REFERENCE_URL) throw Error('Set TEST_TLS_DIR for a dedicated TLS reference server');
  const certs = await certificates();
  try {
    // Node reads its additional root certificates at process startup.
    const args = process.argv.includes('--java')
      ? [fileURLToPath(new URL('java.mjs', import.meta.url)), '--mtls']
      : [process.argv[1]];
    if (consoleCheck) args.push('--console');
    const proc = spawn(process.execPath, args, {
      stdio: 'inherit',
      env: { ...process.env, TEST_TLS_DIR: certs.folder, NODE_EXTRA_CA_CERTS: join(certs.folder, 'ca.pem') },
    });
    const [code] = await once(proc, 'exit');
    process.exitCode = code ?? 1;
  } finally {
    await certs.cleanup();
  }
} else {
  const certs = await readCertificates(TEST_TLS_DIR);
  let reference;
  if (REFERENCE_URL) {
    const base = new URL(REFERENCE_URL);
    if (
      base.protocol !== 'https:' ||
      !['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname) ||
      !REFERENCE_USER ||
      !REFERENCE_PASSWORD
    )
      throw Error('Choose a loopback HTTPS reference server and set reference credentials');
    reference = { base: base.origin, username: REFERENCE_USER, password: REFERENCE_PASSWORD };
  }
  if (consoleCheck) {
    const { checkConsole } = await import('./mtls-console.mjs');
    await checkConsole(certs, reference);
  } else {
    const status = await revocationFixture(certs);
    try {
      certs.status = status;
      if (reference) {
        console.log(await mtlsContract(reference.base, reference.username, reference.password, certs));
      } else {
        if (
          (type || url) &&
          (!['postgres', 'mysql'].includes(type) || !url || !new URL(url).pathname.endsWith('_test'))
        )
          throw Error('Choose a dedicated postgres or mysql database ending in _test');
        const bootstrapAdmin = {
          username: 'local-check',
          password: process.env.TEST_ADMIN_PASSWORD || randomUUID(),
        };
        const folder = type ? undefined : await mkdtemp(join(tmpdir(), 'kc-mtls-db-'));
        const options = {
          port: 0,
          https: {
            ...certs.server,
            ca: certs.ca,
            clientAuth: 'request',
            revocationOrigins: [status.origin, ...status.directories.map((d) => d.url)],
            crlFiles: {
              'employee.pem': status.file('employee.pem'),
              'issuing.crl': status.file('intermediate.crl'),
            },
          },
          ldapTlsCa: [certs.ca],
          storage: type ? { type, url } : { type: 'sqlite', filename: join(folder, 'shared.db') },
          onError: (e) => console.error(e.name, e.code),
        };
        let app, replica;
        try {
          app = await createKeycloakServer({ ...options, bootstrapAdmin });
          const base = await app.listen();
          replica = await createKeycloakServer({ ...options, hostname: base });
          await certificateFlowChecks(base, bootstrapAdmin, certs, await replica.listen());
          console.log(await mtlsContract(base, bootstrapAdmin.username, bootstrapAdmin.password, certs));
        } finally {
          await Promise.all([replica?.close(), app?.close()]);
          if (folder) await rm(folder, { recursive: true });
        }
      }
    } finally {
      await status.close();
    }
  }
}
