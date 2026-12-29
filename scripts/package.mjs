import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { strict as assert } from 'node:assert';

const run = promisify(execFile);
const directory = await mkdtemp(join(tmpdir(), 'identity-package-'));
try {
  const { stdout } = await run('npm', ['pack', '--json', '--pack-destination', directory]);
  const [pkg] = JSON.parse(stdout);
  assert.ok(
    pkg.files.every(({ path }) =>
      /^(dist\/.*\.(js|d\.ts)|docs\/.*\.md|README\.md|FEATURES\.md|GUIDE\.md|LICENSE|package\.json)$/.test(
        path,
      ),
    ),
  );
  for (const name of ['README.md', 'FEATURES.md', 'GUIDE.md']) {
    assert.ok(
      pkg.files.some(({ path }) => path === name),
      name,
    );
  }
  await writeFile(
    join(directory, 'package.json'),
    JSON.stringify({ name: 'local-smoke', version: '1.0.0', private: true, type: 'module' }),
  );
  await run('npm', ['install', '--no-fund', '--no-audit', '--omit=dev', './' + pkg.filename], {
    cwd: directory,
  });
  const source = fileURLToPath(new URL('package-smoke.mjs', import.meta.url));
  const { copyFile } = await import('node:fs/promises');
  await copyFile(source, join(directory, 'smoke.mjs'));
  await copyFile(new URL('../test/mtls-fixture.mjs', import.meta.url), join(directory, 'mtls-fixture.mjs'));
  const check = await run(process.execPath, ['smoke.mjs'], { cwd: directory, timeout: 60000 });
  console.log(check.stdout.trim());
  const { peerDependencies } = JSON.parse(await readFile('package.json', 'utf8'));
  await run(
    'npm',
    [
      'install',
      '--no-fund',
      '--no-audit',
      '--omit=dev',
      'pg@' + peerDependencies.pg,
      'mysql2@' + peerDependencies.mysql2,
    ],
    { cwd: directory },
  );
  const fromPackage = createRequire(join(directory, 'package.json'));
  const fromKnex = createRequire(fromPackage.resolve('knex'));
  assert.equal(typeof fromKnex('pg').Client, 'function');
  assert.equal(typeof fromKnex('mysql2').createConnection, 'function');
  console.log('PostgreSQL and MySQL drivers are available to Knex.');
} finally {
  await rm(directory, { recursive: true, force: true });
}
