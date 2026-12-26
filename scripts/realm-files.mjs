import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { roundTrip } from '../test/realm-files-contract.mjs';

if (!process.env.KEYCLOAK_HOME)
  throw Error('Set KEYCLOAK_HOME to a dedicated Java Keycloak 26.8.4 distribution');
const home = resolve(process.env.KEYCLOAK_HOME);
await access(join(home, 'lib/lib/main/org.keycloak.keycloak-core-26.8.4.jar'));
const root = await mkdtemp(join(tmpdir(), 'realm-files-'));
const env = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith('KC_') && !k.startsWith('KCRAW_')),
);
function launch(action, ...args) {
  const child = spawn(
    join(home, 'bin/kc.sh'),
    [
      action,
      '--db=dev-file',
      ...(process.argv.includes('--verifiable-credentials') ? ['--features=oid4vc-vci'] : []),
      '--db-url=jdbc:h2:file:' + join(root, 'reference') + ';NON_KEYWORDS=VALUE',
      ...args,
    ],
    { env, cwd: root, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  let log = '';
  const capture = (d) => {
    log = (log + d).slice(-8000);
  };
  child.stdout.on('data', capture);
  child.stderr.on('data', capture);
  return { child, log: () => log };
}
async function java(action, ...args) {
  const { child, log } = launch(action, ...args);
  const [status] = await once(child, 'exit');
  if (status !== 0)
    throw Error(
      'Java ' +
        action +
        ' failed. ' +
        log()
          .split('\n')
          .filter((line) => line.startsWith('ERROR:'))
          .slice(0, 2)
          .join('\n'),
    );
}
async function verifySignIn(issuer, verify) {
  const { child } = launch(
    'start-dev',
    '--http-host=127.0.0.1',
    '--http-port=' + issuer.port,
    '--hostname=' + issuer.origin,
  );
  const stopped = once(child, 'exit');
  try {
    for (let i = 0; i < 180 && child.exitCode === null; i++) {
      const response = await fetch(issuer.href + '/.well-known/openid-configuration', {
        signal: AbortSignal.timeout(1500),
      }).catch(() => undefined);
      if (response?.ok) {
        await verify();
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
    throw Error('Java reference did not start');
  } finally {
    child.kill();
    const timeout = setTimeout(() => child.kill('SIGKILL'), 15000);
    try {
      await stopped;
    } finally {
      clearTimeout(timeout);
    }
  }
}
try {
  if (process.argv.includes('--verifiable-credentials')) {
    const { credentialMigration } = await import('../test/verifiable-credentials-migration.mjs');
    await credentialMigration(root, java);
  } else if (process.argv.includes('--password-hash')) {
    const { passwordMigration } = await import('../test/password-hash-migration.mjs');
    await passwordMigration(root, java, verifySignIn);
    console.log('Java verified all four providers and TypeScript refreshed Java PBKDF2 records to Argon2id');
  } else if (process.argv.includes('--recovery-codes')) {
    const { recoveryMigration } = await import('../test/recovery-migration.mjs');
    const { verifyRecovery } = await import('../test/recovery-java.mjs');
    await recoveryMigration({ type: 'sqlite', filename: join(root, 'recovery.sqlite') }, async (transfer) => {
      await java('import', '--file=' + transfer.file);
      let codes;
      await verifySignIn(transfer.issuer, async () => {
        codes = await verifyRecovery(transfer);
      });
      const file = join(root, 'recovery-java.json');
      await java('export', '--file=' + file, '--realm=' + transfer.realm);
      return { file, codes };
    });
    console.log('Java and TypeScript each verified the next recovery code issued by the other server');
  } else if (process.argv.includes('--passkeys')) {
    const { passkeyContract } = await import('../test/passkey-contract.mjs');
    await passkeyContract({}, undefined, async ({ file, realm, kind, issuer, verify }) => {
      await java('import', '--file=' + file, '--override=true');
      await verifySignIn(issuer, verify);
      const result = join(root, kind + '-java.json');
      await java('export', '--file=' + result, '--realm=' + realm);
      return result;
    });
  } else {
    await roundTrip(root, java);
    console.log(
      'Java and TypeScript realm files preserved sign-in, service accounts, roles, groups and organizations',
    );
  }
} finally {
  await rm(root, { recursive: true, force: true });
}
