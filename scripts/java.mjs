import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { access } from 'node:fs/promises';

const home = process.env.KEYCLOAK_HOME;
if (!home) throw Error('Set KEYCLOAK_HOME to a dedicated Keycloak 26.8.4 development distribution');
const launcher = join(home, 'bin', 'kc.sh');
await access(launcher);
await access(join(home, 'lib/lib/main/org.keycloak.keycloak-core-26.8.4.jar'));
const listener = createServer();
listener.listen(0, '127.0.0.1');
await once(listener, 'listening');
const port = listener.address().port;
const monitoring = createServer();
monitoring.listen(0, '127.0.0.1');
await once(monitoring, 'listening');
const managementPort = monitoring.address().port;
await new Promise((resolve) => monitoring.close(resolve));
await new Promise((resolve) => listener.close(resolve));
const federated = process.argv.includes('--federated-client');
const tls = process.argv.includes('--mtls') ? process.env.TEST_TLS_DIR : undefined;
if (process.argv.includes('--mtls') && !tls)
  throw Error('Run node scripts/mtls.mjs --java to generate the test certificates');
const proxy = process.argv.find((x) => x.startsWith('--x509-proxy='))?.split('=')[1];
if (proxy && (!tls || !['rfc9440', 'apache', 'nginx', 'haproxy', 'traefik', 'envoy'].includes(proxy)))
  throw Error('Select a certificate proxy fixture');
const spi = '--spi-x509cert-lookup--' + proxy + '--';
const base = (tls ? 'https' : 'http') + '://localhost:' + port;
const password = randomUUID();
const username = 'reference-' + randomUUID();
const env = Object.fromEntries(
  Object.entries(process.env).filter(([name]) => !name.startsWith('KC_') && !name.startsWith('REFERENCE_')),
);
// Supply a synthetic projected volume only inside the disposable Java process.
if (process.argv.includes('--kubernetes')) {
  if (tls || federated || proxy) throw Error('Select one Java comparison');
  await access('/usr/bin/bwrap');
}
const cluster = process.argv.includes('--kubernetes')
  ? await (await import('../test/kubernetes-contract.mjs')).privateCluster()
  : undefined;
const isolated = cluster
  ? [
      '--die-with-parent',
      '--unshare-pid',
      '--ro-bind',
      '/usr',
      '/usr',
      '--ro-bind',
      '/etc',
      '/etc',
      '--symlink',
      'usr/bin',
      '/bin',
      '--symlink',
      'usr/lib',
      '/lib',
      '--symlink',
      'usr/lib64',
      '/lib64',
      '--dev',
      '/dev',
      '--proc',
      '/proc',
      '--tmpfs',
      '/tmp',
      '--bind',
      home,
      '/tmp/keycloak',
      '--ro-bind',
      cluster.caFile,
      '/tmp/cluster-ca.pem',
      '--ro-bind',
      cluster.mount,
      '/var/run/secrets/kubernetes.io/serviceaccount',
      '--chdir',
      '/tmp/keycloak',
      '--',
      '/tmp/keycloak/bin/kc.sh',
    ]
  : [];
const lists = process.argv.includes('--password-policy')
  ? await (await import('../test/password-list-contract.mjs')).passwordLists()
  : undefined;
if (lists) env.TEST_PASSWORD_LISTS = lists.directory;
const server = spawn(
  cluster ? '/usr/bin/bwrap' : launcher,
  [
    ...isolated,
    'start-dev',
    '--db=dev-mem',
    ...(cluster ? ['--truststore-paths=/tmp/cluster-ca.pem'] : []),
    '--features=client-types,admin-fine-grained-authz:' +
      (process.argv.includes('--admin-v2') ? 'v2' : 'v1') +
      (process.argv.includes('--verifiable-credentials') ? ',oid4vc-vci' : '') +
      (process.argv.includes('--docker') ? ',docker' : '') +
      (process.argv.includes('--parameterized-scopes') || process.argv.includes('--admin-v2')
        ? ',parameterized-scopes'
        : ''),
    '--http-host=127.0.0.1',
    ...(process.argv.includes('--conditional-otp') && process.argv.includes('--trusted-proxy')
      ? ['--proxy-headers=xforwarded', '--proxy-trusted-addresses=127.0.0.1,::1']
      : []),
    ...(proxy
      ? [
          '--proxy-headers=xforwarded',
          '--proxy-trusted-addresses=127.0.0.1,::1',
          '--spi-x509cert-lookup--provider=' + proxy,
          spi + 'certificate-chain-length=3',
          ...(['apache', 'nginx', 'haproxy'].includes(proxy) ? [spi + 'ssl-client-cert=X-Edge-Client'] : []),
          ...(['apache', 'nginx'].includes(proxy) ? [spi + 'ssl-cert-chain-prefix=X-Edge-Chain'] : []),
          ...(proxy === 'haproxy' ? [spi + 'ssl-cert-chain=X-Edge-Chain'] : []),
        ]
      : []),
    ...(tls
      ? [
          '--http-enabled=false',
          '--https-port=' + port,
          '--https-client-auth=request',
          '--https-certificate-file=' + join(tls, 'server.pem'),
          '--https-certificate-key-file=' + join(tls, 'server.key'),
          '--truststore-paths=' +
            join(tls, 'ca.pem') +
            (proxy === 'nginx' ? ',' + join(tls, 'intermediate.pem') : ''),
        ]
      : [
          '--http-port=' + port,
          '--http-management-port=' + managementPort,
          '--http-management-host=127.0.0.1',
          '--metrics-enabled=true',
          '--health-enabled=true',
          '--event-metrics-user-enabled=true',
          '--event-metrics-user-tags=realm,clientId,idp',
          '--http-metrics-slos=5,50,500',
        ]),
    '--hostname=' + base,
    '--cache=local',
  ],
  {
    env: {
      ...(cluster ? { PATH: '/usr/bin:/bin', HOME: '/tmp', LANG: 'C.UTF-8' } : env),
      ...(lists
        ? {
            JAVA_OPTS_APPEND:
              (env.JAVA_OPTS_APPEND ?? '') + ' -Dkeycloak.password.blacklists.path=' + lists.directory,
          }
        : {}),
      KC_BOOTSTRAP_ADMIN_USERNAME: username,
      KC_BOOTSTRAP_ADMIN_PASSWORD: password,
    },
    detached: !!cluster,
    stdio: ['ignore', 'pipe', 'pipe'],
  },
);
let log = '';
function capture(data) {
  log = (log + data.toString()).slice(-3500);
}
server.stdout.on('data', capture);
server.stderr.on('data', capture);
const stopped = once(server, 'exit');
function terminate(signal) {
  if (server.exitCode !== null || server.signalCode || !server.pid) return;
  if (cluster) {
    // The isolation launcher and its JVM share this dedicated process group.
    try {
      process.kill(-server.pid, signal);
    } catch (error) {
      if (error.code !== 'ESRCH') throw error;
    }
  } else server.kill(signal);
}
const stop = () => terminate('SIGTERM');
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
async function run(suite, ...args) {
  const proc = spawn(process.execPath, [fileURLToPath(new URL(suite, import.meta.url)), ...args], {
    env: {
      ...env,
      REFERENCE_URL: base,
      REFERENCE_MANAGEMENT_URL: 'http://localhost:' + managementPort,
      REFERENCE_USER: username,
      REFERENCE_PASSWORD: password,
    },
    stdio: 'inherit',
  });
  const [status] = await once(proc, 'exit');
  if (status !== 0) throw Error('Reference check failed in ' + suite);
}
try {
  const deadline = Date.now() + 180000;
  while (true) {
    if (server.exitCode !== null || server.signalCode || Date.now() > deadline)
      throw Error('Reference startup failed\n' + log);
    try {
      const result = await fetch(base + '/realms/master/.well-known/openid-configuration', {
        signal: AbortSignal.timeout(2000),
      });
      if (result.ok && (await result.json()).issuer === base + '/realms/master') break;
    } catch {}
    await delay(500);
  }
  if (cluster) {
    const { masterAdmin } = await import('../test/fixture.mjs');
    const { privateContract } = await import('../test/kubernetes-contract.mjs');
    await privateContract(await masterAdmin(base, username, password), cluster);
  } else if (federated) await run('federated-client.mjs');
  else if (proxy) await run('x509-proxy.mjs', proxy);
  else if (tls) await run('mtls.mjs', ...(process.argv.includes('--console') ? ['--console'] : []));
  else if (process.argv.includes('--broker-passkey')) await run('broker-post.mjs', '--passkey');
  else if (process.argv.includes('--password-policy')) await run('password-policy.mjs');
  else if (process.argv.includes('--verifiable-credentials'))
    await run('verifiable-credentials.mjs', ...(process.argv.includes('--console') ? ['--console'] : []));
  else if (process.argv.includes('--account-api'))
    await run('account-api.mjs', ...(process.argv.includes('--console') ? ['--console'] : []));
  else if (process.argv.includes('--account-credentials')) await run('account-credentials.mjs');
  else if (process.argv.includes('--otp')) await run('otp.mjs');
  else if (process.argv.includes('--passkeys')) await run('passkeys.mjs');
  else if (process.argv.includes('--account-devices'))
    await run('account-devices.mjs', ...(process.argv.includes('--console') ? ['--console'] : []));
  else if (process.argv.includes('--admin-v2'))
    await run('admin-v2.mjs', ...(process.argv.includes('--console') ? ['--console'] : []));
  else if (process.argv.includes('--parameterized-scopes'))
    await run('parameterized-scopes.mjs', ...(process.argv.includes('--console') ? ['--console'] : []));
  else if (process.argv.includes('--microprofile'))
    await run('microprofile.mjs', ...(process.argv.includes('--console') ? ['--console'] : []));
  else if (process.argv.includes('--admin-tokens')) await run('admin-tokens.mjs');
  else if (process.argv.includes('--group-tree'))
    await run('group-tree.mjs', ...(process.argv.includes('--console') ? ['--console'] : []));
  else if (process.argv.includes('--keystores')) await run('keystores.mjs');
  else if (process.argv.includes('--docker')) await run('docker.mjs');
  else if (process.argv.includes('--client-auth-flow')) await run('client-auth-flow.mjs');
  else if (process.argv.includes('--reset-credentials')) await run('reset-credentials.mjs');
  else if (process.argv.includes('--username-first')) await run('username-first.mjs');
  else if (process.argv.includes('--conditional-otp'))
    await run(
      'conditional-otp.mjs',
      ...(process.argv.includes('--trusted-proxy') ? ['--trusted-proxy'] : []),
    );
  else if (process.argv.includes('--delete-account')) await run('delete-account.mjs');
  else if (process.argv.includes('--locale')) await run('locale.mjs');
  else if (process.argv.includes('--terms')) await run('terms.mjs');
  else if (process.argv.includes('--execute-actions')) await run('execute-actions.mjs');
  else if (process.argv.includes('--management')) await run('management.mjs');
  else {
    await run('management.mjs');
    await run('parity.mjs', '--client-types', '--management-permissions', '--passkeys');
    await run('transfer.mjs');
    await run('browser.mjs');
    await run('sharing.mjs');
    await run('uma-adapter.mjs');
    await run('refresh-rotation.mjs');
    await run('par.mjs');
    await run('request-object.mjs');
    await run('authorization-response.mjs');
    await run('implicit.mjs');
    await run('client-assertion.mjs');
    await run('dpop.mjs');
    await run('lightweight.mjs');
    await run('pairwise.mjs');
    await run('profile.mjs');
    await run('saml.mjs');
    await run('saml-backchannel.mjs');
    await run('saml-incoming.mjs');
    await run('saml-frontchannel.mjs', '--incoming');
    await run('saml-broker.mjs');
    await run('email.mjs');
    await run('broker-review.mjs');
    await run('broker.mjs');
    await run('broker.mjs', '--templates', '--access', '--notes');
    await run('broker.mjs', '--external', '--templates', '--access', '--notes');
  }
} finally {
  stop();
  const force = setTimeout(() => terminate('SIGKILL'), 15000).unref();
  try {
    await stopped;
  } finally {
    clearTimeout(force);
    await lists?.close();
    await cluster?.close();
  }
}
