import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { isAbsolute, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { decodeJwt } from 'jose';
import { fixture } from '../test/fixture.mjs';
import { workload } from '../test/kubernetes-contract.mjs';
import { certificates, tlsRequest } from '../test/mtls-fixture.mjs';

const assets = process.env.KUBEBUILDER_ASSETS;
if (!assets || !isAbsolute(assets))
  throw Error('Set KUBEBUILDER_ASSETS to the absolute envtest bin directory');
const certs = await certificates();
const { folder: cwd } = certs;
const file = (name) => join(cwd, name);
const env = { PATH: process.env.PATH, HOME: cwd, GOMAXPROCS: '2', LANG: 'C.UTF-8' };
const run = promisify(execFile);
const children = [];
let app;

async function port() {
  const listener = createServer().listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const value = listener.address().port;
  listener.close();
  await once(listener, 'close');
  return value;
}
function start(name, args) {
  const child = spawn(join(assets, name), args, { cwd, env, stdio: ['ignore', 'ignore', 'pipe'] });
  let tail = '';
  child.stderr.on('data', (data) => {
    tail = (tail + data).slice(-1500);
  });
  child.on('error', (error) => {
    tail = error.message;
  });
  children.push({
    child,
    check() {
      if (!child.pid || child.exitCode !== null || child.signalCode)
        throw Error(name + ' stopped during startup. ' + tail);
    },
  });
}
async function stop({ child }) {
  if (!child.pid || child.exitCode !== null || child.signalCode) return;
  const done = once(child, 'exit');
  child.kill();
  const force = setTimeout(() => child.kill('SIGKILL'), 8000);
  try {
    await done;
  } finally {
    clearTimeout(force);
  }
}
const interrupt = () => {
  for (const { child } of children) child.kill();
};
process.once('SIGTERM', interrupt);
process.once('SIGINT', interrupt);
try {
  const ssl = (...args) => run('openssl', args, { cwd, env });
  await ssl('genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', 'sa.key');
  await ssl('pkey', '-in', 'sa.key', '-pubout', '-out', 'sa.pub');
  await ssl(
    'req',
    '-new',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:P-256',
    '-nodes',
    '-keyout',
    'admin.key',
    '-out',
    'admin.csr',
    '-subj',
    '/O=system:masters/CN=fixture-owner',
  );
  await ssl(
    'x509',
    '-req',
    '-in',
    'admin.csr',
    '-CA',
    'ca.pem',
    '-CAkey',
    'ca.key',
    '-CAcreateserial',
    '-out',
    'admin.pem',
    '-days',
    '1',
    '-extfile',
    'client.ext',
  );
  const [apiPort, storePort, peerPort] = await Promise.all([port(), port(), port()]);
  const origin = 'https://127.0.0.1:' + apiPort;
  const store = 'https://127.0.0.1:' + storePort;
  const peer = 'http://127.0.0.1:' + peerPort;
  start('etcd', [
    '--data-dir=' + file('etcd'),
    '--listen-client-urls=' + store,
    '--advertise-client-urls=' + store,
    '--listen-peer-urls=' + peer,
    '--initial-advertise-peer-urls=' + peer,
    '--initial-cluster=default=' + peer,
    '--cert-file=' + file('server.pem'),
    '--key-file=' + file('server.key'),
    '--trusted-ca-file=' + file('ca.pem'),
    '--client-cert-auth=true',
    '--log-level=error',
  ]);
  start('kube-apiserver', [
    '--etcd-servers=' + store,
    '--etcd-cafile=' + file('ca.pem'),
    '--etcd-certfile=' + file('client.pem'),
    '--etcd-keyfile=' + file('client.key'),
    '--client-ca-file=' + file('ca.pem'),
    '--tls-cert-file=' + file('server.pem'),
    '--tls-private-key-file=' + file('server.key'),
    '--service-account-issuer=' + origin,
    '--service-account-signing-key-file=' + file('sa.key'),
    '--service-account-key-file=' + file('sa.pub'),
    '--api-audiences=' + origin,
    '--authorization-mode=RBAC',
    '--anonymous-auth=false',
    '--secure-port=' + apiPort,
    '--bind-address=127.0.0.1',
    '--advertise-address=127.0.0.1',
    '--service-cluster-ip-range=10.0.0.0/24',
  ]);
  async function kubectl(...args) {
    const result = await run(
      join(assets, 'kubectl'),
      [
        '--kubeconfig=/dev/null',
        '--server=' + origin,
        '--cache-dir=' + file('cache'),
        '--certificate-authority=' + file('ca.pem'),
        '--client-certificate=' + file('admin.pem'),
        '--client-key=' + file('admin.key'),
        '--request-timeout=3s',
        ...args,
      ],
      { cwd, env, timeout: 10000 },
    );
    return result.stdout.trim();
  }
  const deadline = Date.now() + 60000;
  for (;;) {
    for (const child of children) child.check();
    try {
      await kubectl('get', '--raw=/readyz');
      break;
    } catch (error) {
      if (Date.now() > deadline) throw error;
      await sleep(200);
    }
  }
  for (const path of ['/.well-known/openid-configuration', '/openid/v1/jwks']) {
    assert.equal((await tlsRequest(certs.ca, origin + path)).status, 401);
  }
  await kubectl('create', 'namespace', 'team');
  for (const name of ['reader', 'worker']) await kubectl('-n', 'team', 'create', 'serviceaccount', name);
  const token = (name, aud) =>
    kubectl('-n', 'team', 'create', 'token', name, '--audience=' + aud, '--duration=10m');
  const tokenFile = file('token');
  const project = async () => writeFile(tokenFile, await token('reader', origin), { mode: 0o600 });
  await project();
  app = await fixture(null, {
    kubernetesClusters: [{ issuer: origin, caFile: file('ca.pem'), tokenFile, realms: ['workloads'] }],
  });
  const f = await workload(
    app.admin,
    { issuer: origin, origin, pinned: async () => ({}), sign: ({ aud }) => token('worker', aud) },
    undefined,
    'workloads',
  );
  await f.register();
  const verify = async () => {
    const result = await f.issue();
    assert.equal(result.status, 200, result.error_description);
    assert.equal(decodeJwt(result.access_token).azp, 'worker');
  };
  await verify();
  await project();
  await app.admin.cache.clearKeysCache();
  await app.admin.identityProviders.update(
    { alias: 'cluster' },
    { ...f.kube, config: { issuerDiscoveryUrl: origin } },
  );
  await verify();
  console.log(
    'Kubernetes TokenRequest, private discovery, reader rotation and workload authentication passed.',
  );
} finally {
  try {
    await app?.server.close();
  } finally {
    for (const child of children.reverse()) await stop(child);
    await certs.cleanup();
    process.off('SIGTERM', interrupt);
    process.off('SIGINT', interrupt);
  }
}
