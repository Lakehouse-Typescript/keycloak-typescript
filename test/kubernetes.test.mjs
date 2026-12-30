import { KubernetesMetadata } from '../dist/integrations/kubernetes-metadata.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:https';
import { readFile, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createKeycloakServer } from '../dist/index.js';
import { fixture, masterAdmin } from './fixture.mjs';
import {
  privateCluster,
  workload,
  privateContract,
  discoveryPath,
  keysPath,
} from './kubernetes-contract.mjs';

const rejected = (e) => e.response?.status === 400;
async function clusterFor(t) {
  const cluster = await privateCluster();
  t.after(() => cluster.close());
  return cluster;
}
async function mirror(t, cluster) {
  const received = [];
  const server = createServer(cluster.certs.server, (req, res) => {
    received.push({ path: req.url, authorized: !!req.headers.authorization });
    res.writeHead(200, { 'Content-Type': 'application/jwk-set+json' }).end(cluster.publicSet());
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    server.close();
    server.closeAllConnections();
    await once(server, 'close');
  });
  return { url: 'https://127.0.0.1:' + server.address().port + '/public/keys', received };
}
test('Private Kubernetes discovery and signing keys follow rotated projections and the key cache', async (t) => {
  const cluster = await clusterFor(t);
  const { admin } = await fixture(t, { kubernetesClusters: [cluster.options] });
  await privateContract(admin, cluster);
});
test('An alternate API hostname authenticates eager discovery and explicit key reload through a rotating callback', async (t) => {
  const cluster = await clusterFor(t);
  const issuer = 'https://kubernetes.default.svc.cluster.local';
  cluster.mode.reportedIssuer = issuer;
  cluster.mode.keysUrl = issuer + keysPath;
  await cluster.project({ iss: issuer });
  let reads = 0;
  const { admin } = await fixture(t, {
    kubernetesClusters: [
      {
        issuer,
        apiServer: cluster.origin + '/',
        ca: cluster.certs.ca,
        realms: ['team'],
        tokenProvider: async (signal) => {
          assert.ok(signal instanceof AbortSignal);
          reads++;
          return cluster.token();
        },
      },
    ],
  });
  const f = await workload(admin, cluster, { issuerDiscoveryUrl: cluster.origin + discoveryPath }, 'team');
  await f.register();
  const issue = async () => f.call(await cluster.sign({ iss: issuer, aud: f.issuer, sub: f.subject }));
  const saved = await admin.identityProviders.findOne({ alias: 'cluster' });
  assert.equal(saved.config.issuer, issuer);
  assert.equal(saved.config.jwksUrl, issuer + keysPath);
  assert.equal(reads, 1);
  assert.equal((await issue()).status, 200);
  assert.equal((await issue()).status, 200);
  assert.equal(reads, 2);
  await cluster.rotate();
  await cluster.project({ iss: issuer });
  assert.equal(await admin.identityProviders.reloadKeys({ alias: 'cluster' }), true);
  assert.equal(reads, 3);
  assert.equal((await issue()).status, 200);
  assert.deepEqual(
    cluster.calls.map((c) => c.path),
    [discoveryPath, keysPath, keysPath],
  );
});
test('A separately trusted signing-key mirror receives anonymous HTTPS only', async (t) => {
  const cluster = await clusterFor(t);
  const { url, received } = await mirror(t, cluster);
  cluster.mode.keysUrl = url;
  const { admin } = await fixture(t, {
    kubernetesClusters: [{ ...cluster.options, jwksUrl: url, jwksCaFile: cluster.caFile }],
  });
  const f = await workload(admin, cluster);
  await f.register();
  assert.equal((await f.issue()).status, 200);
  assert.deepEqual(cluster.calls, [{ path: discoveryPath, authenticated: true, authorizationPresent: true }]);
  assert.deepEqual(received, [{ path: '/public/keys', authorized: false }]);
  await cluster.rotate();
  assert.equal((await f.issue()).status, 200);
  assert.equal(received.length, 2);
  assert.ok(received.every((r) => !r.authorized));
});
test('Metadata destinations, realm selection and issuer must agree with the server binding', async (t) => {
  const cluster = await clusterFor(t);
  const { url, received } = await mirror(t, cluster);
  const { admin } = await fixture(t, { kubernetesClusters: [{ ...cluster.options, realms: ['team'] }] });
  const other = await workload(admin, cluster, { issuer: cluster.issuer }, 'other');
  await assert.rejects(other.register(), rejected);
  await assert.rejects(
    admin.identityProviders.create({ ...other.provider, config: { issuerDiscoveryUrl: cluster.origin } }),
    rejected,
  );
  assert.equal(cluster.calls.length, 0);
  const f = await workload(admin, cluster, { issuerDiscoveryUrl: cluster.origin }, 'team');
  for (const flags of [
    { reportedIssuer: 'https://other.example.org' },
    { keysUrl: url },
    { keysUrl: cluster.origin + '/different' },
    { unavailable: true },
    { oversize: true },
    { redirect: url },
  ]) {
    Object.assign(cluster.mode, flags);
    await assert.rejects(f.register(), rejected);
    for (const key in flags) delete cluster.mode[key];
  }
  assert.deepEqual(received, []);
  assert.ok(cluster.calls.every((c) => c.path === discoveryPath));
  await f.register();
  assert.equal((await f.issue()).status, 200);
});
test('Invalid, missing or expired projections fail locally and are never exported', async (t) => {
  const cluster = await clusterFor(t);
  const { admin } = await fixture(t, { kubernetesClusters: [cluster.options] });
  const f = await workload(admin, cluster);
  await f.register();
  for (const claims of [
    { iss: 'https://other.example.org' },
    { exp: 1 },
    { nbf: Math.floor(Date.now() / 1000) + 2000 },
  ]) {
    await cluster.project(claims);
    assert.equal((await f.issue()).status, 401);
  }
  await writeFile(cluster.tokenFile, '');
  assert.equal((await f.issue()).status, 401);
  assert.equal(cluster.calls.length, 0);
  await cluster.project();
  assert.equal((await f.issue()).status, 200);
  const text = JSON.stringify(await admin.identityProviders.findOne({ alias: 'cluster' }));
  assert.ok(
    !text.includes(cluster.tokenFile) && !text.includes(cluster.caFile) && !text.includes(cluster.token()),
  );
});
test('The caller cannot select file paths, callback failures stay private and TLS trust remains scoped', async (t) => {
  const cluster = await clusterFor(t);
  const marker = randomUUID();
  const errors = [];
  const { admin } = await fixture(t, {
    kubernetesClusters: [
      {
        issuer: cluster.issuer,
        ca: cluster.certs.ca,
        tokenProvider: () => {
          throw Error(marker);
        },
      },
    ],
    onError: (e) => errors.push(e),
  });
  const f = await workload(admin, cluster, { issuerDiscoveryUrl: cluster.issuer });
  await assert.rejects(f.register(), (e) => rejected(e) && !JSON.stringify(e.responseData).includes(marker));
  const other = await fixture(t, {
    kubernetesClusters: [{ issuer: cluster.issuer, ca: cluster.certs.second, tokenFile: cluster.tokenFile }],
  });
  const g = await workload(other.admin, cluster);
  await g.register();
  assert.equal((await g.issue()).status, 401);
  const plain = await fixture(t);
  const h = await workload(plain.admin, cluster, {
    issuer: cluster.issuer,
    tokenFile: cluster.tokenFile,
    caFile: cluster.caFile,
  });
  await assert.rejects(h.register(), rejected);
  assert.deepEqual(cluster.calls, []);
  assert.deepEqual(errors, []);
});
test('Kubernetes settings reject ambiguous credentials, duplicate issuers, insecure endpoints and invalid realms', async () => {
  const issuer = 'https://cluster.example.org';
  for (const options of [
    [{ issuer }, { issuer }],
    [{ issuer }, { issuer: 'https://second.example.org', apiServer: issuer }],
    [{ issuer: 'http://localhost:3000' }],
    [{ issuer, apiServer: 'http://example.org' }],
    [{ issuer, jwksUrl: 'https://key.example.org/a?query' }],
    [{ issuer, tokenFile: 'relative' }],
    [{ issuer, realms: [] }],
    [{ issuer, tokenFile: '/example/token', tokenProvider: () => '' }],
    [{ issuer, ca: 'ca', caFile: '/example/ca' }],
    [{ issuer, jwksCaFile: '/example/ca' }],
  ]) {
    await assert.rejects(createKeycloakServer({ kubernetesClusters: options }), /Kubernetes|cluster CA/);
  }
});

test('CLI supports individual cluster variables and a server-owned cluster file', async (t) => {
  const cluster = await clusterFor(t);
  const file = join(cluster.certs.folder, 'clusters.json');
  await writeFile(file, JSON.stringify([cluster.options]));
  for (const settings of [
    { KC_KUBERNETES_CLUSTERS_FILE: file },
    {
      KC_KUBERNETES_ISSUER: cluster.issuer,
      KC_KUBERNETES_TOKEN_FILE: cluster.tokenFile,
      KC_KUBERNETES_CA_FILE: cluster.caFile,
    },
  ]) {
    const password = randomUUID();
    const proc = spawn(process.execPath, [fileURLToPath(new URL('../dist/cli.js', import.meta.url))], {
      env: {
        ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('KC_'))),
        KC_HTTP_PORT: '0',
        KC_DB_URL: ':memory:',
        KC_BOOTSTRAP_ADMIN_USERNAME: 'admin',
        KC_BOOTSTRAP_ADMIN_PASSWORD: password,
        ...settings,
      },
    });
    const stopped = once(proc, 'exit');
    try {
      const [message] = await Promise.race([
        once(proc.stdout, 'data', { signal: AbortSignal.timeout(30000) }),
        stopped.then(() => {
          throw Error('CLI stopped before listening');
        }),
      ]);
      const url = message
        .toString()
        .trim()
        .replace(/^Listening on /, '');
      const admin = await masterAdmin(url, 'admin', password);
      const f = await workload(admin, cluster);
      await f.register();
      assert.equal((await f.issue()).status, 200);
      assert.ok(!(await readFile(file, 'utf8')).includes(cluster.token()));
    } finally {
      proc.kill();
      await stopped;
    }
  }
});

test('A burst of issuer and key requests shares the same fetch and recovers after an outage', async (t) => {
  const cluster = await clusterFor(t);
  const source = new KubernetesMetadata(new Set(), [cluster.options]);
  const burst = (fn) => Promise.all(Array.from({ length: 12 }, fn));
  const discover = () => source.discover('team', cluster.issuer, cluster.issuer);
  const keys = () => source.keys('team', cluster.issuer, cluster.issuer + keysPath);
  await burst(discover);
  cluster.mode.unavailable = true;
  const failed = await burst(() =>
    keys().then(
      () => false,
      () => true,
    ),
  );
  assert.ok(failed.every(Boolean));
  cluster.mode.unavailable = false;
  const fresh = await burst(keys);
  assert.ok(fresh.every((v) => v === cluster.publicSet()));
  assert.deepEqual(
    cluster.calls.map((c) => c.path),
    [discoveryPath, keysPath, keysPath],
  );
});
