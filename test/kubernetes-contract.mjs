import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:https';
import { mkdir, writeFile, rename } from 'node:fs/promises';
import { join } from 'node:path';
import { SignJWT, generateKeyPair, exportJWK, decodeJwt } from 'jose';
import { certificates } from './mtls-fixture.mjs';
import { setup } from './federated-client-contract.mjs';

export const discoveryPath = '/.well-known/openid-configuration',
  keysPath = '/openid/v1/jwks';
export async function privateCluster() {
  const certs = await certificates();
  const calls = [];
  let pair, jwk, reader;
  const mode = {};
  async function rotate() {
    pair = await generateKeyPair('RS256');
    jwk = { ...(await exportJWK(pair.publicKey)), alg: 'RS256', kid: randomUUID(), use: 'sig' };
  }
  const server = createServer(certs.server, (req, res) => {
    const authenticated = req.headers.authorization === 'Bearer ' + reader;
    calls.push({ path: req.url, authenticated, authorizationPresent: !!req.headers.authorization });
    if (!authenticated) return res.writeHead(401).end();
    if (mode.redirect) return res.writeHead(302, { location: mode.redirect }).end();
    if (mode.oversize) return res.writeHead(200).end(' '.repeat(270000));
    if (mode.unavailable) return res.writeHead(503).end();
    if (req.url === discoveryPath)
      return res.writeHead(200, { 'Content-Type': 'application/json' }).end(
        JSON.stringify({
          issuer: mode.reportedIssuer ?? issuer,
          jwks_uri: mode.keysUrl ?? issuer + keysPath,
        }),
      );
    if (req.url === keysPath)
      return res
        .writeHead(200, { 'Content-Type': 'application/jwk-set+json' })
        .end(JSON.stringify({ keys: [jwk] }));
    res.writeHead(404).end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'https://127.0.0.1:' + server.address().port;
  const issuer = origin;
  const mount = join(certs.folder, 'projected');
  const tokenFile = join(mount, 'token'),
    caFile = join(certs.folder, 'ca.pem');
  const sign = (claims) =>
    new SignJWT({
      iss: issuer,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 600,
      jti: randomUUID(),
      ...claims,
    })
      .setProtectedHeader({ kid: jwk.kid, alg: 'RS256' })
      .sign(pair.privateKey);
  async function project(extra = {}) {
    reader = await sign({ aud: issuer, sub: 'system:serviceaccount:identity:metadata', ...extra });
    await writeFile(tokenFile + '.new', reader + '\n', { mode: 0o600 });
    await rename(tokenFile + '.new', tokenFile);
  }
  const close = async () => {
    server.close();
    server.closeAllConnections();
    await once(server, 'close');
    await certs.cleanup();
  };
  try {
    await mkdir(mount);
    await rotate();
    await project();
    return {
      issuer,
      origin,
      caFile,
      tokenFile,
      mount,
      certs,
      calls,
      mode,
      rotate,
      project,
      sign,
      close,
      options: { issuer, tokenFile, caFile },
      pinned: async () => ({}),
      token: () => reader,
      publicSet: () => JSON.stringify({ keys: [jwk] }),
    };
  } catch (e) {
    await close();
    throw e;
  }
}

export async function workload(admin, cluster, config = { issuer: cluster.issuer }, realm) {
  const f = await setup(admin, cluster, realm);
  const provider = { ...f.kube, config };
  const issue = async () => f.call(await cluster.sign({ sub: f.subject, aud: f.issuer }));
  const register = async () => {
    await admin.identityProviders.create(provider);
    await admin.clients.create(f.client('worker', 'cluster', f.subject));
  };
  return { ...f, provider, issue, register };
}

export async function privateContract(admin, cluster) {
  const f = await workload(admin, cluster);
  try {
    await f.register();
    const first = await f.issue();
    assert.equal(first.status, 200, first.error_description);
    assert.equal(decodeJwt(first.access_token).azp, 'worker');
    assert.ok(cluster.calls.some((c) => c.path === discoveryPath && c.authenticated));
    assert.ok(cluster.calls.some((c) => c.path === keysPath && c.authenticated));
    const count = cluster.calls.length;
    assert.equal((await f.issue()).status, 200);
    assert.equal(cluster.calls.length, count);
    await cluster.rotate();
    await cluster.project();
    await admin.cache.clearKeysCache();
    const next = await f.issue();
    assert.equal(next.status, 200, next.error_description);
    assert.ok(cluster.calls.slice(count).some((c) => c.path === keysPath && c.authenticated));
    assert.ok(cluster.calls.every((c) => c.authenticated));
    const snapshot = JSON.stringify(
      await admin.realms.export({ realm: f.realm, exportClients: true, exportGroupsAndRoles: false }),
    );
    assert.ok(!snapshot.includes(cluster.token()) && !snapshot.includes(cluster.tokenFile));
    console.log(
      'Private Kubernetes discovery, JWKS, cached verification and projected token rotation passed.',
    );
  } finally {
    await admin.realms.del({ realm: f.realm });
  }
}
