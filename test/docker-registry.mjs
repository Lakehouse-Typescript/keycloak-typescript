import { request } from 'node:https';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:net';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { stringify } from 'yaml';

export async function checkRegistry(binary, issuer, service, trust, issue, tlsFiles) {
  const reservation = createServer().listen(0, '127.0.0.1');
  await once(reservation, 'listening');
  const addr = '127.0.0.1:' + reservation.address().port;
  await new Promise((resolve) => reservation.close(resolve));
  const dir = await mkdtemp(join(tmpdir(), 'registry-check-'));
  const rootcertbundle = join(dir, 'realm.pem'),
    config = join(dir, 'config.yml');
  let child, exit;
  try {
    await writeFile(rootcertbundle, trust);
    let tls;
    if (tlsFiles) {
      tls = { certificate: join(dir, 'localhost.crt'), key: join(dir, 'localhost.key') };
      await writeFile(tls.certificate, tlsFiles.cert);
      await writeFile(tls.key, tlsFiles.key, { mode: 0o600 });
    }
    await writeFile(
      config,
      stringify({
        version: 0.1,
        log: { level: 'error' },
        storage: { filesystem: { rootdirectory: join(dir, 'data') } },
        http: { addr, secret: randomUUID(), tls },
        auth: { token: { realm: issuer + '/protocol/docker-v2/auth', service, issuer, rootcertbundle } },
      }),
    );
    child = spawn(binary, ['serve', config], {
      env: { PATH: process.env.PATH, HOME: dir },
      cwd: dir,
      stdio: ['ignore', 'ignore', 'inherit'],
    });
    exit = new Promise((resolve) => {
      child.once('exit', resolve);
      child.once('error', resolve);
    });
    const call = (path, token, method = 'GET') => {
      const options = {
        method,
        headers: token ? { authorization: 'Bearer ' + token } : {},
        signal: AbortSignal.timeout(3000),
      };
      if (!tlsFiles) return fetch('http://' + addr + '/v2/' + path, { ...options, redirect: 'manual' });
      return new Promise((resolve, reject) => {
        request('https://' + addr + '/v2/' + path, { ...options, ca: tlsFiles.cert, agent: false }, (res) => {
          const chunks = [];
          res.on('data', (chunk) => chunks.push(chunk));
          res.on('error', reject);
          res.on('end', () =>
            resolve(new Response(Buffer.concat(chunks), { status: res.statusCode, headers: res.headers })),
          );
        })
          .on('error', reject)
          .end();
      });
    };
    let challenge;
    for (let i = 0; i < 100 && !challenge; i++) {
      if (child.exitCode !== null || !child.pid) throw Error('Registry startup failed');
      try {
        challenge = await call('_catalog');
      } catch (e) {
        if ((e.cause?.code ?? e.code) !== 'ECONNREFUSED') throw e;
        await delay(50);
      }
    }
    assert.equal(challenge?.status, 401);
    assert.ok(
      challenge.headers.get('www-authenticate').includes('realm="' + issuer + '/protocol/docker-v2/auth"'),
    );
    const catalog = await call('_catalog', await issue('registry:catalog:*'));
    assert.equal(catalog.status, 200);
    assert.deepEqual(await catalog.json(), { repositories: [] });
    const path = 'tools/api/blobs/uploads/';
    assert.equal((await call(path, await issue('repository:tools/api:pull'), 'POST')).status, 401);
    assert.equal((await call(path, await issue('repository:tools/api:pull,push'), 'POST')).status, 202);
    console.log('Distribution accepted the realm certificate and enforced repository actions.');
  } finally {
    if (child?.pid && child.exitCode === null) {
      child.kill('SIGKILL');
      await exit;
    }
    await rm(dir, { recursive: true, force: true });
  }
}
