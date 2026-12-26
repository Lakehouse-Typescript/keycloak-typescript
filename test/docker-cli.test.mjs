import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { masterAdmin } from './fixture.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';

test('CLI registry feature, disabled override and mapper defaults are independent', async () => {
  for (const [features, disabled, automatic, enabled] of [
    ['', '', true, false],
    ['docker', '', false, true],
    ['docker:v1', '', true, true],
    ['client-types,docker', 'docker:v1', true, false],
  ]) {
    const password = randomUUID();
    const child = spawn(process.execPath, [fileURLToPath(new URL('../dist/cli.js', import.meta.url))], {
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        KC_HTTP_PORT: '0',
        KC_DB_URL: ':memory:',
        KC_FEATURES: features,
        KC_FEATURES_DISABLED: disabled,
        KC_DOCKER_DEFAULT_ALLOW_ALL: String(automatic),
        KC_BOOTSTRAP_ADMIN_USERNAME: 'admin',
        KC_BOOTSTRAP_ADMIN_PASSWORD: password,
      },
    });
    const stopped = once(child, 'exit');
    try {
      const [message] = await Promise.race([
        once(child.stdout, 'data', { signal: AbortSignal.timeout(30000) }),
        stopped.then(() => {
          throw Error('CLI exited before listening');
        }),
      ]);
      const url = message
        .toString()
        .trim()
        .replace(/^Listening on /, '');
      const admin = await masterAdmin(url, 'admin', password);
      const info = await admin.serverInfo.find();
      assert.equal(info.features.find((f) => f.name === 'DOCKER').enabled, enabled);
      if (!enabled) continue;
      const app = await admin.clients.create({ clientId: 'registry', protocol: 'docker-v2' });
      assert.equal((await admin.clients.findOne(app)).protocolMappers.length, automatic ? 1 : 0);
      const explicit = await admin.clients.create({
        clientId: 'explicit',
        protocol: 'docker-v2',
        protocolMappers: [],
      });
      assert.deepEqual((await admin.clients.findOne(explicit)).protocolMappers, []);
    } finally {
      child.kill();
      await stopped;
    }
  }
});
