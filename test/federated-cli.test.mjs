import assert from 'node:assert/strict';
import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { masterAdmin } from './fixture.mjs';
import { authority, federatedContract } from './federated-client-contract.mjs';

test('CLI defaults and independent feature switches for federated clients', async () => {
  const keys = await authority();
  try {
    for (const disabled of ['', 'client-auth-federated:v1', 'kubernetes-service-accounts']) {
      const password = randomUUID();
      const server = spawn(process.execPath, [fileURLToPath(new URL('../dist/cli.js', import.meta.url))], {
        env: {
          ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('KC_'))),
          KC_HTTP_PORT: '0',
          KC_DB_URL: ':memory:',
          KC_FEATURES_DISABLED: disabled,
          KC_IDENTITY_PROVIDER_ORIGINS: keys.origin,
          KC_BOOTSTRAP_ADMIN_USERNAME: 'admin',
          KC_BOOTSTRAP_ADMIN_PASSWORD: password,
        },
      });
      const stopped = once(server, 'exit');
      try {
        const [message] = await Promise.race([
          once(server.stdout, 'data', { signal: AbortSignal.timeout(30000) }),
          stopped.then(() => {
            throw Error('CLI exited before listening');
          }),
        ]);
        const url = message
          .toString()
          .trim()
          .replace(/^Listening on /, '');
        const admin = await masterAdmin(url, 'admin', password);
        const { features } = await admin.serverInfo.find();
        assert.equal(
          features.find((f) => f.name === 'CLIENT_AUTH_FEDERATED').enabled,
          !disabled.startsWith('client-auth-federated'),
        );
        assert.equal(
          features.find((f) => f.name === 'KUBERNETES_SERVICE_ACCOUNTS').enabled,
          disabled !== 'kubernetes-service-accounts',
        );
        if (!disabled) await federatedContract(admin, keys);
      } finally {
        server.kill();
        await stopped;
      }
    }
  } finally {
    await keys.close();
  }
});
