import assert from 'node:assert/strict';
import test from 'node:test';
import { createKeycloakServer } from 'keycloak-protocol';

test('disposing an embedded server releases its listener', async () => {
  const server = await createKeycloakServer({
    port: 0,
    bootstrapAdmin: { username: 'admin', password: crypto.randomUUID() },
  });
  const url = await server.listen();
  try {
    assert.ok((await fetch(url + '/realms/master/.well-known/openid-configuration')).ok);
  } finally {
    const shutdown = server.close();
    assert.equal(server[Symbol.asyncDispose](), shutdown);
    await shutdown;
    assert.equal(server.close(), shutdown);
  }
  await assert.rejects(fetch(url), TypeError);
});
