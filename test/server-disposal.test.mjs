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
    await server[Symbol.asyncDispose]();
  }
  await assert.rejects(fetch(url), TypeError);
});
