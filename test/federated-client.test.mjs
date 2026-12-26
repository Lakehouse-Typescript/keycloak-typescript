import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { fixture, post } from './fixture.mjs';
import { setup, authority, concurrentFederated, federatedContract } from './federated-client-contract.mjs';

async function local(t, options = {}) {
  const keys = await authority();
  t.after(() => keys.close());
  const { admin } = await fixture(t, { identityProviderOrigins: [keys.origin], ...options });
  return { ...(await setup(admin, keys)), keys };
}
const status = (code) => (e) => e.response?.status === code;
test('Federated client and Kubernetes workflows match Java Keycloak', async (t) => {
  const keys = await authority();
  t.after(() => keys.close());
  const { admin } = await fixture(t, { identityProviderOrigins: [keys.origin] });
  await federatedContract(admin, keys);
});
test('SQLite shares one assertion receipt across instances and restart', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kc-fed-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await concurrentFederated({ type: 'sqlite', filename: join(dir, 'auth.sqlite') });
});
test('Federated mappings are exact, unique, move with client updates and disappear on deletion', async (t) => {
  const { admin, oidc, client, sign, call } = await local(t);
  await admin.identityProviders.create(oidc);
  const c = client('build-local', 'build', 'build-42');
  const id = await admin.clients.create(c);
  await assert.rejects(admin.clients.create({ ...c, clientId: 'second' }), status(409));
  const second = await admin.clients.create(client('second', 'build', 'BUILD-42'));
  assert.equal(decodeJwt((await call(await sign({ sub: 'BUILD-42' }))).access_token).azp, 'second');
  await assert.rejects(admin.clients.update(second, { attributes: c.attributes }), status(409));
  assert.equal((await call(await sign({ sub: 'BUILD-42' }))).status, 200);
  await admin.clients.update(id, { attributes: { ...c.attributes, 'jwt.credential.sub': 'next' } });
  assert.equal((await call(await sign())).status, 401);
  assert.equal((await call(await sign({ sub: 'next' }))).status, 200);
  await admin.clients.del(id);
  await admin.clients.create(client('replacement', 'build', 'next'));
  assert.equal(decodeJwt((await call(await sign({ sub: 'next' }))).access_token).azp, 'replacement');
});
test('An external assertion is bound to an enabled issuer, client and verification key', async (t) => {
  const { admin, oidc, client, sign, call, keys, base } = await local(t);
  const c = client('worker', 'build', 'build-42');
  const id = await admin.clients.create(c);
  const assertion = await sign();
  assert.equal((await call(assertion)).status, 401);
  await admin.identityProviders.create(oidc);
  await assert.rejects(admin.identityProviders.create({ ...oidc, alias: 'duplicate' }), status(400));
  await admin.identityProviders.update({ alias: 'build' }, { ...oidc, enabled: false });
  assert.equal((await call(assertion)).status, 401);
  await admin.identityProviders.update({ alias: 'build' }, oidc);
  await admin.clients.update(id, { enabled: false });
  assert.equal((await call(assertion)).status, 401);
  await admin.clients.update(id, { enabled: true });
  assert.equal((await call(assertion)).status, 200);
  await keys.rotate();
  const newToken = await sign();
  assert.equal((await call(newToken)).status, 401);
  await admin.identityProviders.update(
    { alias: 'build' },
    { ...oidc, config: { ...oidc.config, ...(await keys.pinned()) } },
  );
  assert.equal((await call(newToken)).status, 200);
  const metadata = await admin.clients.getClientSecret(id);
  assert.equal(metadata.type, 'secret');
  assert.ok(metadata.value);
  // The admin console reads this metadata for every confidential client.
  assert.equal(
    (
      await post(base + 'token', {
        client_id: 'worker',
        client_secret: metadata.value,
        grant_type: 'client_credentials',
      })
    ).status,
    401,
  );
  const secret = randomUUID();
  await admin.clients.update(id, { clientAuthenticatorType: 'client-secret', secret });
  assert.equal((await call(await sign())).status, 401);
  const form = { client_id: 'worker', client_secret: secret, grant_type: 'client_credentials' };
  assert.equal((await post(base + 'token', form)).status, 200);
  await admin.clients.update(id, { clientAuthenticatorType: 'federated-jwt', attributes: c.attributes });
  assert.equal((await post(base + 'token', form)).status, 401);
  assert.equal((await call(await sign())).status, 200);
});
test('Kubernetes checks approved discovery origins, default age, cache and key rotation', async (t) => {
  const { admin, kube, subject, client, keys, sign, call } = await local(t);
  await admin.identityProviders.create(kube);
  await admin.clients.create(client('pod', 'cluster', subject));
  const service = (extra) => sign({ iss: kube.config.issuer, sub: subject, jti: undefined, ...extra });
  const token = await service();
  assert.equal((await call(token)).status, 200);
  assert.equal((await call(token)).status, 200);
  assert.deepEqual(keys.calls, ['/cluster/.well-known/openid-configuration', '/keys']);
  await keys.rotate();
  assert.equal((await call(await service())).status, 200);
  assert.deepEqual(keys.calls, ['/cluster/.well-known/openid-configuration', '/keys', '/keys']);
  assert.equal((await call(token)).status, 401);
  assert.equal((await call(await service({ iat: Math.floor(Date.now() / 1000) - 3700 }))).status, 400);
  const config = { ...kube.config, fedClientAssertionMaxExp: '12', allowedClockSkew: '5' };
  await admin.identityProviders.update({ alias: 'cluster' }, { ...kube, config });
  assert.equal((await call(await service({ iat: Math.floor(Date.now() / 1000) - 30 }))).status, 400);
  assert.equal((await call(await service({ nbf: Math.floor(Date.now() / 1000) + 3 }))).status, 200);
});
test('The origin allowlist applies to eager and lazy Kubernetes discovery', async (t) => {
  const { admin, kube, client, keys, call, sign, subject } = await local(t, { identityProviderOrigins: [] });
  await assert.rejects(
    admin.identityProviders.create({ ...kube, config: { issuerDiscoveryUrl: kube.config.issuer } }),
    status(400),
  );
  await admin.identityProviders.create(kube);
  await admin.clients.create(client('worker', 'cluster', subject));
  assert.equal((await call(await sign({ iss: kube.config.issuer, sub: subject }))).status, 401);
  assert.deepEqual(keys.calls, []);
});
test('Server feature switches govern provider and client registrations independently', async (t) => {
  const { admin, kube, client } = await local(t, {
    oidc: { clientAuthFederated: false, kubernetesServiceAccounts: false },
  });
  const info = await admin.serverInfo.find();
  assert.equal(info.features.find((f) => f.name === 'CLIENT_AUTH_FEDERATED').enabled, false);
  assert.equal(info.features.find((f) => f.name === 'KUBERNETES_SERVICE_ACCOUNTS').enabled, false);
  assert.equal(
    info.identityProviders.some((p) => p.id === 'kubernetes'),
    false,
  );
  await assert.rejects(admin.identityProviders.create(kube), status(400));
  await assert.rejects(admin.clients.create(client('worker', 'cluster', 'subject')), status(400));
});
test('Realm transfer preserves external mapping metadata and issuer isolation', async (t) => {
  const { admin, realm, oidc, client, call, sign, issuer, base } = await local(t);
  await admin.identityProviders.create(oidc);
  await admin.clients.create(client('transfer-worker', 'build', 'build-42'));
  const snapshot = await admin.realms.export({ realm, exportClients: true, exportGroupsAndRoles: false });
  const original = snapshot.clients.find((c) => c.clientId === 'transfer-worker');
  assert.equal(original.secret, undefined);
  assert.equal(original.attributes['jwt.credential.sub'], 'build-42');
  const other = 'destination';
  await admin.realms.create({ realm: other, enabled: true });
  await admin.realms.partialImport({
    realm: other,
    rep: { clients: [original], identityProviders: snapshot.identityProviders },
  });
  const remote = base.replace(realm, other);
  assert.equal((await call(await sign(), {}, 'token', remote)).status, 400);
  assert.equal(
    (await call(await sign({ aud: issuer.replace(realm, other) }), {}, 'token', remote)).status,
    200,
  );
});
