import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

export async function hashContract({ admin, id, policy, reset, grant, list }) {
  const info = await admin.serverInfo.find();
  const metadata = info.passwordPolicies.filter((p) => p.id.startsWith('hash'));
  assert.deepEqual(metadata.map((p) => [p.id, p.configType, p.defaultValue]).sort(), [
    ['hashAlgorithm', 'String', 'argon2'],
    ['hashIterations', 'int', '-1'],
  ]);
  const providers = info.providers['password-hashing'];
  assert.equal(providers.internal, true);
  const entries = [
    ['argon2', 5, 300],
    ['pbkdf2-sha256', 600000, 100],
    ['pbkdf2-sha512', 210000, 200],
    ['pbkdf2', 1300000, -100],
  ];
  for (const [name, , order] of entries) assert.equal(providers.providers[name].order, order);
  const current = async () => (await list()).find((c) => c.type === 'password');
  const read = (record) => JSON.parse(record.credentialData);
  const data = async () => read(await current());
  const first = await current();
  await admin.users.updateCredentialLabel({ id, credentialId: first.id }, 'Migration test');
  const fresh = 'føø-雪-🔑-' + randomUUID();
  await policy('hashAlgorithm(pbkdf2-sha256) and passwordHistory(3)');
  await reset(fresh);
  const source = await current();
  assert.equal(read(source).algorithm, 'pbkdf2-sha256');
  assert.equal(read(source).hashIterations, 600000);
  assert.equal((await grant(fresh)).status, 200);
  const history = async () => (await list()).filter((c) => c.type === 'password-history');
  const prior = await history();
  await policy('hashAlgorithm(pbkdf2-sha512) and hashIterations(220000) and passwordHistory(3)');
  assert.equal((await grant(randomUUID())).status, 400);
  assert.deepEqual(await current(), source);
  assert.equal((await grant(fresh)).status, 200);
  const upgraded = await current();
  assert.equal(upgraded.id, source.id);
  assert.equal(upgraded.createdDate, source.createdDate);
  assert.equal(upgraded.userLabel, source.userLabel);
  assert.equal(read(upgraded).algorithm, 'pbkdf2-sha512');
  assert.equal(read(upgraded).hashIterations, 220000);
  assert.deepEqual(await history(), prior);
  await reset(randomUUID());
  assert.ok((await history()).some((c) => read(c).algorithm === 'pbkdf2-sha512'));
  await policy('passwordHistory(3) and hashAlgorithm(argon2)');
  await assert.rejects(reset(fresh), (e) => e.response?.status === 400);
  const next = randomUUID();
  await reset(next);
  for (const [algorithm, iterations] of entries) {
    await policy('hashAlgorithm(' + algorithm + ') and hashIterations(-1)');
    assert.equal((await grant(next)).status, 200);
    const meta = await data();
    assert.equal(meta.algorithm, algorithm);
    assert.equal(meta.hashIterations, iterations);
    if (algorithm === 'argon2')
      assert.deepEqual(meta.additionalParameters, {
        hashLength: ['32'],
        memory: ['7168'],
        type: ['id'],
        version: ['1.3'],
        parallelism: ['1'],
      });
    else assert.deepEqual(meta.additionalParameters, {});
  }
  await policy('hashIterations(6) and hashAlgorithm(argon2)');
  assert.equal((await grant(next)).status, 200);
  assert.equal((await data()).hashIterations, 6);
  assert.equal((await current()).id, first.id);
  assert.ok((await list()).every((c) => !c.secretData && !c.value));
}
