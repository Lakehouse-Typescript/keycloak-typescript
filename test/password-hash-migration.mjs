import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { migrateRealms } from '../dist/index.js';
import { fixture, post } from './fixture.mjs';
import { read, write, storage } from './realm-files-contract.mjs';

export async function passwordMigration(root, java, verifySignIn) {
  const realm = 'passwords',
    client_id = 'reports',
    client_secret = randomUUID();
  const source = storage(join(root, 'first.sqlite'));
  const input = join(root, 'passwords.json'),
    result = join(root, 'from-java.json');
  const { admin, server, baseUrl } = await fixture(null, source);
  const algorithms = ['pbkdf2-sha256', 'pbkdf2-sha512', 'pbkdf2', 'argon2'];
  const accounts = algorithms.map((algorithm, i) => ({
    algorithm,
    username: 'user' + i,
    password: 'Grüße-漢字-🔑-' + randomUUID(),
  }));
  try {
    await admin.realms.create({ realm, enabled: true });
    admin.setConfig({ realmName: realm });
    await admin.clients.create({
      clientId: client_id,
      secret: client_secret,
      directAccessGrantsEnabled: true,
    });
    for (const { algorithm, username, password } of accounts) {
      await admin.realms.update({ realm }, { passwordPolicy: 'hashAlgorithm(' + algorithm + ')' });
      await admin.users.create({
        username,
        firstName: 'Test',
        lastName: 'User',
        email: username + '@example.org',
        enabled: true,
        credentials: [{ type: 'password', value: password, temporary: false }],
      });
    }
    await admin.realms.update(
      { realm },
      { passwordPolicy: 'hashAlgorithm(pbkdf2-sha512) and hashIterations(230000)' },
    );
  } finally {
    await server.close();
  }
  await migrateRealms(source, { action: 'export', options: { realm, file: input } });
  const fromTS = await read(input);
  const record = (rep, username) =>
    rep.users.find((u) => u.username === username).credentials.find((c) => c.type === 'password');
  const meta = (rep, username) => JSON.parse(record(rep, username).credentialData);
  for (const { algorithm, username } of accounts) assert.equal(meta(fromTS, username).algorithm, algorithm);
  const signin = async (base) => {
    for (const { username, password } of accounts) {
      const response = await post(base + '/realms/' + realm + '/protocol/openid-connect/token', {
        client_id,
        client_secret,
        grant_type: 'password',
        username,
        password,
      });
      assert.equal(response.status, 200, 'Password verification for ' + username);
    }
  };
  await java('import', '--file=' + input);
  await verifySignIn(new URL(baseUrl + '/realms/' + realm), () => signin(baseUrl));
  await java('export', '--realm=' + realm, '--file=' + result);
  const fromJava = await read(result);
  for (const { username } of accounts) {
    const data = meta(fromJava, username);
    assert.equal(data.algorithm, 'pbkdf2-sha512');
    assert.equal(data.hashIterations, 230000);
    assert.equal(record(fromJava, username).createdDate, record(fromTS, username).createdDate);
  }
  fromJava.passwordPolicy = 'hashAlgorithm(argon2)';
  await write(result, fromJava);
  const target = storage(join(root, 'restored.sqlite'));
  await migrateRealms(target, { action: 'import', options: { file: result } });
  const restored = await fixture(null, target);
  try {
    await signin(restored.baseUrl);
  } finally {
    await restored.server.close();
  }
  await migrateRealms(target, { action: 'export', options: { realm, file: result } });
  const final = await read(result);
  for (const { username } of accounts) assert.equal(meta(final, username).algorithm, 'argon2');
}
