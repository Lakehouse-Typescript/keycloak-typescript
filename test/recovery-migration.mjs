import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { migrateRealms } from '../dist/index.js';
import { fixture } from './fixture.mjs';
import { submit } from './forms.mjs';
import { setup, loginFor, enroll, kind } from './recovery-fixture.mjs';

export async function recoveryMigration(storage, move) {
  const options = { storage };
  const app = await setup(null, options);
  let original;
  try {
    original = await enroll(await app.login());
    assert.equal((await submit(await app.login(), { recoveryCodeInput: original[0] })).status, 302);
  } finally {
    await app.server.close();
  }
  const realm = 'teams';
  const file = storage.filename + '.json';
  await migrateRealms(options, { action: 'export', options: { realm, file } });
  const data = JSON.parse(await readFile(file, 'utf8'));
  const saved = data.users.find((u) => u.id === app.id).credentials.find((c) => c.type === kind);
  const hashes = JSON.parse(saved.secretData).codes;
  assert.equal(hashes.length, 11);
  assert.deepEqual(
    hashes.map((h) => h.number),
    Array.from({ length: 11 }, (_, i) => i + 2),
  );
  const transferred = await move({
    file,
    options,
    realm,
    codes: original,
    password: app.password,
    issuer: new URL(app.baseUrl + '/realms/' + realm),
  });
  await migrateRealms(options, { action: 'import', options: { file: transferred.file } });
  const { server, baseUrl, admin } = await fixture(null, { storage, bootstrapAdmin: app.bootstrapAdmin });
  try {
    admin.setConfig({ realmName: realm });
    const records = await admin.users.getCredentials({ id: app.id });
    const record = records.find((c) => c.type === kind);
    assert.equal(record.secretData, undefined);
    assert.ok(hashes.every((h) => !JSON.stringify(records).includes(h.encodedHashedValue)));
    assert.equal(JSON.parse(record.credentialData).remainingCodes, 11);
    const challenge = await loginFor(baseUrl, app.password)();
    assert.match(await challenge.clone().text(), /Recovery code #2/);
    const result = await submit(challenge, { recoveryCodeInput: transferred.codes[1] });
    assert.equal(result.status, 302);
    assert.ok(new URL(result.headers.get('location')).searchParams.has('code'));
  } finally {
    await server.close();
  }
}
