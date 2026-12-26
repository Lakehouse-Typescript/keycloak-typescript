import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { fixture } from './fixture.mjs';
import { uploadForm } from './encryption-contract.mjs';
const invalid = (e) => e.response?.status === 400;
async function setup(t, options = {}) {
  const local = await fixture(t, options);
  const { admin } = local;
  const ref = { ...(await admin.clients.create({ clientId: 'documents' })), attr: 'jwt.credential' };
  const config = {
    format: 'JKS',
    keySize: '2048',
    validity: '2',
    keyAlias: 'Application',
    realmAlias: 'Issuer',
    keyPassword: randomUUID(),
    storePassword: randomUUID(),
  };
  const formats = (await admin.serverInfo.find()).cryptoInfo.supportedKeystoreTypes;
  return { ...local, ref, config, formats, api: admin.clients };
}
test('Server capabilities reflect installed archive tools and PKCS12 remains independent', async (t) => {
  const { api, ref, formats, config } = await setup(t, {
    javaKeyStores: { keytool: join(tmpdir(), randomUUID()) },
  });
  assert.deepEqual(formats, ['PKCS12']);
  for (const format of ['JKS', 'BCFKS']) {
    await assert.rejects(
      api.generateAndDownloadKey(ref, { ...config, format }),
      (e) => e.response?.status === 503,
    );
    assert.deepEqual(await api.getKeyInfo(ref), {});
  }
  const data = await api.generateAndDownloadKey(ref, {
    ...config,
    format: 'PKCS12',
    realmCertificate: false,
  });
  assert.ok(data.byteLength);
  const installed = await api.getKeyInfo(ref);
  assert.ok(installed.certificate && !installed.privateKey);
  for (const change of [
    { keySize: '1024' },
    { keySize: '2e03' },
    { keySize: '2048px' },
    { validity: '1.2' },
    { validity: '101' },
  ])
    await assert.rejects(
      api.generateAndDownloadKey(ref, { ...config, ...change, format: 'PKCS12' }),
      invalid,
    );
  assert.deepEqual(await api.getKeyInfo(ref), installed);
});
test('JKS upload by alias, trusted entries and rejected replacements preserve public state', async (t) => {
  const { api, ref, config, formats, admin } = await setup(t);
  if (!formats.includes('JKS')) return t.skip('Requires JDK keytool');
  assert.deepEqual(formats, ['PKCS12', 'JKS']);
  await admin.realms.update(
    { realm: 'master' },
    { adminEventsEnabled: true, adminEventsDetailsEnabled: true },
  );
  const bytes = await api.generateAndDownloadKey(ref, config);
  const record = await api.getKeyInfo(ref);
  const upload = (bytes, keyAlias, storePassword = config.storePassword) =>
    api.uploadCertificate(ref, uploadForm('JKS', bytes, { keyAlias, storePassword }));
  const trusted = await api.downloadKey(ref, { ...config, realmCertificate: true });
  const realm = await admin.realms.getKeys({ realm: 'master' });
  assert.equal(
    (await upload(trusted, 'issuer')).certificate,
    realm.keys.find((k) => k.kid === realm.active.RS256).certificate,
  );
  assert.deepEqual(await upload(bytes, 'APPLICATION'), record);
  for (const args of [
    [bytes, 'application', randomUUID()],
    [bytes, 'missing'],
    [bytes.slice(0, 32), 'application'],
    [new Uint8Array(32), 'application'],
  ])
    await assert.rejects(upload(...args), invalid);
  for (const change of [
    { realmAlias: 'application' },
    { keyAlias: '@alias' },
    { storePassword: 'short' },
    { keyPassword: 'short' },
  ])
    await assert.rejects(api.generateAndDownloadKey(ref, { ...config, ...change }), invalid);
  await assert.rejects(
    api.generateAndDownloadKey(ref, { ...config, format: 'BCFKS' }),
    (e) => e.response?.status === 503,
  );
  await assert.rejects(
    api.generateAndDownloadKey(ref, { ...config, format: 'unknown' }),
    (e) => e.response?.status === 406,
  );
  assert.deepEqual(await api.getKeyInfo(ref), record);
  const audit = JSON.stringify(await admin.realms.findAdminEvents({ realm: 'master' }));
  for (const value of [config.keyPassword, config.storePassword, Buffer.from(bytes).toString('base64')])
    assert.ok(!audit.includes(value));
});
test('JKS generation rolls back before download when audit recording fails', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'archive-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'app.db') },
    errors = [];
  const { admin, api, config, ref, formats } = await setup(t, {
    storage,
    onError: (e) => errors.push(e.code),
  });
  if (!formats.includes('JKS')) return t.skip('Requires JDK keytool');
  await admin.realms.update({ realm: 'master' }, { adminEventsEnabled: true });
  const db = new Database(storage.filename);
  t.after(() => db.close());
  db.exec(
    "CREATE TRIGGER fail_audit BEFORE INSERT ON event_log WHEN NEW.admin = 1 BEGIN SELECT RAISE(ABORT,'audit unavailable'); END",
  );
  await assert.rejects(
    api.generateAndDownloadKey(ref, { ...config, realmCertificate: false }),
    (e) => e.response?.status === 500,
  );
  assert.deepEqual(await api.getKeyInfo(ref), {});
  assert.deepEqual(errors, ['SQLITE_CONSTRAINT_TRIGGER']);
});
