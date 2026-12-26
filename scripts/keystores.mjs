import assert from 'node:assert/strict';
import { fixture, masterAdmin } from '../test/fixture.mjs';
import { keystoreContract } from '../test/keystore-contract.mjs';
import { uploadForm } from '../test/encryption-contract.mjs';
const {
  REFERENCE_URL: url,
  REFERENCE_USER: user,
  REFERENCE_PASSWORD: password,
  TEST_DB_TYPE: type,
  TEST_DB_URL: db,
  TEST_ADMIN_PASSWORD: bootstrap,
  TEST_BCPROV_JAR: provider,
} = process.env;
if (url && (!['localhost', '127.0.0.1'].includes(new URL(url).hostname) || !user || !password))
  throw Error('Use a disposable loopback reference server');
if (
  (type || db) &&
  (!['postgres', 'mysql'].includes(type) || !db || !new URL(db).pathname.endsWith('_test') || !bootstrap)
)
  throw Error('Use a dedicated SQL test database and administrator');
const local = await fixture(null, {
  ...(provider ? { javaKeyStores: { bouncyCastleProvider: provider } } : {}),
  ...(type
    ? { storage: { type, url: db }, bootstrapAdmin: { username: 'local-check', password: bootstrap } }
    : {}),
});
try {
  const reference = url ? await masterAdmin(url, user, password) : undefined;
  const java = reference ? await keystoreContract(reference, provider) : undefined;
  const archives = await keystoreContract(local.admin, provider, java);
  if (reference) {
    reference.setConfig({ realmName: 'master' });
    const { id } = await reference.clients.create({ clientId: 'archive-import-' + crypto.randomUUID() });
    try {
      for (const [format, archive] of archives) {
        const form = uploadForm(format, archive.store, {
          keyAlias: archive.alias,
          storePassword: archive.password,
        });
        const info = await reference.clients.uploadCertificate({ id, attr: 'jwt.credential' }, form);
        assert.equal(info.certificate, archive.certificate);
        assert.ok(!info.privateKey);
        console.log(format + ' exchanged between Java and TypeScript in both directions.');
      }
    } finally {
      await reference.clients.del({ id });
    }
  }
} finally {
  await local.server.close();
}
