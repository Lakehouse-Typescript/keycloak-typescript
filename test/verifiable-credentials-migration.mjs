import { join } from 'node:path';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { migrateRealms } from '../dist/index.js';
import { read, write, storage } from './realm-files-contract.mjs';

export async function credentialMigration(root, java) {
  const realm = 'card-transfer',
    userId = randomUUID(),
    clientId = randomUUID();
  const name = 'oid4vc_natural_person_jwt';
  const grant = {
    credentialScopeName: name,
    credentialConfigurationId: name,
    revision: randomUUID(),
    createdDate: Date.now() - 36000,
    updatedDate: Date.now() - 12000,
    userAttributes: { firstName: ['Original'], team: ['blue', 'green'] },
  };
  const issued = {
    id: randomUUID(),
    userId,
    clientId,
    credentialType: name,
    revision: grant.revision,
    issuedAt: Date.now() - 1000,
    expiresAt: Date.now() + 3600000,
  };
  const file = join(root, 'source.json');
  await write(file, {
    realm,
    enabled: true,
    verifiableCredentialsEnabled: true,
    clients: [{ id: clientId, clientId: 'wallet', enabled: true, publicClient: true }],
    users: [
      {
        id: userId,
        username: 'alice',
        enabled: true,
        firstName: 'New',
        verifiableCredentials: [grant],
        issuedVerifiableCredentials: [issued],
      },
    ],
  });
  const check = async (file) => {
    const data = await read(file);
    assert.equal(data.verifiableCredentialsEnabled, true);
    const alice = data.users.find((u) => u.username === 'alice');
    assert.equal(alice.firstName, 'New');
    assert.deepEqual(alice.verifiableCredentials, [grant]);
    assert.equal(alice.issuedVerifiableCredentials.length, 1);
    const [card] = alice.issuedVerifiableCredentials;
    assert.ok(card.id);
    assert.deepEqual(card, {
      ...issued,
      id: card.id,
      clientId: data.clients.find((c) => c.clientId === 'wallet').id,
    });
  };
  const transfer = async (name, source) => {
    const settings = { ...storage(join(root, name + '.sqlite')), features: ['oid4vc-vci'] };
    await migrateRealms(settings, { action: 'import', options: { file: source } });
    const target = join(root, name + '.json');
    await migrateRealms(settings, { action: 'export', options: { realm, file: target } });
    await check(target);
    return target;
  };
  const first = await transfer('first', file);
  await java('import', '--file=' + first);
  const result = join(root, 'java.json');
  await java('export', '--realm=' + realm, '--file=' + result);
  await check(result);
  await transfer('last', result);
  console.log(
    'TypeScript and Java transferred grants, revision history, issued records and wallet references',
  );
}
