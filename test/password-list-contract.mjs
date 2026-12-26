import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

export const words = [
  'Demo-Ünicode',
  'synthetic-example-passphrase',
  ...Array.from({ length: 48 }, (_, i) => 'X'.repeat(i + 1)),
];
// Keycloak 26.8.4 DenylistPasswordPolicyProviderFactory.buildBloomFile with the lines above and fpp 0.0001.
export const bloom = Buffer.from(
  'AQ0AAAAPnQYL86G4p5BrcI/J5lyRFgToM4QLxKmPz943iThhBmYv+MmFCMYb2eXbWoWjgraqs7u+aE0AF4OrBAytfM7p0QKiQ5TJjC/nqJgb6rmXCIidAK/WLH6piRyTOauyKCbvrMxJ9o+woZzxr+0+vlOqpuqLJo6ta2op',
  'base64',
);
export async function passwordLists() {
  const directory = await mkdtemp(join(tmpdir(), 'realm-lists-'));
  await writeFile(join(directory, 'sample.txt'), words.join('\n'));
  await writeFile(join(directory, 'sample.bloom'), bloom);
  return { directory, close: () => rm(directory, { recursive: true, force: true }) };
}
export async function listContract(admin, realm, id, files) {
  const providers = (await admin.serverInfo.find()).passwordPolicies.filter((p) =>
    ['regexPattern', 'passwordBlacklist'].includes(p.id),
  );
  assert.deepEqual(providers.map((p) => [p.id, p.configType, p.defaultValue, p.multipleSupported]).sort(), [
    ['passwordBlacklist', 'String', '', false],
    ['regexPattern', 'String', '', true],
  ]);
  const set = (passwordPolicy) => admin.realms.update({ realm }, { passwordPolicy });
  const reset = (value) =>
    admin.users.resetPassword({ id, credential: { type: 'password', temporary: false, value } });
  const reject = (value) => assert.rejects(reset(value), (e) => e.response?.status === 400);
  await set('regexPattern(start.*) and regexPattern(.*finish)');
  assert.equal((await admin.realms.findOne({ realm })).passwordPolicy, 'regexPattern(.*finish)');
  await reject('start-only');
  await reset('only-finish');
  await set('regexPattern((Red|Blue)-[0-9]{4}) and length(8)');
  await reject('Red-1234-extra');
  await reset('Blue-5678');
  if (files) {
    for (const file of ['sample.txt', 'sample.bloom']) {
      await set('passwordBlacklist(' + file + ')');
      await reject('DEMO-ÜNICODE');
      await reject(words[1]);
      await reset('Permitted synthetic value');
    }
  }
}
