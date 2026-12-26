import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';

export const storageType = 'org.keycloak.storage.UserStorageProvider';
export const mapperType = 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper';
export async function directoryFixture(tls, folder) {
  const jar = process.env.LDAP_TEST_JAR;
  if (!jar) throw Error('Set LDAP_TEST_JAR to the UnboundID LDAP SDK jar');
  const reader = randomUUID(),
    password = randomUUID();
  const env = { PATH: process.env.PATH, TEST_READER: reader, TEST_USER: password };
  if (tls) {
    env.TEST_TLS = tls;
    env.TEST_KEYSTORE = join(folder, 'directory.p12');
    await promisify(execFile)(
      'openssl',
      [
        'pkcs12',
        '-export',
        '-inkey',
        'server.key',
        '-in',
        'server.pem',
        '-out',
        env.TEST_KEYSTORE,
        '-passout',
        'env:TEST_READER',
      ],
      { cwd: folder, env },
    );
  }
  const child = spawn(
    'java',
    ['-cp', jar, fileURLToPath(new URL('./fixtures/DirectoryFixture.java', import.meta.url))],
    {
      env,
      stdio: ['pipe', 'pipe', 'inherit'],
    },
  );
  const exit = once(child, 'exit');
  try {
    const [port] = await Promise.race([
      once(child.stdout, 'data', { signal: AbortSignal.timeout(20000) }),
      exit.then(() => {
        throw Error('Local directory exited');
      }),
    ]);
    const url = (tls === 'ldaps' ? 'ldaps' : 'ldap') + '://127.0.0.1:' + Number(port);
    const settings = {
      connectionUrl: url,
      bindDn: 'cn=reader,dc=example,dc=org',
      bindCredential: reader,
      authType: 'simple',
      usersDn: 'ou=people,dc=example,dc=org',
      usernameLDAPAttribute: 'uid',
      rdnLDAPAttribute: 'uid',
      uuidLDAPAttribute: 'entryUUID',
      userObjectClasses: 'inetOrgPerson',
      vendor: 'other',
      editMode: 'READ_ONLY',
      importEnabled: 'true',
      enabled: 'true',
      priority: '0',
      pagination: 'true',
      batchSizeForSync: '1',
      searchScope: '2',
      fullSyncPeriod: '-1',
      changedSyncPeriod: '-1',
      cachePolicy: 'NO_CACHE',
      connectionPooling: 'false',
      startTls: String(tls === 'starttls'),
      syncRegistrations: 'false',
    };
    const config = Object.fromEntries(Object.entries(settings).map(([k, v]) => [k, [v]]));
    return {
      url,
      settings,
      password,
      provider: { providerType: storageType, providerId: 'ldap', name: 'Directory', config },
      close: async () => {
        child.stdin.end();
        await exit;
      },
    };
  } catch (e) {
    child.kill();
    throw e;
  }
}
