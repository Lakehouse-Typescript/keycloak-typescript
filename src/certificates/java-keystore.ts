import { constants } from 'node:fs';
import { execFile } from 'node:child_process';
import { randomBytes, X509Certificate } from 'node:crypto';
import { access, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, isAbsolute, join } from 'node:path';
import { promisify } from 'node:util';
import type { DB } from '../database.js';
import { fail, HttpError } from '../http.js';
import type { encodeStore } from './keystore.js';

type Format = 'JKS' | 'BCFKS';
export interface JavaKeyStores {
  /** Absolute path to the JDK keytool executable. Defaults to keytool on PATH. */
  keytool?: string;
  /** Absolute path to a trusted bcprov JAR for BCFKS archives. */
  bouncyCastleProvider?: string;
}
const tools = new WeakMap<object, JavaKeyStores>();
export async function configureKeyStores(db: DB, settings: JavaKeyStores) {
  if (settings.keytool && !isAbsolute(settings.keytool)) throw Error('Use an absolute keytool path');
  const jar = settings.bouncyCastleProvider;
  if (jar && (!isAbsolute(jar) || jar.includes(delimiter) || !jar.toLowerCase().endsWith('.jar')))
    throw Error('Use one absolute bcprov JAR path');
  const cmd = process.platform === 'win32' ? 'keytool.exe' : 'keytool';
  const candidates = settings.keytool
    ? [settings.keytool]
    : (process.env.PATH ?? '')
        .split(delimiter)
        .filter(isAbsolute)
        .map((dir) => join(dir, cmd));
  const executable = async (path: string) =>
    access(path, constants.X_OK).then(
      () => true,
      () => false,
    );
  for (const keytool of candidates) {
    if (!(await executable(keytool))) continue;
    const provider =
      jar &&
      (await access(jar, constants.R_OK).then(
        () => true,
        () => false,
      ));
    tools.set(db.client.config, { keytool, ...(provider ? { bouncyCastleProvider: jar } : {}) });
    return;
  }
}
export function archiveFormats(db: DB) {
  const tool = tools.get(db.client.config);
  return ['PKCS12', ...(tool ? ['JKS'] : []), ...(tool?.bouncyCastleProvider ? ['BCFKS'] : [])];
}

const execute = promisify(execFile);
type Run = (args: string[], extra?: Record<string, string>) => Promise<Buffer>;
let active = 0;
async function convert<T>(
  db: DB,
  format: Format,
  password: string,
  operation: (dir: string, run: Run) => Promise<T>,
) {
  const { keytool, bouncyCastleProvider: jar } = tools.get(db.client.config) ?? {};
  if (!keytool) fail(503, 'JDK keytool unavailable');
  const provider: string[] = [];
  if (format === 'BCFKS') {
    if (!jar) fail(503, 'Configure a Bouncy Castle provider for BCFKS');
    await access(jar).catch(() => fail(503, 'Bouncy Castle provider unavailable'));
    provider.push(
      '-providerclass',
      'org.bouncycastle.jce.provider.BouncyCastleProvider',
      '-providerpath',
      jar,
    );
  }
  if (active >= 4) fail(503, 'Keystore service busy');
  active++;
  let dir: string | undefined;
  try {
    dir = await mkdtemp(join(tmpdir(), 'kc-store-'));
    const run: Run = async (args, extra = {}) => {
      try {
        // Only password-protected stores and public certificates enter the private working directory.
        const { stdout } = await execute(
          keytool,
          ['-J-Xmx96m', '-J-XX:ActiveProcessorCount=2', ...args, ...provider],
          {
            cwd: dir,
            env: {
              PATH: process.env.PATH,
              SystemRoot: process.env.SystemRoot,
              LANG: 'C.UTF-8',
              STORE_PASS: password,
              ...extra,
            },
            encoding: 'buffer',
            timeout: 15000,
            killSignal: 'SIGKILL',
            maxBuffer: 512 * 1024,
            windowsHide: true,
          },
        );
        return stdout;
      } catch (e) {
        const { code, killed } = e as NodeJS.ErrnoException & { killed?: boolean };
        if (code === 'ENOENT' || code === 'EACCES' || killed) fail(503, 'JDK keytool unavailable');
        return fail(400, 'Unable to process the ' + format + ' keystore');
      }
    };
    return await operation(dir, run);
  } catch (e) {
    if (e instanceof HttpError) throw e;
    return fail(503, 'Keystore processing unavailable');
  } finally {
    active--;
    if (dir) await rm(dir, { recursive: true, force: true });
  }
}

function aliasName(alias: string) {
  if (/^[-@]|[\r\n\0]/.test(alias)) fail(400, 'Invalid keystore alias');
  return alias;
}

export async function readJavaCertificate(
  db: DB,
  format: Format,
  data: Buffer,
  alias: string,
  password: string,
) {
  if (
    !data.length ||
    data.length > 262144 ||
    (format === 'JKS' && (data.length < 12 || data.readUInt32BE() !== 0xfeedfeed))
  )
    fail(400, 'Invalid ' + format + ' keystore');
  return convert(db, format, password, async (dir, run) => {
    await writeFile(join(dir, 'input.store'), data, { mode: 0o600 });
    const bytes = await run([
      '-exportcert',
      '-keystore',
      'input.store',
      '-storetype',
      format,
      '-alias',
      aliasName(alias),
      '-storepass:env',
      'STORE_PASS',
    ]);
    try {
      return new X509Certificate(bytes).raw.toString('base64');
    } catch {
      return fail(400, 'Certificate alias not found');
    }
  });
}

export async function encodeJavaStore(
  db: DB,
  format: Format,
  ...[password, client, realm, key]: Parameters<typeof encodeStore>
) {
  if (password.length < 6 || (key && key.password.length < 6))
    fail(400, 'Keytool requires passwords of at least six characters');
  return convert(db, format, password, async (dir, run) => {
    const destination = ['-keystore', 'result.store', '-storetype', format, '-storepass:env', 'STORE_PASS'];
    async function add(entry: typeof client) {
      await writeFile(join(dir, 'public.der'), Buffer.from(entry.certificate, 'base64'), { mode: 0o600 });
      await run([
        '-importcert',
        '-noprompt',
        '-alias',
        aliasName(entry.alias),
        '-file',
        'public.der',
        ...destination,
      ]);
    }
    if (key) {
      const { encodeStore } = await import('./keystore.js');
      const transfer = randomBytes(32).toString('hex');
      const wrapped = await encodeStore(
        transfer,
        { alias: 'generated', certificate: client.certificate },
        undefined,
        { der: key.der, password: transfer },
      );
      await writeFile(join(dir, 'transfer.p12'), wrapped, { mode: 0o600 });
      await run(
        [
          '-importkeystore',
          '-noprompt',
          '-srckeystore',
          'transfer.p12',
          '-srcstoretype',
          'PKCS12',
          '-srcalias',
          'generated',
          '-srcstorepass:env',
          'TRANSFER_PASS',
          '-srckeypass:env',
          'TRANSFER_PASS',
          '-destkeystore',
          'result.store',
          '-deststoretype',
          format,
          '-destalias',
          aliasName(client.alias),
          '-deststorepass:env',
          'STORE_PASS',
          '-destkeypass:env',
          'KEY_PASS',
        ],
        { TRANSFER_PASS: transfer, KEY_PASS: key.password },
      );
    } else await add(client);
    if (realm) await add(realm);
    return readFile(join(dir, 'result.store'));
  });
}
