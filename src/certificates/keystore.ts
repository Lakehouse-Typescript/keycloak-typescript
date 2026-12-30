import { spawn } from 'node:child_process';
import { once } from 'node:events';
import type { Writable } from 'node:stream';
import { X509Certificate, randomBytes } from 'node:crypto';
import { BmpString, ObjectIdentifier, OctetString } from 'asn1js';
import {
  type ContentEncryptionAlgorithm,
  Attribute,
  AuthenticatedSafe,
  CertBag,
  Certificate,
  ContentInfo,
  EncryptedData,
  PBES2Params,
  PBKDF2Params,
  PFX,
  PKCS8ShroudedKeyBag,
  PrivateKeyInfo,
  SafeBag,
  SafeContents,
} from 'pkijs';
import { fail } from '../http.js';

const friendlyName = '1.2.840.113549.1.9.20',
  localKeyId = '1.2.840.113549.1.9.21';
const bytes = (text: string) => new TextEncoder().encode(text).buffer;
const iterations = 100_000;
interface Entry {
  alias: string;
  certificate: string;
}
function attributes(alias: string, id?: Uint8Array) {
  const name = new Attribute({ type: friendlyName, values: [new BmpString({ value: alias })] });
  // Java recognizes a certificate without a key as a trusted entry via its trustedKeyUsage attribute.
  const usage = id
    ? new Attribute({ type: localKeyId, values: [new OctetString({ valueHex: id })] })
    : new Attribute({
        type: '2.16.840.1.113894.746875.1.1',
        values: [new ObjectIdentifier({ value: '2.5.29.37.0' })],
      });
  return [name, usage];
}
function certBag(entry: Entry, id?: Uint8Array) {
  return new SafeBag({
    bagId: '1.2.840.113549.1.12.10.1.3',
    bagAttributes: attributes(entry.alias, id),
    bagValue: new CertBag({ parsedValue: Certificate.fromBER(Buffer.from(entry.certificate, 'base64')) }),
  });
}
export async function encodeStore(
  storePassword: string,
  client: Entry,
  realm?: Entry,
  key?: { der: Buffer; password: string },
) {
  const password = bytes(storePassword);
  const protection = {
    password,
    contentEncryptionAlgorithm: { name: 'AES-CBC', length: 256 } as ContentEncryptionAlgorithm,
    hmacHashAlgorithm: 'SHA-256',
    iterationCount: iterations,
  };
  const id = key ? randomBytes(20) : undefined;
  const safeContents: { privacyMode: number; value: SafeContents }[] = [];
  if (key) {
    const bag = new PKCS8ShroudedKeyBag({ parsedValue: PrivateKeyInfo.fromBER(new Uint8Array(key.der)) });
    await bag.makeInternalValues({ ...protection, password: bytes(key.password) });
    safeContents.push({
      privacyMode: 0,
      value: new SafeContents({
        safeBags: [
          new SafeBag({
            bagId: '1.2.840.113549.1.12.10.1.2',
            bagValue: bag,
            bagAttributes: attributes(client.alias, id),
          }),
        ],
      }),
    });
  }
  const certs = [certBag(client, id)];
  if (realm) certs.push(certBag(realm));
  safeContents.push({ privacyMode: 1, value: new SafeContents({ safeBags: certs }) });
  const authenticatedSafe = new AuthenticatedSafe({ parsedValue: { safeContents } });
  await authenticatedSafe.makeInternalValues({ safeContents: key ? [{}, protection] : [protection] });
  const pfx = new PFX({ parsedValue: { integrityMode: 0, authenticatedSafe } });
  await pfx.makeInternalValues({
    password,
    iterations,
    pbkdf2HashAlgorithm: 'SHA-256',
    hmacHashAlgorithm: 'SHA-256',
  });
  return Buffer.from(pfx.toSchema().toBER());
}
function checkIterations(count: number) {
  if (!Number.isSafeInteger(count) || count < 1 || count > 2_000_000) throw Error();
}
// Bouncy Castle exports may use RC2 for certificate bags. OpenSSL checks the
// store MAC and emits certificates only. Password and store travel on separate pipes.
async function readLegacyStore(data: Buffer, alias: string, password: string) {
  if (/[\r\n]/.test(password + alias)) throw Error();
  const child = spawn('openssl', ['pkcs12', '-legacy', '-nokeys', '-passin', 'fd:3'], {
    stdio: ['pipe', 'pipe', 'ignore', 'pipe'],
    timeout: 10000,
    windowsHide: true,
  });
  const done = once(child, 'close');
  const pass = child.stdio[3] as Writable;
  pass.on('error', () => child.kill());
  child.stdin!.on('error', () => child.kill());
  let output = '';
  child.stdout!.setEncoding('utf8').on('data', (chunk) => {
    output += chunk;
    if (output.length > 1024 * 1024) child.kill();
  });
  pass.end(password + '\n');
  child.stdin!.end(data);
  const [code] = await done;
  if (code !== 0) throw Error();
  for (const entry of output.split(/^Bag Attributes\s*$/m).slice(1)) {
    const name = entry.match(/^\s*friendlyName: ([^\r\n]+)$/m)?.[1];
    const pem = entry.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)?.[0];
    if (pem && name?.trim().toLowerCase() === alias.toLowerCase())
      return new X509Certificate(pem).raw.toString('base64');
  }
  throw Error();
}
export async function readCertificate(data: Buffer, alias: string, storePassword: string) {
  try {
    const password = bytes(storePassword);
    const pfx = PFX.fromBER(new Uint8Array(data));
    if (pfx.authSafe.contentType !== ContentInfo.DATA || !pfx.macData) throw Error();
    checkIterations(pfx.macData.iterations ?? 1);
    if (!(pfx.authSafe.content instanceof OctetString)) throw Error();
    const entries = AuthenticatedSafe.fromBER(pfx.authSafe.content.getValue()).safeContents;
    if (entries.length > 8) throw Error();
    for (const item of entries) {
      if (item.contentType !== ContentInfo.ENCRYPTED_DATA) continue;
      const algorithm = EncryptedData.fromBER(item.content.toBER()).encryptedContentInfo
        .contentEncryptionAlgorithm;
      if (algorithm.algorithmId.startsWith('1.2.840.113549.1.12.1.'))
        return await readLegacyStore(data, alias, storePassword);
    }
    await pfx.parseInternalValues({ password, checkIntegrity: true });
    const safe = pfx.parsedValue!.authenticatedSafe!;
    if (safe.safeContents.length > 8) throw Error();
    const params = safe.safeContents.map((item) => {
      if (item.contentType === ContentInfo.DATA) return {};
      if (item.contentType !== ContentInfo.ENCRYPTED_DATA) throw Error();
      const encrypted = EncryptedData.fromBER(item.content.toBER());
      const algorithm = encrypted.encryptedContentInfo.contentEncryptionAlgorithm;
      const pbe = new PBES2Params({ schema: algorithm.algorithmParams });
      const kdf = new PBKDF2Params({ schema: pbe.keyDerivationFunc.algorithmParams });
      checkIterations(kdf.iterationCount);
      return { password };
    });
    await safe.parseInternalValues({ safeContents: params });
    for (const { value } of safe.parsedValue.safeContents as { value: SafeContents }[]) {
      for (const bag of value.safeBags) {
        if (!(bag.bagValue instanceof CertBag) || !(bag.bagValue.parsedValue instanceof Certificate))
          continue;
        const name = bag.bagAttributes?.find((a) => a.type === friendlyName)?.values[0];
        if (name instanceof BmpString && name.valueBlock.value.toLowerCase() === alias.toLowerCase())
          return Buffer.from(bag.bagValue.parsedValue.toSchema().toBER()).toString('base64');
      }
    }
  } catch {
    return fail(400, 'Unable to read the PKCS12 keystore');
  }
  return fail(400, 'Certificate alias not found');
}
