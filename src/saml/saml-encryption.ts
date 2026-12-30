import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  privateDecrypt,
  publicEncrypt,
  randomBytes,
  type CipherGCMTypes,
} from 'node:crypto';
import type { Tokens } from '../oidc/tokens.js';
import { encryptionCertificate } from './saml-key-source.js';
import type { Element } from '@xmldom/xmldom';
import { fail } from '../http.js';
import type { Client, Realm } from '../model.js';
import { ordered, status } from '../realm/realm-keys.js';
import { assertion, child, ds, keyInfo, parse, signingCertificate } from './saml-xml.js';

const enc = 'http://www.w3.org/2001/04/xmlenc#',
  enc11 = 'http://www.w3.org/2009/xmlenc11#',
  more = 'http://www.w3.org/2001/04/xmldsig-more#',
  oaep = enc11 + 'rsa-oaep',
  legacy = enc + 'rsa-oaep-mgf1p';
const hashes = new Map([
  [ds + 'sha1', 'sha1'],
  [more + 'sha224', 'sha224'],
  [enc + 'sha256', 'sha256'],
  [more + 'sha384', 'sha384'],
  [enc + 'sha512', 'sha512'],
]);

function algorithms(data: string, transport: string, digest: string, mask: string) {
  const bits = [128, 192, 256].find((n) => data === enc11 + 'aes' + n + '-gcm');
  const hash = hashes.get(digest);
  // Node's OAEP implementation uses the same hash for the digest and MGF1.
  if (
    !bits ||
    !hash ||
    (transport !== oaep && transport !== legacy) ||
    (transport === legacy && hash !== 'sha1') ||
    mask !== enc11 + 'mgf1' + hash
  )
    fail(400, 'Unsupported SAML encryption settings');
  return { bits, cipher: ('aes-' + bits + '-gcm') as CipherGCMTypes, hash, data, transport, digest, mask };
}

export async function prepareEncryption(tokens: Tokens, client: Client) {
  const cert =
    client.attributes['saml.encrypt'] === 'true' ? await encryptionCertificate(tokens, client) : undefined;
  return encryptionSettings(client, cert);
}

export function encryptionSettings(client: Client, recipient?: import('node:crypto').X509Certificate) {
  const a = client.attributes;
  if (a['saml.encrypt'] === undefined || a['saml.encrypt'] === 'false') return;
  if (a['saml.encrypt'] !== 'true') fail(400, 'Invalid SAML encryption setting');
  const cert = recipient ?? signingCertificate(a['saml.encryption.certificate']);
  const transport = a['saml.encryption.keyAlgorithm'] ?? oaep;
  const settings = algorithms(
    a['saml.encryption.algorithm'] ?? enc11 + 'aes256-gcm',
    transport,
    a['saml.encryption.digestMethod'] ?? enc + 'sha256',
    a['saml.encryption.maskGenerationFunction'] ?? enc11 + (transport === legacy ? 'mgf1sha1' : 'mgf1sha256'),
  );
  return { cert, ...settings };
}

function cipherData(bytes: Buffer) {
  return (
    '<xenc:CipherData><xenc:CipherValue>' + bytes.toString('base64') + '</xenc:CipherValue></xenc:CipherData>'
  );
}
export function encryptAssertion(settings: ReturnType<typeof encryptionSettings>, xml: string) {
  if (!settings) return xml;
  const { cert, bits, cipher, hash, data, transport, digest, mask } = settings;
  const key = randomBytes(bits / 8);
  try {
    const wrapped = publicEncrypt({ key: cert.publicKey, oaepHash: hash }, key);
    const iv = randomBytes(12);
    const aes = createCipheriv(cipher, key, iv);
    const encrypted = Buffer.concat([iv, aes.update(xml, 'utf8'), aes.final(), aes.getAuthTag()]);
    const params =
      hash === 'sha1'
        ? ''
        : `<ds:DigestMethod Algorithm="${digest}"/><xenc11:MGF xmlns:xenc11="${enc11}" Algorithm="${mask}"/>`;
    return `<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="${enc}" Type="${enc}Element"><xenc:EncryptionMethod Algorithm="${data}"/><ds:KeyInfo xmlns:ds="${ds}"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="${transport}">${params}</xenc:EncryptionMethod>${cipherData(wrapped)}</xenc:EncryptedKey></ds:KeyInfo>${cipherData(encrypted)}</xenc:EncryptedData></saml:EncryptedAssertion>`;
  } finally {
    key.fill(0);
  }
}

function encryptionKeys(realm: Realm) {
  return ordered(realm.signing).filter(
    (r) => r.key.use === 'enc' && r.key.kty === 'RSA' && status(r) !== 'DISABLED',
  );
}
export function encryptionDescriptors(realm: Realm) {
  const active = encryptionKeys(realm).filter((r) => status(r) === 'ACTIVE' && r.certificate);
  if (!active.length) fail(503, 'SAML encryption certificate unavailable');
  return active
    .map(
      (r) =>
        `<md:KeyDescriptor use="encryption"><ds:KeyInfo>${keyInfo(r.key.kid!, r.certificate!)}</ds:KeyInfo></md:KeyDescriptor>`,
    )
    .join('');
}

function invalid(): never {
  return fail(400, 'Invalid encrypted SAML assertion');
}
function required(root: Element, name: string, namespace = enc) {
  return child(root, namespace, name) ?? invalid();
}
function bytes(root: Element) {
  const value = required(required(root, 'CipherData'), 'CipherValue');
  if (Array.from(value.childNodes).some((n) => n.nodeType !== 3 && n.nodeType !== 4)) invalid();
  const text = value.textContent?.replace(/\s/g, '');
  if (!text || !/^[A-Za-z0-9+/]+={0,2}$/.test(text)) invalid();
  return Buffer.from(text, 'base64');
}
function algorithm(node: Element) {
  return node.getAttribute('Algorithm') || invalid();
}

export function decryptAssertion(realm: Realm, wrapper: Element) {
  const data = required(wrapper, 'EncryptedData');
  const key = required(required(data, 'KeyInfo', ds), 'EncryptedKey');
  const method = required(key, 'EncryptionMethod');
  const digest = child(method, ds, 'DigestMethod'),
    mask = child(method, enc11, 'MGF');
  if (
    data.getAttribute('Type') !== enc + 'Element' ||
    child(method, enc, 'OAEPparams') ||
    wrapper.getElementsByTagNameNS(enc, 'EncryptedData').length !== 1 ||
    wrapper.getElementsByTagNameNS(enc, 'EncryptedKey').length !== 1 ||
    (mask && algorithm(method) !== oaep)
  )
    invalid();
  const { bits, cipher, hash } = algorithms(
    algorithm(required(data, 'EncryptionMethod')),
    algorithm(method),
    digest ? algorithm(digest) : ds + 'sha1',
    mask ? algorithm(mask) : enc11 + 'mgf1sha1',
  );
  const wrapped = bytes(key),
    payload = bytes(data);
  if (payload.length <= 28) invalid();
  // Keycloak omits the key ID. Include passive encryption keys while a rotation is in flight.
  for (const record of encryptionKeys(realm)) {
    let secret: Buffer | undefined;
    try {
      secret = privateDecrypt(
        { key: createPrivateKey({ key: record.key, format: 'jwk' }), oaepHash: hash },
        wrapped,
      );
      if (secret.length !== bits / 8) continue;
      const aes = createDecipheriv(cipher, secret, payload.subarray(0, 12), { authTagLength: 16 });
      aes.setAuthTag(payload.subarray(-16));
      const plain = Buffer.concat([aes.update(payload.subarray(12, -16)), aes.final()]);
      const xml = new TextDecoder('utf-8', { fatal: true }).decode(plain);
      const item = parse(xml);
      if (
        item.namespaceURI === assertion &&
        item.localName === 'Assertion' &&
        !item.getElementsByTagNameNS(assertion, 'Assertion').length &&
        !item.getElementsByTagNameNS(assertion, 'EncryptedAssertion').length
      )
        return { xml, item };
    } catch {
      // All key and content failures use the same protocol error.
    } finally {
      secret?.fill(0);
    }
  }
  return invalid();
}
