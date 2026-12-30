import {
  constants,
  KeyObject,
  createPrivateKey,
  createPublicKey,
  createSign,
  createVerify,
  type BinaryLike,
  type KeyLike,
} from 'node:crypto';
import type { SignedXml } from 'xml-crypto';
import { fail } from '../http.js';

function method(hash: 'sha256' | 'sha512', pss = false) {
  return {
    hash,
    pss,
    uri: pss
      ? 'http://www.w3.org/2007/05/xmldsig-more#' + hash + '-rsa-MGF1'
      : 'http://www.w3.org/2001/04/xmldsig-more#rsa-' + hash,
    digest: 'http://www.w3.org/2001/04/xmlenc#' + hash,
  };
}
const methods = {
  RSA_SHA256: method('sha256'),
  RSA_SHA512: method('sha512'),
  RSA_SHA256_MGF1: method('sha256', true),
  RSA_SHA512_MGF1: method('sha512', true),
};
export function signatureMethod(name = 'RSA_SHA256') {
  if (!Object.hasOwn(methods, name)) fail(400, 'Unsupported SAML signature algorithm');
  return methods[name as keyof typeof methods];
}
export function signatureByUri(uri?: string) {
  return Object.values(methods).find((m) => m.uri === uri);
}

type Method = ReturnType<typeof method>;
const pssOptions = {
  padding: constants.RSA_PKCS1_PSS_PADDING,
  saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
};
export function signData(m: Method, input: BinaryLike, key: KeyLike) {
  const signer = createSign(m.hash);
  signer.update(typeof input === 'string' || ArrayBuffer.isView(input) ? input : new Uint8Array(input));
  return signer.sign(
    m.pss ? { key: key instanceof KeyObject ? key : createPrivateKey(key), ...pssOptions } : key,
    'base64',
  );
}
export function verifyData(m: Method, input: string, key: KeyLike, value: string) {
  const verifier = createVerify(m.hash);
  verifier.update(input);
  return verifier.verify(
    m.pss ? { key: key instanceof KeyObject ? key : createPublicKey(key), ...pssOptions } : key,
    value,
    'base64',
  );
}

// Use the same native PSS parameters for XML SignedInfo and Redirect query signatures.
export function registerPss(xml: SignedXml) {
  for (const m of [methods.RSA_SHA256_MGF1, methods.RSA_SHA512_MGF1]) {
    xml.SignatureAlgorithms[m.uri] = class {
      getAlgorithmName() {
        return m.uri;
      }
      getSignature(input: BinaryLike, key: KeyLike) {
        return signData(m, input, key);
      }
      verifySignature(input: string, key: KeyLike, value: string) {
        return verifyData(m, input, key, value);
      }
    };
  }
}
