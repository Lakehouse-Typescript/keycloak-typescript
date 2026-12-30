import { registerPss, signData, signatureByUri, signatureMethod, verifyData } from './saml-signatures.js';
import { deflateRawSync } from 'node:zlib';
import { createPrivateKey, X509Certificate } from 'node:crypto';
import { DOMParser, type Element } from '@xmldom/xmldom';
import { activeKey, selectKey } from '../realm/realm-keys.js';
import { SignedXml } from 'xml-crypto';
import { escape } from '../browser/browser-page.js';
import { HttpError, fail } from '../http.js';
import type { Tokens } from '../oidc/tokens.js';

export const protocol = 'urn:oasis:names:tc:SAML:2.0:protocol',
  assertion = 'urn:oasis:names:tc:SAML:2.0:assertion',
  metadata = 'urn:oasis:names:tc:SAML:2.0:metadata',
  ds = 'http://www.w3.org/2000/09/xmldsig#';
export const artifactBinding = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact',
  soapBinding = 'urn:oasis:names:tc:SAML:2.0:bindings:SOAP';
export const postBinding = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
  redirectBinding = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';
export const formats = {
  username: 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
  email: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
  persistent: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
  transient: 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient',
};
const canonical = 'http://www.w3.org/2001/10/xml-exc-c14n#',
  enveloped = ds + 'enveloped-signature';
export function parse(xml: string) {
  if (/<!DOCTYPE|<!ENTITY/i.test(xml) || xml.length > 131072) fail(400, 'Invalid SAML XML');
  try {
    const root = new DOMParser({
      onError() {
        throw Error('Malformed XML');
      },
    }).parseFromString(xml, 'application/xml').documentElement;
    if (root) return root;
  } catch {}
  return fail(400, 'Invalid SAML XML');
}
export function children(root: Element, namespace: string, name: string) {
  return Array.from(root.childNodes).filter(
    (n): n is Element => n.nodeType === 1 && n.namespaceURI === namespace && n.localName === name,
  );
}
export function child(root: Element, namespace: string, name: string) {
  const nodes = children(root, namespace, name);
  if (nodes.length > 1) fail(400, 'Duplicate SAML element');
  return nodes[0];
}
export function signingCertificate(value?: string) {
  if (!value) fail(400, 'Missing service provider certificate');
  try {
    const cert = new X509Certificate(
      value.includes('BEGIN CERTIFICATE') ? value : Buffer.from(value, 'base64'),
    );
    if (
      cert.publicKey.asymmetricKeyType === 'rsa' &&
      (cert.publicKey.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048 &&
      Date.parse(cert.validFrom) <= Date.now() &&
      Date.parse(cert.validTo) > Date.now()
    )
      return cert;
  } catch {}
  return fail(400, 'Invalid service provider certificate');
}
export function redirectUrl(destination: string) {
  const url = new URL(destination);
  for (const name of ['SAMLRequest', 'SAMLResponse', 'SAMLart', 'RelayState', 'SigAlg', 'Signature'])
    if (url.searchParams.has(name)) fail(400, 'Reserved SAML parameter in endpoint URL');
  return url;
}
export function samlRedirect(
  tokens: Tokens,
  destination: string,
  field: 'SAMLRequest' | 'SAMLResponse',
  xml: string,
  relay: string | undefined,
  algorithm: string | undefined,
) {
  const url = redirectUrl(destination);
  // Sign only the binding parameters, in wire order, before appending them to the endpoint.
  const encode = (v: string) =>
    encodeURIComponent(v).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  let query = field + '=' + encode(deflateRawSync(xml).toString('base64'));
  if (relay !== undefined) query += '&RelayState=' + encode(relay);
  if (algorithm) {
    const method = signatureMethod(algorithm);
    query += '&SigAlg=' + encode(method.uri);
    query += '&Signature=' + encode(signData(method, query, realmKey(tokens)));
  }
  return url.href + (url.search ? '&' : url.href.endsWith('?') ? '' : '?') + query;
}
export class SignatureMismatch extends HttpError {
  constructor() {
    super(400, 'Invalid SAML signature');
  }
}
export function verifyRedirect(
  url: string,
  fields: Record<string, string>,
  certificates: X509Certificate[],
  message: 'SAMLRequest' | 'SAMLResponse' = 'SAMLRequest',
) {
  const method = signatureByUri(fields.SigAlg);
  if (!method || !fields.Signature) fail(400, 'Expected a supported RSA signature');
  const query = url.slice(url.indexOf('?') + 1).split('&');
  const names = fields.RelayState === undefined ? [message, 'SigAlg'] : [message, 'RelayState', 'SigAlg'];
  const input = names
    .map((name) => {
      const parts = query.filter((s) => s.startsWith(name + '='));
      if (parts.length !== 1 || new URLSearchParams(parts[0]).get(name) !== fields[name])
        fail(400, 'Invalid signed parameters');
      return parts[0];
    })
    .join('&');
  if (!certificates.some((c) => verifyData(method, input, c.publicKey, fields.Signature!)))
    throw new SignatureMismatch();
}
export function verifyPost(xml: string, root: Element, certificates: X509Certificate[]) {
  const signature = child(root, ds, 'Signature');
  if (!signature || root.getElementsByTagNameNS(ds, 'Signature').length !== 1)
    fail(400, 'Expected a signed SAML request');
  return verifyElement(xml, root, certificates);
}
export function verifyElement(xml: string, root: Element, certificates: X509Certificate[]) {
  const signature = child(root, ds, 'Signature');
  if (!signature || !root.getAttribute('ID')) fail(400, 'Missing SAML signature or ID');
  for (const certificate of certificates)
    try {
      const verifier = new SignedXml({ publicCert: certificate.toString(), getCertFromKeyInfo: () => null });
      registerPss(verifier);
      verifier.loadSignature(signature.toString());
      const method = signatureByUri(verifier.signatureAlgorithm);
      const refs = verifier.getReferences(),
        ref = refs[0];
      if (
        method &&
        verifier.canonicalizationAlgorithm === canonical &&
        refs.length === 1 &&
        ref?.uri === '#' + root.getAttribute('ID') &&
        ref.digestAlgorithm === method.digest &&
        ref.transforms.join(' ') === enveloped + ' ' + canonical &&
        verifier.checkSignature(xml)
      ) {
        // Only consume the authenticated document returned by the signature verifier.
        const signed = verifier.getSignedReferences();
        if (signed.length === 1) return parse(signed[0]!);
      }
    } catch {}
  throw new SignatureMismatch();
}
function realmKey(tokens: Tokens) {
  const current = activeKey(tokens.realm, 'RS256');
  if (!current) fail(503, 'SAML signing key unavailable');
  return createPrivateKey({ key: current.key, format: 'jwk' });
}
export async function realmCertificate(tokens: Tokens): Promise<string> {
  const { certificate } = await selectKey(tokens.db, tokens.realm, 'RS256');
  if (!certificate) fail(503, 'SAML signing certificate unavailable');
  return certificate;
}
export function signingName(tokens: Tokens, certificate: string, mode?: string) {
  if (mode === 'NONE') return undefined;
  if (mode === 'CERT_SUBJECT')
    return new X509Certificate(Buffer.from(certificate, 'base64')).subject.split('\n').reverse().join(', ');
  return activeKey(tokens.realm, 'RS256')!.key.kid;
}
export function keyInfo(kid: string | undefined, certificate: string) {
  return (
    (kid ? '<ds:KeyName>' + escape(kid) + '</ds:KeyName>' : '') +
    '<ds:X509Data><ds:X509Certificate>' +
    certificate +
    '</ds:X509Certificate></ds:X509Data>'
  );
}
export function sign(
  tokens: Tokens,
  xml: string,
  certificate: string,
  algorithm?: string,
  nameMode?: string,
  placement: 'issuer' | 'descriptor' = 'issuer',
) {
  const method = signatureMethod(algorithm);
  const signer = new SignedXml({
    privateKey: realmKey(tokens),
    signatureAlgorithm: method.uri,
    canonicalizationAlgorithm: canonical,
    getKeyInfoContent: () => keyInfo(signingName(tokens, certificate, nameMode), certificate),
  });
  registerPss(signer);
  signer.addReference({ xpath: '/*', transforms: [enveloped, canonical], digestAlgorithm: method.digest });
  signer.computeSignature(xml, {
    prefix: 'ds',
    location:
      placement === 'descriptor'
        ? { reference: '/*', action: 'prepend' }
        : { reference: "/*/*[local-name()='Issuer']", action: 'after' },
  });
  return signer.getSignedXml();
}
