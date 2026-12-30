import { BinaryAttributes } from '../ldap/ldap-client.js';
import { isIP } from 'node:net';
import { Client } from 'ldapts';
import { endpoint as ldapEndpoint } from '../ldap/ldap-config.js';
import { randomBytes, X509Certificate } from 'node:crypto';
import { open as openFile } from 'node:fs/promises';
import { BitString, OctetString, fromBER } from 'asn1js';
import {
  BasicOCSPResponse,
  Certificate,
  CertificateRevocationList,
  CRLDistributionPoints,
  Extension,
  InfoAccess,
  OCSPRequest,
  OCSPResponse,
  id_ad_ocsp,
  id_AuthorityInfoAccess,
  id_CRLDistributionPoints,
  id_KeyUsage,
  id_PKIX_OCSP_Basic,
} from 'pkijs';
import type { Peer } from './mtls.js';
import { abortStaleCrl, prefix } from './x509-config.js';
import { fail, HttpError } from '../http.js';

const invalid = (message: string): never => fail(401, message, 'invalid_request');
const nonceOid = '1.3.6.1.5.5.7.48.1.2';
const crlLimit = 8 * 1024 * 1024;
const ocspLimit = 256 * 1024;
type Settings = Record<string, string>;

function issuedBy(leaf: X509Certificate, issuer: X509Certificate) {
  return issuer.ca && leaf.checkIssued(issuer) && leaf.verify(issuer.publicKey);
}
function issuerOf(peer: Peer) {
  const { leaf, roots } = peer;
  const issuer = peer.chain?.[0] ?? leaf.issuerCertificate;
  const parent = issuer && issuedBy(leaf, issuer) ? issuer : roots.find((root) => issuedBy(leaf, root));
  if (!parent) return invalid('Unable to verify certificate issuer');
  return Certificate.fromBER(parent.raw);
}

// Revocation uses a public directory entry and never a user federation bind.
async function directoryList(peer: Peer, url: URL, deadline: AbortSignal) {
  if (!url.hostname || url.username || url.password || url.hash) throw Error();
  const endpoint = ldapEndpoint(url.protocol + '//' + url.host);
  if (!peer.revocationOrigins.has(endpoint)) return invalid('Certificate status origin is not approved.');
  const attribute = 'certificateRevocationList;binary';
  const dn = decodeURIComponent(url.pathname.slice(1));
  const [field, scope, ...rest] = decodeURIComponent(url.search.slice(1)).split('?');
  if (
    !dn ||
    dn.length > 4096 ||
    (field && field.toLowerCase() !== attribute.toLowerCase()) ||
    (scope && scope.toLowerCase() !== 'base') ||
    rest.some(Boolean)
  )
    throw Error();
  deadline.throwIfAborted();
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const client = new Client({
    url: endpoint,
    connectTimeout: 5000,
    timeout: 5000,
    ...(url.protocol === 'ldaps:'
      ? {
          tlsOptions: {
            rejectUnauthorized: true,
            ...(!isIP(host) ? { servername: host } : {}),
            ...(peer.ldapTlsCa.length ? { ca: [...peer.ldapTlsCa] } : {}),
          },
        }
      : {}),
  });
  const close = () => client.unbind().catch(() => undefined);
  deadline.addEventListener('abort', close, { once: true });
  try {
    const { searchEntries, searchReferences } = await client.search(dn, {
      scope: 'base',
      sizeLimit: 1,
      timeLimit: 5,
      attributes: [attribute],
      explicitBufferAttributes: BinaryAttributes.from([attribute.toLowerCase()]),
    });
    deadline.throwIfAborted();
    if (searchReferences.length || searchEntries.length !== 1) throw Error();
    const fields = Object.entries(searchEntries[0]!).filter(
      ([name]) => name.toLowerCase() === attribute.toLowerCase(),
    );
    if (fields.length !== 1) throw Error();
    const data = fields[0]![1];
    if (!Buffer.isBuffer(data) || !data.length || data.length > crlLimit) throw Error();
    return data;
  } finally {
    deadline.removeEventListener('abort', close);
    await close();
  }
}

// A realm can choose among files and network destinations configured on this listener.
async function load(peer: Peer, source: string, deadline: AbortSignal, body?: ArrayBuffer) {
  const path = peer.crlFiles.get(source);
  if (!body && path) {
    const file = await openFile(path, 'r');
    try {
      const stat = await file.stat();
      if (!stat.isFile() || !stat.size || stat.size > crlLimit) throw Error();
      const data = Buffer.alloc(stat.size + 1);
      let count = 0;
      while (count < data.length) {
        const { bytesRead } = await file.read(data, count, data.length - count);
        if (!bytesRead) break;
        count += bytesRead;
      }
      if (count !== stat.size) throw Error();
      return data.subarray(0, count);
    } finally {
      await file.close();
    }
  }
  const url = new URL(source);
  if (!body && ['ldap:', 'ldaps:'].includes(url.protocol)) return directoryList(peer, url, deadline);
  if (
    !['https:', 'http:'].includes(url.protocol) ||
    !peer.revocationOrigins.has(url.origin) ||
    url.username ||
    url.password ||
    url.hash
  )
    return invalid('Certificate status origin is not approved.');
  const res = await fetch(url, {
    signal: deadline,
    redirect: 'error',
    ...(body
      ? {
          method: 'POST',
          body,
          headers: { 'content-type': 'application/ocsp-request', accept: 'application/ocsp-response' },
        }
      : { headers: { accept: 'application/pkix-crl, application/octet-stream' } }),
  });
  const limit = body ? ocspLimit : crlLimit;
  if (res.status !== 200 || !res.body || Number(res.headers.get('content-length')) > limit) {
    await res.body?.cancel();
    throw Error();
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  for await (const chunk of res.body) {
    length += chunk.length;
    if (length > limit) throw Error();
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function parse(data: Uint8Array) {
  const decoded = fromBER(data);
  if (decoded.offset !== data.byteLength) throw Error();
  return decoded.result;
}
function lists(data: Buffer) {
  if (data[0] === 0x30) return [new CertificateRevocationList({ schema: parse(data) })];
  const text = data.toString('latin1');
  const block = /-----BEGIN X509 CRL-----([A-Za-z0-9+/=\s]+)-----END X509 CRL-----/g;
  if (text.replace(block, '').trim()) throw Error();
  const matches = [...text.matchAll(block)];
  if (!matches.length || matches.length > 16) throw Error();
  return matches.map((m) => new CertificateRevocationList({ schema: parse(Buffer.from(m[1]!, 'base64')) }));
}
function distributionPoints(cert: Certificate) {
  const extension = cert.extensions?.find((e) => e.extnID === id_CRLDistributionPoints)?.parsedValue;
  if (!(extension instanceof CRLDistributionPoints)) return [];
  return extension.distributionPoints.flatMap((point) => {
    if (point.reasons || point.cRLIssuer || !Array.isArray(point.distributionPoint)) return [];
    return point.distributionPoint
      .filter((n) => n.type === 6 && typeof n.value === 'string')
      .map((n) => String(n.value));
  });
}
async function checkLists(
  peer: Peer,
  cert: Certificate,
  issuer: Certificate,
  config: Settings,
  dp: boolean,
  deadline: AbortSignal,
  subject: () => string,
) {
  const sources = dp
    ? distributionPoints(cert)
    : (config[prefix + 'crl-relative-path'] ?? 'crl.pem')
        .split('##')
        .map((x) => x.trim())
        .filter(Boolean);
  if (!sources.length && dp)
    return invalid(
      'Could not find any CRL distribution points in the certificate, unable to check the certificate revocation status using CRL/DP.',
    );
  if (!sources.length || sources.length > 16) throw Error();
  const usage = issuer.extensions?.find((e) => e.extnID === id_KeyUsage);
  if (
    usage &&
    (!(usage.parsedValue instanceof BitString) || !((usage.parsedValue.valueBlock.valueHexView[0] ?? 0) & 2))
  )
    throw Error();
  let checked = false;
  for (const source of new Set(sources)) {
    const data = await load(peer, source, deadline);
    for (const list of lists(data)) {
      if (!list.issuer.isEqual(issuer.subject)) continue;
      // A partial, indirect or delta list alone cannot prove that a leaf is clear.
      if (
        list.crlExtensions?.extensions.some(
          (e) => e.critical || e.extnID === '2.5.29.27' || e.extnID === '2.5.29.28',
        ) ||
        list.revokedCertificates?.some((entry) =>
          entry.crlEntryExtensions?.extensions.some((e) => e.critical || e.extnID === '2.5.29.29'),
        ) ||
        !list.signature.isEqual(list.signatureAlgorithm) ||
        !(await list.verify({ issuerCertificate: issuer }))
      )
        throw Error();
      const now = Date.now();
      if (!(list.thisUpdate.value.getTime() <= now)) throw Error();
      if (
        config[abortStaleCrl]?.toLowerCase() !== 'false' &&
        !(list.nextUpdate && list.nextUpdate.value.getTime() > now)
      )
        return invalid('CRL is not refreshed');
      if (list.isCertificateRevoked(cert))
        return invalid("Certificate has been revoked, certificate's subject: " + subject());
      checked = true;
    }
  }
  if (!checked) throw Error();
}

function responder(cert: Certificate) {
  const aia = cert.extensions?.find((e) => e.extnID === id_AuthorityInfoAccess)?.parsedValue;
  if (!(aia instanceof InfoAccess)) return;
  const target = aia.accessDescriptions.find(
    (e) => e.accessMethod === id_ad_ocsp && e.accessLocation.type === 6,
  );
  if (typeof target?.accessLocation.value === 'string') return String(target.accessLocation.value);
}

async function status(
  peer: Peer,
  cert: Certificate,
  issuer: Certificate,
  config: Settings,
  deadline: AbortSignal,
) {
  const source = config[prefix + 'ocsp-responder-uri']?.trim() || responder(cert);
  if (!source) throw Error();
  // CertID uses the interoperable SHA-1 issuer identifier. The signed response
  // is verified separately against the certificate issuer or trusted responder.
  const request = new OCSPRequest();
  await request.createForCertificate(cert, { hashAlgorithm: 'SHA-1', issuerCertificate: issuer });
  const nonce = new OctetString({ valueHex: randomBytes(32) }).toBER(false);
  request.tbsRequest.requestExtensions = [new Extension({ extnID: nonceOid, extnValue: nonce })];
  const bytes = await load(peer, source, deadline, request.toSchema(true).toBER(false));
  const response = new OCSPResponse({ schema: parse(bytes) });
  const basic = response.responseBytes;
  if (response.responseStatus.valueBlock.valueDec !== 0 || basic?.responseType !== id_PKIX_OCSP_Basic)
    throw Error();
  const signed = new BasicOCSPResponse({ schema: parse(basic.response.valueBlock.valueHexView) });
  const data = signed.tbsResponseData;
  const matches = data.responses.filter((r) => r.certID.isEqual(request.tbsRequest.requestList[0]!.reqCert));
  const result = matches[0];
  if (!result || matches.length !== 1 || data.responses.length > 32 || (signed.certs?.length ?? 0) > 16)
    throw Error();
  const pin = config[prefix + 'ocsp-responder-certificate']?.trim();
  const trustedResponders = [issuer];
  if (pin) {
    const der = new X509Certificate(pin.includes('-----BEGIN') ? pin : Buffer.from(pin, 'base64'));
    if (!(der.validFromDate.getTime() <= Date.now() && der.validToDate.getTime() >= Date.now()))
      throw Error();
    trustedResponders.push(Certificate.fromBER(der.raw));
  }
  // The issuer or a configured responder can omit its certificate from the response.
  signed.certs = [...(signed.certs ?? []), ...trustedResponders];
  if (!(await signed.verify({ trustedCerts: [issuer], issuerCerts: [issuer], trustedResponders })))
    throw Error();
  const nonces = data.responseExtensions?.filter((e) => e.extnID === nonceOid) ?? [];
  if (
    nonces.length > 1 ||
    (nonces.length && !Buffer.from(nonces[0]!.extnValue.valueBlock.valueHexView).equals(Buffer.from(nonce)))
  )
    throw Error();
  if (
    data.responseExtensions?.some((e) => e.critical && e.extnID !== nonceOid) ||
    result.singleExtensions?.some((e) => e.critical)
  )
    throw Error();
  const now = Date.now(),
    start = result.thisUpdate.getTime(),
    made = data.producedAt.getTime();
  const until = result.nextUpdate?.getTime() ?? start + 900000;
  if (!(start <= now + 60000 && made <= now + 60000 && made >= start - 60000 && until > now && until > start))
    throw Error();
  const verified = await signed.getCertificateStatus(cert, issuer);
  if (!verified.isForCertificate) throw Error();
  return verified.status;
}

export async function checkRevocation(
  peer: Peer,
  cert: Certificate,
  config: Settings,
  subject: () => string,
) {
  const yes = (key: string) => config[prefix + key]?.toLowerCase() === 'true';
  const dp = yes('crldp-checking-enabled'),
    crl = yes('crl-checking-enabled'),
    ocsp = yes('ocsp-checking-enabled');
  if (!crl && !ocsp) return;
  const issuer = issuerOf(peer);
  const deadline = AbortSignal.timeout(5000);
  if (crl)
    try {
      await checkLists(peer, cert, issuer, config, dp, deadline, subject);
    } catch (error) {
      if (error instanceof HttpError) throw error;
      return invalid('Unable to load CRL');
    }
  if (!ocsp) return;
  const failOpen = yes('ocsp-fail-open');
  let answer: number;
  try {
    answer = await status(peer, cert, issuer, config, deadline);
  } catch (error) {
    if (error instanceof HttpError) throw error;
    if (failOpen) return;
    return invalid('OCSP check failed');
  }
  if (answer === 1) return invalid("Certificate's been revoked.");
  if (answer !== 0 && !failOpen) return invalid("Unable to determine certificate's revocation status.");
}
