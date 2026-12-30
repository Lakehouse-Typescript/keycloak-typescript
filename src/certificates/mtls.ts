import { proxyLookup, type X509LookupOptions } from './x509-proxy.js';
import { endpoint as ldapEndpoint } from '../ldap/ldap-config.js';
import { approvedOrigins } from '../providers/provider-url.js';
import { constants, createHash, X509Certificate } from 'node:crypto';
import { TLSSocket } from 'node:tls';
import { Certificate } from 'pkijs';
import { Set as Rdn } from 'asn1js';
import type { FastifyRequest } from 'fastify';
import type { JWTPayload } from 'jose';
import { RE2JS } from 're2js';
import { fail } from '../http.js';
import type { Client } from '../model.js';

export interface HttpsOptions {
  cert: string | Buffer;
  key: string | Buffer;
  passphrase?: string;
  ca?: string | Buffer | (string | Buffer)[];
  /** Realm CRL names mapped to operator-managed files. */
  crlFiles?: Readonly<Record<string, string>>;
  /** Permitted HTTP(S) status services and LDAP(S) CRL servers. */
  revocationOrigins?: readonly string[];
  clientAuth?: 'none' | 'request' | 'required';
}

export interface Peer {
  crlFiles: ReadonlyMap<string, string>;
  revocationOrigins: ReadonlySet<string>;
  ldapTlsCa: readonly (string | Buffer)[];
  leaf: X509Certificate;
  chain?: X509Certificate[];
  roots: X509Certificate[];
  fingerprint: string;
}
const peers = new WeakMap<FastifyRequest, Peer>();
export const verifiedPeer = (req: FastifyRequest) => peers.get(req);
export const certificateFor = (req: FastifyRequest) => peers.get(req)?.fingerprint;

function trustAnchors(data: string | Buffer) {
  const blocks = data.toString().match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (!blocks?.length) throw Error('Expected trusted CA certificates in PEM format');
  return blocks.map((block) => {
    const cert = new X509Certificate(block);
    if (!cert.ca) throw Error('Expected a CA certificate in the trust store');
    return cert;
  });
}
function revocationSources(
  crlFiles: Readonly<Record<string, string>> = {},
  revocationOrigins: readonly string[] = [],
) {
  const files = new Map(Object.entries(crlFiles));
  const directory = (url: string) => /^ldaps?:/i.test(url);
  const origins = approvedOrigins(revocationOrigins.filter((url) => !directory(url)));
  for (const url of revocationOrigins.filter(directory)) origins.add(ldapEndpoint(url));
  return { crlFiles: files, revocationOrigins: origins };
}

export function forwardedCertificates(
  options: X509LookupOptions,
  https?: HttpsOptions,
  ldapTlsCa: readonly (string | Buffer)[] = [],
) {
  if (options.trustedProxyCertificates?.length && (!https?.ca || https.clientAuth === 'none'))
    throw Error('Proxy certificate pins require HTTPS client authentication');
  const ca = options.ca ?? https?.ca;
  const roots = (Array.isArray(ca) ? ca : ca ? [ca] : []).flatMap(trustAnchors);
  const lookup = proxyLookup(options, roots, (options.intermediates ?? []).flatMap(trustAnchors));
  const sources = revocationSources(
    options.crlFiles ?? https?.crlFiles,
    options.revocationOrigins ?? https?.revocationOrigins,
  );
  return async (req: FastifyRequest) => {
    // The TLS peer belongs to the proxy. An anonymous edge request stays anonymous.
    const proxy = peers.get(req);
    peers.delete(req);
    const client = await lookup(req, proxy?.leaf);
    if (!client) return;
    peers.set(req, {
      ...client,
      roots,
      ...sources,
      ldapTlsCa,
      fingerprint: createHash('sha256').update(client.leaf.raw).digest('base64url'),
    });
  };
}

export function httpsListener(
  {
    cert,
    key,
    passphrase,
    ca,
    crlFiles = {},
    revocationOrigins = [],
    clientAuth = ca ? 'request' : 'none',
  }: HttpsOptions,
  ldapTlsCa: readonly (string | Buffer)[] = [],
) {
  if (!cert?.length || !key?.length) throw Error('HTTPS requires a certificate and private key');
  if (!['none', 'request', 'required'].includes(clientAuth))
    throw Error('Choose none, request or required for HTTPS client authentication');
  const roots = (Array.isArray(ca) ? ca : ca ? [ca] : []).flatMap(trustAnchors);
  const sources = revocationSources(crlFiles, revocationOrigins);
  const requestCert = clientAuth !== 'none',
    required = clientAuth === 'required';
  if (requestCert && !roots.length)
    throw Error('HTTPS client authentication requires trusted CA certificates');
  return {
    options: {
      cert,
      key,
      ...(passphrase !== undefined ? { passphrase } : {}),
      ca: roots.map((root) => root.toString()),
      requestCert,
      // Resumed TLS sessions omit intermediate certificates in Node. Require a
      // full chain on each new client-authenticated connection for CA matching.
      ...(requestCert ? { secureOptions: constants.SSL_OP_NO_TICKET } : {}),
      rejectUnauthorized: required,
      minVersion: 'TLSv1.2' as const,
    },
    capture(req: FastifyRequest) {
      if (!requestCert) return;
      const socket = req.socket;
      if (!(socket instanceof TLSSocket)) fail(403, 'TLS required');
      const leaf = socket.getPeerX509Certificate();
      if (!leaf && !required) return;
      // Optional TLS accepts an anonymous browser. A presented certificate must still verify.
      if (!leaf || !socket.authorized) fail(403, 'Untrusted client certificate');
      peers.set(req, {
        leaf,
        roots,
        ...sources,
        ldapTlsCa,
        fingerprint: createHash('sha256').update(leaf.raw).digest('base64url'),
      });
    },
  };
}

// Compare ordered RDNs without flattening commas or plus signs embedded in values.
const labels: Record<string, string> = {
  CN: '2.5.4.3',
  C: '2.5.4.6',
  O: '2.5.4.10',
  OU: '2.5.4.11',
  ST: '2.5.4.8',
  S: '2.5.4.8',
  L: '2.5.4.7',
  STREET: '2.5.4.9',
  DC: '0.9.2342.19200300.100.1.25',
  UID: '0.9.2342.19200300.100.1.1',
  EMAILADDRESS: '1.2.840.113549.1.9.1',
  E: '1.2.840.113549.1.9.1',
  SERIALNUMBER: '2.5.4.5',
  BUSINESSCATEGORY: '2.5.4.15',
  JURISDICTIONCOUNTRYNAME: '1.3.6.1.4.1.311.60.2.1.3',
};
function parseName(text: string) {
  const result: string[][] = [];
  let group: string[] = [],
    field = '',
    quoted = false;
  for (let i = 0; i <= text.length; i++) {
    const ch = text[i] ?? ',';
    if (ch === '\\') {
      if (i + 1 >= text.length) return;
      field += ch + text[++i];
    } else if (ch === '"') quoted = !quoted;
    else if (!quoted && (ch === ',' || ch === '+')) {
      const split = field.indexOf('=');
      if (split < 1) return;
      const key = field
        .slice(0, split)
        .trim()
        .toUpperCase()
        .replace(/^OID\./, '');
      const oid = labels[key] ?? key;
      if (!/^\d+(?:\.\d+)+$/.test(oid)) return;
      const value = field
        .slice(split + 1)
        .trim()
        .replace(
          /\\((?:[\da-fA-F]{2})(?:\\[\da-fA-F]{2})*)|\\(.)/g,
          (_, hex: string | undefined, literal: string) =>
            hex
              ? new TextDecoder('utf8', { fatal: true }).decode(Buffer.from(hex.replaceAll('\\', ''), 'hex'))
              : literal,
        );
      group.push(oid + '=' + value);
      if (ch === ',') {
        result.push(group.sort());
        group = [];
      }
      field = '';
    } else field += ch;
  }
  if (!quoted) return JSON.stringify(result);
}
export function validName(name: string) {
  try {
    return parseName(name) !== undefined;
  } catch {
    return false;
  }
}
export function equalNames(a: string, b: string) {
  try {
    const left = parseName(a);
    return !!left && left === parseName(b);
  } catch {
    return false;
  }
}
function exact(cert: X509Certificate, expected: string) {
  const subject = Certificate.fromBER(cert.raw).subject;
  let index = 0;
  const rdns = subject.toSchema().valueBlock.value.map((set) => {
    if (!(set instanceof Rdn)) throw Error('Invalid certificate subject');
    return set.valueBlock.value
      .map(() => {
        const part = subject.typesAndValues[index++]!;
        const value = part.value.valueBlock.value;
        if (typeof value !== 'string') throw Error('Unsupported name value');
        return part.type + '=' + value;
      })
      .sort();
  });
  return JSON.stringify(rdns.reverse()) === parseName(expected);
}
export function anchored({ leaf, roots, chain }: Peer, expected: string) {
  if (chain) return !!chain.length && exact(chain.at(-1)!, expected);
  // OpenSSL may omit the root from the peer chain. Match only a configured
  // trust anchor and verify each issuer link before using its name.
  let cert = leaf;
  for (let n = 0; n < 32; n++) {
    if (
      roots.some(
        (root) =>
          (cert.raw.equals(root.raw) || (cert.checkIssued(root) && cert.verify(root.publicKey))) &&
          exact(root, expected),
      )
    )
      return true;
    const issuer = cert.issuerCertificate;
    if (
      !issuer ||
      issuer === cert ||
      !issuer.ca ||
      !cert.checkIssued(issuer) ||
      !cert.verify(issuer.publicKey)
    )
      return false;
    cert = issuer;
  }
  return false;
}
export function matchesCertificate(req: FastifyRequest, client: Client) {
  const peer = peers.get(req),
    a = client.attributes;
  const subject = a['x509.subjectdn'],
    ca = a['x509.casubjectdn'];
  if (!peer || !subject?.trim()) return false;
  try {
    const matches =
      (a['x509.allow.regex.pattern.comparison'] ?? 'true').toLowerCase() === 'true'
        ? RE2JS.compile(subject).matches(peer.leaf.subject.split('\n').reverse().join(', '))
        : exact(peer.leaf, subject);
    return matches && (!ca?.trim() || anchored(peer, ca));
  } catch {
    return false;
  }
}

export const requiresCertificate = (client: Client) =>
  client.attributes['tls.client.certificate.bound.access.tokens']?.toLowerCase() === 'true';
export function boundCertificate(payload: JWTPayload) {
  const cnf = payload.cnf;
  if (cnf && typeof cnf === 'object' && 'x5t#S256' in cnf) return cnf['x5t#S256'];
}
export function validCertificate(
  client: Client,
  payload: JWTPayload,
  fingerprint: string | undefined,
  enforced = false,
) {
  const expected = boundCertificate(payload);
  return expected === undefined
    ? !enforced && !requiresCertificate(client)
    : !!fingerprint && fingerprint === expected;
}
export const certificateMismatch =
  'Client certificate missing, or its thumbprint and one in the token did NOT match';
