import { X509Certificate } from 'node:crypto';
import { addresses } from './proxy-trust.js';
import { validateHeaderName } from 'node:http';
import { Certificate, CertificateChainValidationEngine, id_KeyUsage } from 'pkijs';
import { BitString } from 'asn1js';
import type { FastifyRequest } from 'fastify';
import { fail, HttpError } from '../http.js';

export const lookupProviders = ['rfc9440', 'nginx', 'apache', 'haproxy', 'envoy', 'traefik'] as const;
export interface X509LookupOptions {
  provider: (typeof lookupProviders)[number];
  /** Trust the immediate network peer. Forwarding headers never select a trusted address. */
  trustedAddresses?: readonly string[];
  /** Exact proxy leaves, authenticated by the HTTPS listener. Both checks apply when both are set. */
  trustedProxyCertificates?: readonly (string | Buffer)[];
  ca?: string | Buffer | (string | Buffer)[];
  intermediates?: readonly (string | Buffer)[];
  sslClientCert?: string;
  sslCertChain?: string;
  sslCertChainPrefix?: string;
  certificateChainLength?: number;
  certIsUrlEncoded?: boolean;
  trustProxyVerification?: boolean;
  crlFiles?: Readonly<Record<string, string>>;
  revocationOrigins?: readonly string[];
}

function base64(text: string) {
  if (!text || !/^[A-Za-z0-9+/]+={0,2}$/.test(text)) throw Error();
  const raw = Buffer.from(text, 'base64');
  if (
    raw.toString('base64').replace(/=+$/, '') !== text.replace(/=+$/, '') ||
    (text.endsWith('=') && text.length % 4)
  )
    throw Error();
  return raw;
}
function der(raw: Buffer) {
  const cert = new X509Certificate(raw);
  if (!cert.raw.equals(raw)) throw Error();
  return cert;
}
function bytes(value: string) {
  if (!value.startsWith(':') || !value.endsWith(':')) throw Error();
  return der(base64(value.slice(1, -1)));
}
function pem(value: string) {
  const match = /^-----BEGIN CERTIFICATE-----([\s\S]+)-----END CERTIFICATE-----$/.exec(value.trim());
  return der(base64((match?.[1] ?? value).replace(/\s/g, '')));
}
function sequence(raw: Buffer, max: number) {
  const certs: X509Certificate[] = [];
  while (raw.length) {
    if (raw[0] !== 0x30 || certs.length >= max) throw Error();
    const cert = new X509Certificate(raw);
    if (!cert.raw.length || !raw.subarray(0, cert.raw.length).equals(cert.raw)) throw Error();
    certs.push(cert);
    raw = raw.subarray(cert.raw.length);
  }
  return certs;
}
function bundle(raw: string) {
  const decoded = decodeURIComponent(raw);
  const pattern = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
  const blocks = decoded.match(pattern);
  if (!blocks?.length || decoded.replace(pattern, '').trim()) throw Error();
  return blocks.map(pem);
}
function envoy(value: string) {
  // Commas outside a quoted value separate distinct proxy hops. Only the
  // authenticated edge's single replacement entry can assert an identity.
  const fields = new Map<string, string>();
  const pattern = /\s*([a-zA-Z][\w-]*)=("(?:[^"\\]|\\.)*"|[^";,]*)\s*(?:;|$)/y;
  while (pattern.lastIndex < value.length) {
    const match = pattern.exec(value);
    if (!match) throw Error();
    const key = match[1]!.toLowerCase();
    const raw = match[2]!.trim();
    if (!['cert', 'chain'].includes(key)) continue;
    if (fields.has(key)) throw Error();
    fields.set(key, raw.startsWith('"') ? raw.slice(1, -1) : raw);
  }
  if ([...fields.values()].some((value) => !value)) throw Error();
  const cert = fields.get('cert'),
    chain = fields.get('chain');
  const path = chain ? bundle(chain) : [];
  if (!cert) return path;
  const [leaf, ...more] = bundle(cert);
  if (!leaf || more.length) throw Error();
  if (path[0] && !leaf.raw.equals(path[0].raw)) throw Error();
  return path.length ? path : [leaf];
}

function reader(options: X509LookupOptions, max: number) {
  const { provider, trustProxyVerification, certIsUrlEncoded } = options;
  const header = (value: string) => {
    validateHeaderName(value);
    return value.toLowerCase();
  };
  const name = header(
    options.sslClientCert ??
      (provider === 'envoy'
        ? 'x-forwarded-client-cert'
        : provider === 'traefik'
          ? 'x-forwarded-tls-client-cert'
          : provider === 'nginx'
            ? 'ssl-client-cert'
            : provider === 'apache'
              ? 'ssl_client_cert'
              : 'client-cert'),
  );
  const chain = header(options.sslCertChain ?? 'client-cert-chain');
  const prefix =
    header(
      options.sslCertChainPrefix ??
        (provider === 'apache' ? 'ssl_client_cert_chain' : 'ssl-client-cert-chain'),
    ) + '_';
  const indexed = provider === 'apache' || provider === 'nginx';
  const grouped = provider === 'rfc9440' || provider === 'haproxy';
  if ((grouped && name === chain) || (indexed && name.startsWith(prefix)))
    throw Error('Choose distinct certificate headers');
  const one = (fields: string[] | undefined) => {
    if (!fields) return;
    if (fields.length !== 1 || !fields[0]?.trim()) throw Error();
    return fields[0].trim();
  };
  return (req: FastifyRequest, checkTrust: () => void) => {
    const headers = req.raw.headersDistinct;
    const indices = indexed
      ? Object.keys(headers).filter((k) => k.startsWith(prefix) && /^\d+$/.test(k.slice(prefix.length)))
      : [];
    if (!headers[name] && !(grouped && headers[chain]) && !indices.length) return;
    checkTrust();
    const raw = one(headers[name]);
    if (!raw) throw Error();
    if (provider === 'rfc9440') {
      const issuers = (headers[chain] ?? []).flatMap((value) => value.split(',').map((item) => item.trim()));
      if (issuers.length > max) throw Error();
      return [bytes(raw), ...issuers.map(bytes)];
    }
    if (provider === 'envoy') return envoy(raw);
    if (provider === 'traefik') return raw.split(',').map((x) => pem(decodeURIComponent(x.trim())));
    const unquote = (s: string) => (s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1) : s);
    if (provider === 'haproxy') {
      const value = one(headers[chain]);
      return [pem(unquote(raw)), ...(value ? sequence(base64(unquote(value)), max) : [])];
    }
    if (indices.length > max) throw Error();
    if (provider === 'nginx' && trustProxyVerification && one(headers['ssl-client-verify']) !== 'SUCCESS')
      throw Error();
    const decode = (s: string) =>
      pem(provider === 'nginx' && certIsUrlEncoded !== false ? decodeURIComponent(unquote(s)) : unquote(s));
    const result = [decode(raw)];
    for (let i = 0; i < indices.length; i++) {
      const value = one(headers[prefix + i]);
      if (!value) throw Error();
      result.push(decode(value));
    }
    return result;
  };
}

export function proxyLookup(
  options: X509LookupOptions,
  roots: X509Certificate[],
  intermediates: X509Certificate[],
) {
  if (!lookupProviders.includes(options.provider))
    throw Error('Unsupported X.509 certificate lookup provider');
  if (!roots.length) throw Error('Configure trusted CAs for forwarded client certificates');
  const max = options.certificateChainLength ?? 1;
  if (!Number.isSafeInteger(max) || max < 0 || max > 31)
    throw Error('Choose a certificate chain length from 0 to 31');
  const ips = [...(options.trustedAddresses ?? [])];
  const checkAddress = addresses(ips);
  const pins = (options.trustedProxyCertificates ?? []).map((value) => {
    const cert = new X509Certificate(value);
    if (cert.ca) throw Error('Pin the proxy leaf certificate');
    return cert.raw;
  });
  if (!ips.length && !pins.length)
    throw Error('Configure trusted proxy addresses or proxy certificates for X.509 lookup');
  const read = reader(options, max);
  const decode = (c: X509Certificate) => Certificate.fromBER(c.raw);
  const trustedCerts = roots.map(decode),
    additional = intermediates.map(decode);
  return async (req: FastifyRequest, proxy?: X509Certificate) => {
    let path;
    try {
      path = read(req, () => {
        if (
          (ips.length && !checkAddress(req.socket.remoteAddress)) ||
          (pins.length && (!proxy || !pins.some((pin) => pin.equals(proxy.raw))))
        )
          fail(403, 'Untrusted certificate proxy');
      });
    } catch (error) {
      if (error instanceof HttpError) throw error;
      return fail(400, 'Invalid forwarded client certificate');
    }
    if (!path) return;
    try {
      const leaf = path[0];
      if (
        !leaf ||
        leaf.ca ||
        path.length > max + 1 ||
        new Set(path.map((c) => c.fingerprint256)).size !== path.length
      )
        throw Error();
      for (let i = 1; i < path.length; i++) {
        const issuer = path[i]!;
        if (!issuer.ca || !path[i - 1]!.checkIssued(issuer)) throw Error();
      }
      const end = decode(leaf);
      const usage = end.extensions?.find((e) => e.extnID === id_KeyUsage);
      if (
        usage &&
        (!(usage.parsedValue instanceof BitString) ||
          !((usage.parsedValue.valueBlock.valueHexView[0] ?? 0) & 128))
      )
        throw Error();
      const chain = new CertificateChainValidationEngine({
        trustedCerts,
        certs: [...additional, ...path.slice(1).reverse().map(decode), end],
      });
      const result = await chain.verify();
      if (!result.result || !result.certificatePath?.length) throw Error();
      const verified = result.certificatePath.map(
        (c) => new X509Certificate(Buffer.from(c.toSchema().toBER(false))),
      );
      if (
        path.some((c, i) => !verified[i]?.raw.equals(c.raw)) ||
        !roots.some((c) => c.raw.equals(verified.at(-1)!.raw))
      )
        throw Error();
      // Check the actual path, including intermediates supplied by the operator.
      const now = Date.now();
      for (const cert of verified) {
        if (!(cert.validFromDate.getTime() <= now && now <= cert.validToDate.getTime())) throw Error();
        const purpose = cert.keyUsage;
        if (purpose && !purpose.includes('1.3.6.1.5.5.7.3.2') && !purpose.includes('2.5.29.37.0'))
          throw Error();
      }
      return { leaf, chain: verified.slice(1) };
    } catch {
      return fail(403, 'Untrusted forwarded client certificate');
    }
  };
}
