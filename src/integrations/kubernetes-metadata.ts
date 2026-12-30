import { readFile } from 'node:fs/promises';
import { get } from 'node:https';
import { isAbsolute } from 'node:path';
import { decodeJwt } from 'jose';
import { fail, now, object } from '../http.js';
import { validProviderUrl } from '../providers/provider-url.js';
import { boundedBody, maxSize, remoteDocument } from '../providers/remote-document.js';

export interface KubernetesClusterOptions {
  /** Exact issuer of service account tokens. */
  issuer: string;
  /** HTTPS API base, including a gateway prefix when needed. Defaults to the issuer. */
  apiServer?: string;
  /** Exact advertised key URL. A separate origin receives anonymous requests. */
  jwksUrl?: string;
  /** Realm names authorized to use this cluster. Defaults to all realms on this server. */
  realms?: readonly string[];
  ca?: string | Buffer;
  caFile?: string;
  jwksCaFile?: string;
  tokenFile?: string;
  tokenProvider?: (signal: AbortSignal) => string | Promise<string>;
}

const discoveryPath = '/.well-known/openid-configuration',
  keysPath = '/openid/v1/jwks';
function endpoint(raw: unknown, secure = false) {
  const url = typeof raw === 'string' && raw.trim() === raw && !/[?#\\\s]/.test(raw) && URL.parse(raw);
  if (!url || !validProviderUrl(url) || (secure && url.protocol !== 'https:'))
    throw Error('Invalid Kubernetes metadata endpoint');
  return url;
}
function discovery(raw: string) {
  const base = endpoint(raw).href.replace(/\/+$/, '');
  return base.endsWith(discoveryPath) ? base : base + discoveryPath;
}

function clusterOptions(input: KubernetesClusterOptions) {
  const { issuer, realms, ca, caFile, tokenFile, tokenProvider, jwksCaFile } = input;
  const api = endpoint(input.apiServer ?? issuer, true).href.replace(/\/+$/, '');
  const canonical = endpoint(issuer, true).href.replace(/\/+$/, '');
  const keys = endpoint(input.jwksUrl ?? api + keysPath, true);
  if (
    [caFile, tokenFile, jwksCaFile].some(
      (value) => value !== undefined && (typeof value !== 'string' || !isAbsolute(value)),
    ) ||
    (caFile !== undefined && ca !== undefined) ||
    (tokenFile !== undefined && tokenProvider !== undefined) ||
    (tokenProvider !== undefined && typeof tokenProvider !== 'function') ||
    (ca !== undefined && ((typeof ca !== 'string' && !Buffer.isBuffer(ca)) || !ca.length)) ||
    (realms !== undefined &&
      (!Array.isArray(realms) || !realms.length || realms.some((s) => typeof s !== 'string' || !s.trim())))
  )
    throw Error('Invalid Kubernetes cluster trust or credential settings');
  const sameServer = keys.origin === new URL(api).origin;
  if (jwksCaFile && sameServer) throw Error('Use the cluster CA for same-origin Kubernetes keys');
  return {
    issuer,
    realms: realms ? new Set(realms) : undefined,
    api: api + discoveryPath,
    keys: keys.href,
    advertised: input.jwksUrl ? keys.href : canonical + keysPath,
    sameServer,
    ca: Buffer.isBuffer(ca) ? Buffer.from(ca) : ca,
    caFile,
    jwksCaFile,
    tokenFile,
    tokenProvider,
  };
}
type Cluster = ReturnType<typeof clusterOptions>;
function authorize(cluster: Cluster, realm: string) {
  if (cluster.realms && !cluster.realms.has(realm)) fail(400, 'Kubernetes cluster unavailable for realm');
}

async function bearer(cluster: Cluster, signal: AbortSignal) {
  const file = cluster.tokenFile,
    provider = cluster.tokenProvider;
  if (!file && !provider) return;
  const value = file ? await readFile(file, { encoding: 'utf8', signal }) : await provider!(signal);
  const token = value.trim();
  if (!token || token.length > 65536 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token))
    throw Error();
  // This check limits where a mounted token can be presented. The API server authenticates it.
  const { iss, exp, nbf } = decodeJwt(token);
  if (
    iss !== cluster.issuer ||
    (exp !== undefined && (!Number.isSafeInteger(exp) || exp <= now())) ||
    (nbf !== undefined && (!Number.isSafeInteger(nbf) || nbf > now()))
  )
    throw Error();
  return 'Bearer ' + token;
}

async function request(cluster: Cluster, keys: boolean) {
  const url = keys ? cluster.keys : cluster.api;
  const atApi = !keys || cluster.sameServer;
  const caFile = atApi ? cluster.caFile : cluster.jwksCaFile;
  const signal = AbortSignal.timeout(5000);
  const deadline = new Promise<never>((_, reject) =>
    signal.addEventListener('abort', () => reject(Error('Kubernetes metadata timeout')), { once: true }),
  );
  const [ca, authorization] = await Promise.race([
    deadline,
    Promise.all([
      caFile ? readFile(caFile, { signal }) : atApi ? cluster.ca : undefined,
      atApi ? bearer(cluster, signal) : undefined,
    ]),
  ]);
  signal.throwIfAborted();
  return new Promise<string>((resolve, reject) => {
    const req = get(
      url,
      {
        agent: false,
        signal,
        ca,
        rejectUnauthorized: true,
        headers: {
          accept: keys ? 'application/jwk-set+json, application/json' : 'application/json',
          ...(authorization ? { authorization } : {}),
        },
      },
      (res) => {
        if (res.statusCode !== 200 || Number(res.headers['content-length']) > maxSize) {
          res.destroy();
          reject(Error('Kubernetes metadata unavailable'));
          return;
        }
        resolve(boundedBody(res));
      },
    );
    req.on('error', reject);
  });
}

// Server configuration supplies every authenticated destination. Provider data and
// discovery responses can select an existing binding, never add a destination.
export class KubernetesMetadata {
  private readonly pending = new Map<string, Promise<string>>();
  private readonly issuers = new Map<string, Cluster>();
  private readonly endpoints = new Map<string, Cluster>();
  constructor(
    private readonly origins: ReadonlySet<string>,
    options: readonly KubernetesClusterOptions[] = [],
  ) {
    for (const input of options) {
      const cluster = clusterOptions(input);
      for (const url of new Set([cluster.api, discovery(cluster.issuer)])) {
        if (this.endpoints.has(url)) throw Error('Use distinct Kubernetes issuer and discovery URLs');
        this.endpoints.set(url, cluster);
      }
      this.issuers.set(cluster.issuer, cluster);
    }
  }
  // Concurrent logins after key rotation can share the same authenticated GET.
  private read(cluster: Cluster, realm: string, keys: boolean) {
    const id = JSON.stringify([cluster.issuer, realm, keys]);
    const pending = this.pending.get(id);
    if (pending) return pending;
    const next = request(cluster, keys).finally(() => this.pending.delete(id));
    this.pending.set(id, next);
    return next;
  }
  private keyUrl(cluster: Cluster, raw: unknown) {
    const url = endpoint(raw, true).href;
    if (url !== cluster.keys && url !== cluster.advertised)
      throw Error('Unconfigured Kubernetes signing key URL');
    return url;
  }
  checkIssuer(issuer: string, realm: string) {
    const cluster = this.issuers.get(issuer);
    if (cluster) authorize(cluster, realm);
  }
  async discover(realm: string, raw: string, expected?: string) {
    try {
      const address = discovery(raw);
      const cluster = this.endpoints.get(address);
      if (cluster) authorize(cluster, realm);
      if (cluster && expected !== undefined && cluster.issuer !== expected) throw Error();
      const text = cluster
        ? await this.read(cluster, realm, false)
        : await remoteDocument(new URL(address), this.origins, 'application/json');
      const data = object(JSON.parse(text));
      const issuer = endpoint(data.issuer);
      if (
        typeof data.issuer !== 'string' ||
        (expected !== undefined && data.issuer !== expected) ||
        this.issuers.get(data.issuer) !== cluster
      )
        throw Error();
      if (cluster) return { issuer: cluster.issuer, jwksUrl: this.keyUrl(cluster, data.jwks_uri) };
      const jwks = endpoint(data.jwks_uri);
      if (issuer.origin !== jwks.origin || !this.origins.has(jwks.origin)) throw Error();
      return { issuer: data.issuer, jwksUrl: jwks.href };
    } catch {
      return fail(400, 'Unable to read Kubernetes discovery');
    }
  }
  async keys(realm: string, issuer: string, address: string) {
    const cluster = this.issuers.get(issuer);
    if (!cluster) return;
    authorize(cluster, realm);
    this.keyUrl(cluster, address);
    return this.read(cluster, realm, true);
  }
}
