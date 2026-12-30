import type { X509Certificate } from 'node:crypto';
import type { Element } from '@xmldom/xmldom';
import { digest, fail, HttpError } from '../http.js';
import type { Client } from '../model.js';
import type { Provider } from '../providers/providers.js';
import { validProviderUrl } from '../providers/provider-url.js';
import { remoteDocument } from '../providers/remote-document.js';
import type { Tokens } from '../oidc/tokens.js';
import {
  child,
  children,
  ds,
  metadata,
  parse,
  protocol,
  signingCertificate,
  SignatureMismatch,
  verifyElement,
  verifyPost,
  verifyRedirect,
} from './saml-xml.js';

type Owner = Provider | Client;
interface Publication {
  signing: X509Certificate[];
  encryption: X509Certificate[];
  expires: number;
}
interface Entry {
  realm: string;
  publication?: Publication;
  pending?: Promise<Publication>;
  retryAfter: number;
}

// A server's configured origin sets are also its cache boundary.
const caches = new WeakMap<ReadonlySet<string>, Map<string, Entry>>();
export function clearSamlKeys(origins: ReadonlySet<string>, realm: string) {
  const cache = caches.get(origins);
  if (cache) for (const [id, entry] of cache) if (entry.realm === realm) cache.delete(id);
}

function invalid(): never {
  fail(400, 'Invalid SAML key metadata');
}
function expiration(node: Element, now: number) {
  let expires = now + 300000;
  const until = node.getAttribute('validUntil');
  if (until !== null) {
    const end = Date.parse(until);
    if (!Number.isFinite(end) || end <= now) invalid();
    expires = Math.min(expires, end);
  }
  const duration = node.getAttribute('cacheDuration');
  if (duration !== null) {
    const parts =
      /^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$/.exec(duration);
    if (!parts || duration === 'P' || duration.endsWith('T')) invalid();
    // Any nonzero year, month, day or hour already exceeds the five-minute cache limit.
    if (!parts.slice(1, 5).some(Number)) {
      expires = Math.min(expires, now + 60000 * Number(parts[5] ?? 0) + 1000 * Number(parts[6] ?? 0));
    }
  }
  return expires;
}

function usable(value: string) {
  try {
    return signingCertificate(value);
  } catch (error) {
    if (!(error instanceof HttpError)) throw error;
  }
}

function publication(xml: string, entity: string, idp: boolean): Publication {
  const root = parse(xml);
  if (root.namespaceURI !== metadata) invalid();
  const entries =
    root.localName === 'EntitiesDescriptor' ? children(root, metadata, 'EntityDescriptor') : [root];
  const matches = entries.filter(
    (e) => e.localName === 'EntityDescriptor' && e.getAttribute('entityID') === entity,
  );
  if (matches.length !== 1) invalid();
  const selected = matches[0]!;
  const roles = children(selected, metadata, idp ? 'IDPSSODescriptor' : 'SPSSODescriptor').filter((e) =>
    e.getAttribute('protocolSupportEnumeration')?.split(/\s+/).includes(protocol),
  );
  if (roles.length !== 1) invalid();
  const role = roles[0]!;
  const now = Date.now();
  const result: Publication = {
    signing: [],
    encryption: [],
    expires: Math.min(...[root, selected, role].map((n) => expiration(n, now))),
  };
  const keys = children(role, metadata, 'KeyDescriptor');
  if (keys.length > 64) invalid();
  for (const key of keys) {
    const use = key.getAttribute('use');
    if (use !== null && use !== 'signing' && use !== 'encryption') continue;
    const info = child(key, ds, 'KeyInfo');
    if (!info) continue;
    // Only the first certificate identifies the key. Subsequent certificates form its chain.
    const leaf = children(info, ds, 'X509Data').flatMap((d) => children(d, ds, 'X509Certificate'))[0];
    if (!leaf?.textContent) continue;
    const cert = usable(leaf.textContent.replace(/\s/g, ''));
    if (!cert) continue;
    result.expires = Math.min(result.expires, Date.parse(cert.validTo));
    if (use !== 'encryption') result.signing.push(cert);
    if (use !== 'signing') result.encryption.push(cert);
  }
  if ((idp && !result.signing.length) || (!result.signing.length && !result.encryption.length)) invalid();
  return result;
}

function location(tokens: Tokens, owner: Owner) {
  const idp = 'providerId' in owner;
  const config = idp ? owner.config : owner.attributes;
  const prefix = idp ? '' : 'saml.';
  if (config[prefix + 'useMetadataDescriptorUrl'] !== 'true') return;
  const entity = idp ? owner.config.idpEntityId : owner.clientId;
  const url = URL.parse(config[prefix + 'metadataDescriptorUrl'] ?? '');
  const origins = idp ? tokens.identityProviderOrigins : tokens.clientJwksOrigins;
  if (!entity || !url || !validProviderUrl(url)) invalid();
  const local = url.origin === new URL(tokens.issuer).origin;
  if (!local && !origins.has(url.origin)) invalid();
  if (
    local &&
    (idp
      ? url.href !== entity + '/protocol/saml/descriptor'
      : !/^\/realms\/[^/]+\/broker\/[^/]+\/endpoint\/descriptor$/.test(url.pathname))
  )
    invalid();
  return {
    idp,
    entity,
    url,
    origins,
    local,
    id: digest(JSON.stringify([tokens.realm.id, idp, idp ? owner.internalId : owner.id, entity, config])),
  };
}
type Location = NonNullable<ReturnType<typeof location>>;

async function read(tokens: Tokens, source: Location, deadline?: AbortSignal) {
  const { url, local, origins, idp, entity } = source;
  let xml: string;
  try {
    if (local) {
      const { localKeyDescriptor } = await import('../providers/provider-metadata.js');
      xml = await localKeyDescriptor(tokens, url, idp);
    } else
      xml = await remoteDocument(
        url,
        origins,
        'application/samlmetadata+xml, application/xml',
        undefined,
        deadline,
      );
  } catch {
    return invalid();
  }
  return publication(xml, entity, idp);
}

async function load(
  tokens: Tokens,
  source: Location,
  mode: 'normal' | 'reload' | 'retry',
  previous?: Publication,
  deadline?: AbortSignal,
) {
  // Reading a local descriptor uses the caller's database connection and sees key changes immediately.
  if (source.local) return read(tokens, source, deadline);
  let cache = caches.get(source.origins);
  if (!cache) caches.set(source.origins, (cache = new Map()));
  let entry = cache.get(source.id);
  if (!entry) {
    if (cache.size >= 128) cache.delete(cache.keys().next().value!);
    cache.set(source.id, (entry = { realm: tokens.realm.id, retryAfter: 0 }));
  }
  if (entry.pending) return entry.pending;
  const current = entry.publication;
  const now = Date.now();
  if (mode !== 'reload' && current && current.expires > now) {
    if (mode === 'normal' || current !== previous || entry.retryAfter > now) return current;
    entry.retryAfter = now + 10000;
  }
  const pending = read(tokens, source, deadline);
  entry.pending = pending;
  try {
    const fresh = await pending;
    entry.publication = fresh;
    return fresh;
  } finally {
    delete entry.pending;
  }
}

export async function reloadSamlKeys(tokens: Tokens, p: Provider) {
  if (!p.enabled) return false;
  try {
    const source = location(tokens, p);
    if (!source) return false;
    await load(tokens, source, 'reload');
    return true;
  } catch {
    return false;
  }
}

export async function encryptionCertificate(tokens: Tokens, client: Client) {
  const source = location(tokens, client);
  if (!source) return signingCertificate(client.attributes['saml.encryption.certificate']);
  const published = await load(tokens, source, 'normal');
  return published.encryption[0] ?? invalid();
}

export function samlVerifier(tokens: Tokens, owner: Owner, deadline?: AbortSignal) {
  const source = location(tokens, owner);
  const pinned: X509Certificate[] = [];
  if (!source) {
    if ('providerId' in owner) {
      const values = (owner.config.signingCertificate || '').split(',');
      if (values.length > 16) fail(400, 'Too many SAML certificates');
      for (const value of values) {
        const cert = usable(value.trim());
        if (cert) pinned.push(cert);
      }
      if (!pinned.length) fail(400, 'SAML provider requires a current signing certificate');
    } else pinned.push(signingCertificate(owner.attributes['saml.signing.certificate']));
  }
  let loaded: Publication | undefined;
  let canRefresh = false;
  async function check<T>(verify: (keys: X509Certificate[]) => T) {
    if (!source) return verify(pinned);
    if (!loaded) {
      const prior = caches.get(source.origins)?.get(source.id)?.publication;
      loaded = await load(tokens, source, 'normal', undefined, deadline);
      canRefresh = prior === loaded && loaded.expires > Date.now();
    }
    try {
      return verify(loaded.signing);
    } catch (error) {
      if (!(error instanceof SignatureMismatch) || !canRefresh) throw error;
      canRefresh = false;
      const refreshed = await load(tokens, source, 'retry', loaded, deadline);
      if (refreshed === loaded) throw error;
      loaded = refreshed;
      return verify(loaded.signing);
    }
  }
  return {
    post: (xml: string, root: Element) => check((keys) => verifyPost(xml, root, keys)),
    element: (xml: string, root: Element) => check((keys) => verifyElement(xml, root, keys)),
    redirect: (
      url: string,
      fields: Record<string, string>,
      message: 'SAMLRequest' | 'SAMLResponse' = 'SAMLRequest',
    ) => check((keys) => verifyRedirect(url, fields, keys, message)),
  };
}
