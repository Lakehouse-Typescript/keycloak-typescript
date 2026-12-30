import { createHash, randomUUID } from 'node:crypto';
import { fail, object } from '../http.js';
import type { Client, Directory } from '../model.js';
import { remoteDocument } from '../providers/remote-document.js';
import type { ClientScope, Mapper } from '../claims/scopes.js';

export const pairwiseType = 'oidc-sha256-pairwise-sub-mapper';
export const isPairwise = (mapper: Mapper) => mapper.protocolMapper === pairwiseType;

export function pairwiseConfig(input: unknown, previous?: Mapper) {
  const config = { ...object(input ?? {}) };
  if (config.sectorIdentifierUri == null || config.sectorIdentifierUri === '')
    delete config.sectorIdentifierUri;
  if (config.pairwiseSubAlgorithmSalt == null || config.pairwiseSubAlgorithmSalt === '')
    config.pairwiseSubAlgorithmSalt = previous?.config.pairwiseSubAlgorithmSalt || randomUUID();
  return config;
}

function invalid(): never {
  return fail(400, 'Invalid pairwise subject configuration');
}

// Java URI.getHost preserves the spelling used in the registered URI.
function hostOf(uri: string) {
  const url = URL.parse(uri);
  const raw = /^[a-z][a-z0-9+.-]*:\/\/(\[[^\]]+\]|[^:/?#@]+)/i.exec(uri)?.[1];
  if (!url?.hostname || !raw || raw.includes('*') || raw.toLowerCase() !== url.hostname.toLowerCase())
    invalid();
  return raw;
}

function documentUrl(uri: string) {
  const url = URL.parse(uri);
  if (
    !url ||
    !['https:', 'http:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    /[#*\\\s]/.test(uri)
  )
    invalid();
  hostOf(uri);
  return url;
}

function redirects(client: Client) {
  return client.redirectUris.map((uri) =>
    uri.startsWith('/') && client.rootUrl ? client.rootUrl.replace(/\/$/, '') + uri : uri,
  );
}

function sector(client: Client, mapper: Mapper) {
  const uri = mapper.config.sectorIdentifierUri;
  if (uri) return hostOf(uri);
  const hosts = new Set(redirects(client).map(hostOf));
  if (hosts.size !== 1) invalid();
  return [...hosts][0]!;
}

function covers(entry: string, uri: string) {
  if (entry === uri) return true;
  if (!entry.endsWith('*') || entry.includes('?')) return false;
  const prefix = entry.slice(0, -1);
  const path = uri.split('?')[0]!;
  return path.startsWith(prefix) || path + '/' === prefix;
}

async function validate(dir: Directory, mapper: Mapper, clients: Client[]) {
  const uri = mapper.config.sectorIdentifierUri;
  if (!uri) {
    for (const client of clients) sector(client, mapper);
    return;
  }
  const url = documentUrl(uri);
  let data: unknown;
  try {
    data = JSON.parse(await remoteDocument(url, dir.sectorOrigins, 'application/json'));
  } catch {
    invalid();
  }
  if (!Array.isArray(data) || data.some((v) => typeof v !== 'string')) invalid();
  for (const client of clients)
    if (!redirects(client).every((uri) => data.some((entry) => covers(entry, uri)))) invalid();
}

function linked(client: Client, name: string) {
  return client.defaultClientScopes.includes(name) || client.optionalClientScopes.includes(name);
}

export async function validatePairwise(
  dir: Directory,
  owner: Client | ClientScope,
  scopes?: ClientScope[],
  oldName?: string,
) {
  if (owner.protocol !== 'openid-connect') return;
  if ('clientId' in owner) {
    const assigned = (scopes ?? (await dir.list('scope'))).filter((s) => linked(owner, s.name));
    const mappers = [...owner.protocolMappers, ...assigned.flatMap((s) => s.protocolMappers)].filter(
      isPairwise,
    );
    if (mappers.length > 1) invalid();
    if (mappers[0]) await validate(dir, mappers[0], [owner]);
  } else {
    const mappers = owner.protocolMappers.filter(isPairwise);
    if (!mappers.length) return;
    if (mappers.length > 1) invalid();
    const clients = (await dir.list('client')).filter((c) => linked(c, oldName ?? owner.name));
    const others = (await dir.list('scope')).filter(
      (s) => s.id !== owner.id && s.protocolMappers.some(isPairwise),
    );
    if (clients.some((c) => c.protocolMappers.some(isPairwise) || others.some((s) => linked(c, s.name))))
      invalid();
    await validate(dir, mappers[0]!, clients);
  }
}

export function pairwiseSubject(client: Client, mappers: Mapper[], userId: string) {
  const mapper = mappers.find(isPairwise);
  if (!mapper) return;
  if (mappers.some((m) => m !== mapper && isPairwise(m))) invalid();
  const salt = mapper.config.pairwiseSubAlgorithmSalt;
  if (!salt) invalid();
  const hash = createHash('sha256').update(sector(client, mapper)).update(userId).update(salt).digest();
  // Keycloak formats the digest with Java UUID.nameUUIDFromBytes (version 3, no namespace).
  const bytes = createHash('md5').update(hash).digest();
  bytes[6] = (bytes[6]! & 15) | 0x30;
  bytes[8] = (bytes[8]! & 63) | 0x80;
  const hex = bytes.toString('hex');
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
}
