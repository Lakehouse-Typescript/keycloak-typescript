import { claimPath } from '../claims/claim-mapping.js';
import { randomUUID } from 'node:crypto';
import { fail, string } from '../http.js';
import type { Data, Directory, User } from '../model.js';
import type { Provider } from '../providers/providers.js';

export interface BrokerMapper {
  id: string;
  name: string;
  identityProviderMapper: string;
  config: Record<string, string>;
}
export async function brokerMappers(dir: Directory, p: Provider): Promise<BrokerMapper[]> {
  const rows = await dir
    .db('identity_provider_mappers')
    .where({ provider_id: p.internalId })
    .orderBy('name')
    .select('data');
  return rows.map((row) => JSON.parse(row.data));
}
function target(p: Provider, m: BrokerMapper) {
  if (m.identityProviderMapper !== (p.providerId === 'saml' ? 'saml' : 'oidc') + '-username-idp-mapper')
    return;
  const value = m.config.target;
  return value === 'BROKER_ID' || value === 'BROKER_USERNAME' ? value : 'LOCAL';
}
function template(p: Provider, mapper: BrokerMapper) {
  return (
    mapper.config.template ??
    (p.providerId === 'saml' ? '${ALIAS}.${NAMEID}' : '${ALIAS}.${CLAIM.preferred_username}')
  );
}
export async function checkTemplateChange(
  dir: Directory,
  p: Provider,
  previous?: BrokerMapper,
  next?: BrokerMapper,
) {
  const after = next && target(p, next);
  if (after && next) {
    string(template(p, next), 'username template', 4096);
    const others = await brokerMappers(dir, p);
    if (others.some((m) => m.id !== previous?.id && target(p, m) === after))
      fail(409, 'A username mapper already sets this target');
  }
  const before = previous && target(p, previous);
  if (before !== 'BROKER_ID' && after !== 'BROKER_ID') return;
  if (before === after && previous && next && template(p, previous) === template(p, next)) return;
  if (await dir.db('federated_identities').where({ provider_id: p.internalId }).first())
    fail(400, 'Use a new provider to change the ID template of linked identities');
}

export function claimValue(claims: Data, path: string) {
  let value: unknown = claims;
  for (const part of claimPath(path)) {
    if (!value || typeof value !== 'object' || !Object.hasOwn(value, part)) return;
    value = (value as Data)[part];
  }
  return value;
}

export function samlValues(claims: Data, key: string | undefined): string[] | undefined {
  if (!key || !Array.isArray(claims.samlAttributes)) return;
  const values = claims.samlAttributes
    .filter((a) => a.name === key || a.friendly === key)
    .flatMap((a) => a.values);
  return values.length ? values : undefined;
}
function textValue(value: unknown): string {
  if (Array.isArray(value)) {
    if (value.length === 1) return textValue(value[0]);
    return '[' + value.map(textValue).join(', ') + ']';
  }
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean')
    return String(value);
  return fail(400, 'Missing or unsupported username template value');
}
function expand(p: Provider, m: BrokerMapper, claims: Data) {
  const input = string(template(p, m), 'username template', 4096);
  const saml = p.providerId === 'saml';
  const result = input.replace(/\$\{([^}]+)\}/g, (_, expression: string) => {
    const [name, transform] = expression.split('|').map((v) => v.trim());
    let value: string;
    if (name === 'ALIAS') value = p.alias;
    else if (name === 'UUID') value = randomUUID();
    else if (saml && name === 'NAMEID') value = textValue(claims.samlNameID);
    else if (saml && name?.startsWith('ATTRIBUTE.'))
      value = textValue(samlValues(claims, name.slice(10))?.[0]);
    else if (!saml && name?.startsWith('CLAIM.')) value = textValue(claimValue(claims, name.slice(6)));
    else return fail(400, 'Unknown username template variable');
    if (!value.trim()) fail(400, 'Empty username template value');
    if (transform === 'lowercase') return value.toLowerCase();
    if (transform === 'uppercase') return value.toUpperCase();
    if (transform === 'localpart' && value.includes('@')) return value.slice(0, value.lastIndexOf('@'));
    return value;
  });
  return string(result, 'mapped username');
}
export function mapperMode(p: Provider, m: BrokerMapper) {
  const mode = m.config.syncMode;
  return (mode && mode !== 'INHERIT' ? mode : p.config.syncMode) || 'LEGACY';
}
export function brokerNames(p: Provider, mappers: BrokerMapper[], claims: Data, identity = claims) {
  const source = string(claims.sub, 'subject');
  let subject = source;
  let username = string(identity.preferred_username || identity.email || p.alias + '.' + subject, 'username');
  let local: string | undefined,
    syncLocal = false;
  for (const mapper of mappers) {
    switch (target(p, mapper)) {
      case 'BROKER_ID':
        subject = expand(p, mapper, claims);
        break;
      case 'BROKER_USERNAME':
        username = expand(p, mapper, claims);
        break;
      case 'LOCAL':
        local = expand(p, mapper, claims);
        syncLocal = mapperMode(p, mapper) === 'FORCE';
        break;
    }
  }
  if (p.config.caseSensitiveOriginalUsername !== 'true') username = username.toLowerCase();
  return { source, subject, username, local: local ?? username, syncLocal };
}

export function mappedAttributes(
  mappers: BrokerMapper[],
  p: Provider,
  claims: Data,
  target: Data,
  existing?: Pick<User, 'attributes'>,
  removed?: Set<string>,
) {
  const attributes: Record<string, string[]> = { ...existing?.attributes };
  for (const mapper of mappers) {
    const { identityProviderMapper: kind, config } = mapper;
    if (existing && mapperMode(p, mapper) !== 'FORCE') continue;
    const key = kind === 'hardcoded-attribute-idp-mapper' ? config.attribute : config['user.attribute'];
    if (
      !key ||
      !/^[-.\w]+$/.test(key) ||
      key.startsWith('kc.') ||
      ['__proto__', 'constructor', 'prototype'].includes(key)
    )
      continue;
    let value: unknown;
    if (kind === 'oidc-user-attribute-idp-mapper' && p.providerId !== 'saml' && config.claim) {
      value = claimValue(claims, config.claim);
    } else if (kind === 'saml-user-attribute-idp-mapper' && p.providerId === 'saml')
      value = samlValues(claims, config['attribute.name'] || config['attribute.friendly.name']);
    else if (kind === 'hardcoded-attribute-idp-mapper') value = config['attribute.value'];
    else continue;
    if (value == null) {
      delete attributes[key];
      removed?.add(key);
      continue;
    }
    const items = Array.isArray(value) ? value : [value];
    if (!items.every((v) => ['string', 'number', 'boolean'].includes(typeof v))) continue;
    if (['firstName', 'lastName', 'email', 'username'].includes(key)) {
      if (items.length && items[0] !== '') target[key] = string(String(items[0]), key);
    } else {
      attributes[key] = items.map(String);
      removed?.delete(key);
    }
  }
  return attributes;
}
