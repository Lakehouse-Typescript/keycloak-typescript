import { isDeepStrictEqual } from 'node:util';
import { globalTypes, extended } from './client-type-catalog.js';
import { fail, HttpError, object, string, strings } from '../http.js';
import type { Client, Data, Directory, Realm } from '../model.js';

interface Property {
  applicable: boolean;
  value?: string | number | boolean | string[];
}
export interface ClientType {
  name: string;
  provider: string;
  parent?: string;
  config: Record<string, Property>;
}
const fallback: Record<string, Property['value'] | null> = {
  standardFlowEnabled: false,
  bearerOnly: false,
  consentRequired: false,
  directAccessGrantsEnabled: false,
  alwaysDisplayInConsole: false,
  frontchannelLogout: false,
  implicitFlowEnabled: false,
  protocol: null,
  publicClient: false,
  redirectUris: [],
  serviceAccountsEnabled: false,
  webOrigins: [],
  fullScopeAllowed: false,
  nodeReRegistrationTimeout: -1,
};
export class ClientTypeError extends HttpError {
  constructor(
    message: string,
    readonly params: string[] = [],
  ) {
    super(400, message);
  }
}

function property(key: string, input: unknown): Property {
  const { applicable, value } = object(input);
  if (typeof applicable !== 'boolean')
    fail(400, "Invalid configuration of 'applicable' property on client type");
  if (value == null) return { applicable };
  if (!applicable) fail(400, 'Invalid configuration of property on client type');
  if (
    /private[._-]?key|password|secret|api[._-]?key|credential/i.test(key) ||
    /-----BEGIN [^-]*PRIVATE KEY-----/.test(JSON.stringify(value))
  )
    fail(400, 'Keep credentials outside client type configuration');
  if (Object.hasOwn(fallback, key)) {
    const base = fallback[key];
    if (Array.isArray(base)) return { applicable, value: [...new Set(strings(value))] };
    if (
      key === 'protocol'
        ? value !== 'openid-connect' && value !== 'saml' && value !== 'docker-v2'
        : key === 'nodeReRegistrationTimeout'
          ? typeof value !== 'number' || !Number.isInteger(value) || value < -1 || value > 2147483647
          : typeof value !== 'boolean'
    )
      fail(400, 'Invalid client type value for ' + key);
  } else if (Object.hasOwn(extended, key) && typeof value !== 'string')
    fail(400, 'Expected a string client attribute');
  if (typeof value !== 'string' && typeof value !== 'boolean' && typeof value !== 'number')
    fail(400, 'Invalid client type value');
  return { applicable, value };
}
function resolve(types: ClientType[], name: string) {
  const byName = new Map([...globalTypes, ...types].map((t) => [t.name, t]));
  let current: string | undefined = name;
  const seen = new Set<string>();
  const options = new Map<string, Property>();
  while (current) {
    if (seen.has(current)) fail(400, 'Circular client type inheritance');
    seen.add(current);
    const type: ClientType | undefined = byName.get(current);
    if (!type) throw new ClientTypeError('Client type not found.');
    for (const [key, setting] of Object.entries(type.config))
      if (!options.has(key)) options.set(key, setting);
    current = type.parent;
  }
  return options;
}
function parse(input: unknown): ClientType[] {
  const raw = object(input)['client-types'];
  if (!Array.isArray(raw) || raw.length > 1024) fail(400, 'Expected client-types array');
  const names = new Set(globalTypes.map((t) => t.name));
  const types = raw.map((item): ClientType => {
    const row = object(item),
      name = string(row.name, 'client type name');
    if (row.provider !== 'default') fail(400, 'Did not find client type provider');
    if (names.has(name)) fail(400, 'Duplicated client type name');
    names.add(name);
    const config: Record<string, Property> = Object.create(null);
    for (const [k, v] of Object.entries(object(row.config))) {
      if (['__proto__', 'constructor', 'prototype'].includes(k)) fail(400, 'Invalid property name');
      config[string(k, 'client type property')] = property(k, v);
    }
    return {
      name,
      provider: 'default',
      ...(row.parent == null ? {} : { parent: string(row.parent, 'parent type') }),
      config,
    };
  });
  for (const t of types) resolve(types, t.name);
  return types;
}
function decode(value: unknown) {
  if (typeof value !== 'string') fail(400, 'Expected client types JSON');
  try {
    return JSON.parse(value);
  } catch {
    fail(400, 'Invalid client types JSON');
  }
}
function local(realm: Realm): ClientType[] {
  const json = realm.attributes?.['client-types'];
  return json ? decode(json)['client-types'] : [];
}
export function typeView(realm: Realm) {
  return { 'client-types': local(realm), 'global-client-types': globalTypes };
}
function encoded(types: ClientType[]) {
  return JSON.stringify({ 'client-types': types });
}
export function importedTypes(input: Data, enabled: boolean) {
  const value = object(input.attributes ?? {})['client-types'];
  if (value == null) return {};
  if (!enabled) fail(400, 'Enable client-types to import typed clients');
  return { attributes: { 'client-types': encoded(parse(decode(value))) } };
}

export function typedInput(realm: Realm, body: Data, existing?: Client) {
  if (existing && existing.type !== (body.type ?? undefined))
    throw new ClientTypeError('Not supported to change client type');
  if (body.type == null) return body;
  const type = string(body.type, 'client type');
  const settings = resolve(local(realm), type);
  const result = { ...body };
  const attributes = { ...object(body.attributes ?? {}) };
  const conflicts: string[] = [];
  for (const [key, prop] of settings) {
    const simple = Object.hasOwn(fallback, key);
    if (!simple && !Object.hasOwn(extended, key)) continue;
    const target = simple ? result : attributes;
    const value = prop.applicable ? prop.value : simple ? fallback[key] : extended[key];
    if (value === undefined) continue;
    if (prop.applicable && Object.hasOwn(target, key) && !isDeepStrictEqual(target[key], value))
      conflicts.push(key);
    target[key] = value;
  }
  if (conflicts.length)
    throw new ClientTypeError(
      'Cannot change property of client as it is not allowed by the specified client type.',
      conflicts,
    );
  if (Object.keys(attributes).length) result.attributes = attributes;
  return result;
}

export async function replaceTypes(dir: Directory, input: unknown) {
  const types = parse(input);
  const before = local(dir.realm);
  const attributes = { ...dir.realm.attributes, 'client-types': encoded(types) };
  const row = await dir.db('realms').where({ id: dir.realm.id }).forUpdate().first('settings');
  await dir
    .db('realms')
    .where({ id: dir.realm.id })
    .update({ settings: JSON.stringify({ ...JSON.parse(row.settings), attributes }) });
  dir.realm.attributes = attributes;
  // Apply changes under the same locks as client writes so token grants see a consistent configuration.
  const clients = await dir.table('client').orderBy('id').forUpdate().select('data');
  for (const record of clients) {
    const client: Client = JSON.parse(record.data);
    if (!client.type || isDeepStrictEqual(resolve(before, client.type), resolve(types, client.type)))
      continue;
    await dir.client({ type: client.type }, client, { source: 'ByAuthenticatedUser' });
  }
}
