import { isIP } from 'node:net';
import {
  Client,
  AndFilter,
  EqualityFilter,
  ExtensibleFilter,
  FilterParser,
  type Entry,
  type Filter,
  type SearchOptions,
} from 'ldapts';
import type { Directory } from '../model.js';
import { fail } from '../http.js';
import {
  roleMapper,
  accountControl,
  binaryMapper,
  idAttribute,
  guidFormat,
  usernameAttribute,
  groupAttributes,
  type Component,
  attributeMapper,
  fullNameMapper,
  membershipUserAttribute,
  membershipObjectClass,
  endpoint,
  value,
  type Provider,
} from './ldap-config.js';

export async function connection<T>(
  dir: Directory,
  p: Provider,
  work: (client: Client) => Promise<T>,
  user?: { dn: string; password: string },
) {
  const url = endpoint(value(p, 'connectionUrl'));
  if (!dir.ldap?.endpoints.has(url) || value(p, 'enabled', 'true') !== 'true')
    fail(400, 'Directory is not enabled for this server');
  const host = new URL(url).hostname.replace(/^\[|\]$/g, '');
  const tls = {
    rejectUnauthorized: true,
    ...(!isIP(host) ? { servername: host } : {}),
    ...(dir.ldap.ca?.length ? { ca: [...dir.ldap.ca] } : {}),
  };
  const client = new Client({
    url,
    connectTimeout: Number(value(p, 'connectionTimeout', '5000')),
    timeout: Number(value(p, 'readTimeout', '10000')),
    ...(url.startsWith('ldaps:') ? { tlsOptions: tls } : {}),
  });
  try {
    if (value(p, 'startTls') === 'true') await client.startTLS(tls);
    if (user) {
      if (!user.password || !user.dn) fail(400, 'Invalid directory identity');
      await client.bind(user.dn, user.password);
    } else if (value(p, 'authType', 'simple') === 'simple') {
      if (!value(p, 'bindDn') || !value(p, 'bindCredential')) fail(400, 'Missing directory credentials');
      await client.bind(value(p, 'bindDn'), value(p, 'bindCredential'));
    }
    return await work(client);
  } finally {
    await client.unbind().catch(() => undefined);
  }
}
export function equal(attribute: string, value: string) {
  return new EqualityFilter({ attribute, value });
}
// LDAP attribute names are case-insensitive. ldapts uses includes() on this list before
// returning the original bytes. UTF-8 decoding can discard a leading byte order mark.
export class BinaryAttributes extends Array<string> {
  override includes(name: string, fromIndex?: number) {
    return super.includes(name.toLowerCase(), fromIndex);
  }
}
export function search(p: Provider, extra?: Filter): SearchOptions {
  const filters: Filter[] = value(p, 'userObjectClasses', 'inetOrgPerson')
    .split(/[,\s]+/)
    .filter(Boolean)
    .map((c) => equal('objectClass', c));
  if (value(p, 'customUserSearchFilter'))
    filters.push(FilterParser.parseString(value(p, 'customUserSearchFilter')));
  if (extra) filters.push(extra);
  const attributes = [
    usernameAttribute(p),
    idAttribute(p),
    ...(accountControl(p) ? ['userAccountControl'] : []),
    ...p.mappers.flatMap((m) => {
      // Live binary fields can be large. Only profile validation needs the payload.
      if (binaryMapper(m)) return [];
      if (m.providerId === fullNameMapper) return [value(m, 'ldap.full.name.attribute')];
      const attr =
        m.providerId === attributeMapper ? value(m, 'ldap.attribute') : membershipUserAttribute(p, m);
      return attr ? [attr] : [];
    }),
  ];
  const binary = p.mappers.filter(binaryMapper).map((m) => value(m, 'ldap.attribute'));
  if (guidFormat(p)) binary.push(idAttribute(p));
  return {
    explicitBufferAttributes: BinaryAttributes.from(binary, (name) => name.toLowerCase()),
    attributes: [...new Set(attributes)],
    filter: new AndFilter({ filters }),
    derefAliases: 'never',
    scope: value(p, 'searchScope', '1') === '2' ? 'sub' : 'one',
  };
}
function rawValues(entry: Entry, attribute: string): (Buffer | string)[] {
  const key = Object.keys(entry).find((k) => k.toLowerCase() === attribute.toLowerCase());
  const raw = key ? entry[key] : undefined;
  return Array.isArray(raw) ? raw : raw === undefined ? [] : [raw];
}
export function values(entry: Entry, attribute: string) {
  return rawValues(entry, attribute).map((v) => v.toString());
}

// AD stores the first three GUID fields in little-endian order. The conversion is its own inverse.
function guidBytes(bytes: Buffer, format: 'ad' | 'edirectory') {
  if (format === 'ad') {
    bytes.subarray(0, 4).swap32();
    bytes.subarray(4, 8).swap16();
  }
  return bytes;
}
function guid(bytes: Buffer, format: 'ad' | 'edirectory') {
  const hex = guidBytes(bytes, format).toString('hex');
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
}
export function directoryId(p: Provider, entry: Entry) {
  const list = rawValues(entry, idAttribute(p));
  const raw = list[0];
  if (list.length !== 1 || !raw) fail(400, 'Expected a single directory identifier');
  const format = guidFormat(p);
  if (!format) {
    const id = raw.toString();
    if (!id || (Buffer.isBuffer(raw) && !Buffer.from(id).equals(raw)))
      fail(400, 'Invalid directory identifier');
    return id;
  }
  const bytes = Buffer.from(raw);
  if (bytes.length !== 16) fail(400, 'Expected a 16-byte directory GUID');
  return guid(bytes, format);
}
export function isGuid(id: string) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);
}
export function idFilter(p: Provider, id: string) {
  const attribute = idAttribute(p);
  const format = guidFormat(p);
  if (!format) return equal(attribute, id);
  if (!isGuid(id)) fail(400, 'Invalid directory GUID');
  return new EqualityFilter({
    attribute,
    value: guidBytes(Buffer.from(id.replaceAll('-', ''), 'hex'), format),
  });
}
export function mappedValues(p: Provider, entry: Entry, mapper: Component) {
  const attr = value(mapper, 'ldap.attribute');
  if (!binaryMapper(mapper)) return values(entry, attr);
  const decoder = value(mapper, 'binary.attribute.decoder', 'auto');
  const asGuid =
    decoder === 'uuid' || (decoder === 'auto' && attr.toLowerCase() === idAttribute(p).toLowerCase());
  const format = asGuid && guidFormat(p);
  return rawValues(entry, attr).map((raw) => {
    const bytes = Buffer.from(raw);
    return format && bytes.length === 16 ? guid(bytes, format) : bytes.toString('base64');
  });
}
export function accountEnabled(entry: Entry) {
  const flags = values(entry, 'userAccountControl')[0] ?? '0';
  if (!/^-?[0-9]{1,19}$/.test(flags)) fail(400, 'Invalid userAccountControl');
  return !(BigInt(flags) & 2n);
}

export async function* pages(
  client: Client,
  p: Provider,
  dn: string,
  query: SearchOptions,
  limit = Infinity,
) {
  if (value(p, 'pagination', 'true') === 'true')
    yield* client.searchPaginated(dn, {
      ...query,
      paged: { pageSize: Math.min(limit, Number(value(p, 'batchSizeForSync', '1000'))) },
    });
  else yield await client.search(dn, query);
}

export function dnKey(dn: string) {
  return dn.replace(/(?<!\\),\s+/g, ',').toLowerCase();
}
// LDAP_MATCHING_RULE_IN_CHAIN evaluates linked DNs on the directory server.
export function inChain(attribute: string, dn: string) {
  return new ExtensibleFilter({ matchType: attribute, rule: '1.2.840.113556.1.4.1941', value: dn });
}
export function memberAttr(m: Component) {
  return value(m, 'membership.ldap.attribute', 'member');
}
export function nameAttr(m: Component) {
  return value(
    m,
    m.providerId === roleMapper ? 'role.name.ldap.attribute' : 'group.name.ldap.attribute',
    'cn',
  );
}
export async function loadMemberships(
  client: Client,
  p: Provider,
  m: Component,
  extra?: Filter,
  members = false,
) {
  const role = m.providerId === roleMapper;
  const filters: Filter[] = value(
    m,
    role ? 'role.object.classes' : 'group.object.classes',
    membershipObjectClass(p),
  )
    .split(/[,\s]+/)
    .filter(Boolean)
    .map((c) => equal('objectClass', c));
  const custom = value(m, role ? 'roles.ldap.filter' : 'groups.ldap.filter');
  if (custom) filters.push(FilterParser.parseString(custom));
  if (extra) filters.push(extra);
  const attributes = [nameAttr(m), ...(role ? [] : groupAttributes(m))];
  if (members) attributes.push(memberAttr(m));
  const entries: Entry[] = [];
  for await (const page of pages(client, p, value(m, role ? 'roles.dn' : 'groups.dn'), {
    filter: new AndFilter({ filters }),
    derefAliases: 'never',
    attributes: [...new Set(attributes)],
    scope: value(p, 'searchScope', '1') === '2' ? 'sub' : 'one',
  })) {
    if (page.searchReferences.length) fail(400, 'Incomplete LDAP membership search');
    entries.push(...page.searchEntries);
  }
  return entries;
}
