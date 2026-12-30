import { randomUUID } from 'node:crypto';
import { FilterParser } from 'ldapts';
import { fail, object, string, strings } from '../http.js';
import type { Data, Directory } from '../model.js';

export const storageType = 'org.keycloak.storage.UserStorageProvider';
export const mapperType = 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper';
export const fixedRoleMapper = 'hardcoded-ldap-role-mapper';
export const fixedGroupMapper = 'hardcoded-ldap-group-mapper';
export const roleMapper = 'role-ldap-mapper';
export const groupMapper = 'group-ldap-mapper';
export const fullNameMapper = 'full-name-ldap-mapper';
export const fixedAttributeMapper = 'hardcoded-attribute-mapper';
export const attributeMapper = 'user-attribute-ldap-mapper';
export const accountControlMapper = 'msad-user-account-control-mapper';
const decoders = ['auto', 'base64', 'uuid'];
const mask = '**********';
type Config = Record<string, string[]>;
export interface Component {
  id: string;
  parentId: string;
  name: string;
  providerType: string;
  providerId: string;
  config: Config;
}
export interface Provider extends Component {
  mappers: Component[];
}
export interface LdapAccess {
  endpoints: ReadonlySet<string>;
  ca?: readonly (string | Buffer)[];
}
const properties = (names: string[], booleans: string[], defaults: Record<string, string> = {}) =>
  names.map((name) => ({
    name,
    type: name === 'bindCredential' ? 'Password' : booleans.includes(name) ? 'boolean' : 'String',
    ...(defaults[name] !== undefined ? { defaultValue: defaults[name] } : {}),
    secret: name === 'bindCredential',
    required: false,
    readOnly: false,
  }));
const bools = [
  'removeInvalidUsersEnabled',
  'importEnabled',
  'syncRegistrations',
  'startTls',
  'trustEmail',
  'pagination',
  'connectionPooling',
];
export const storageTypes = [
  {
    id: 'ldap',
    helpText: '',
    metadata: { synchronizable: true },
    properties: properties(
      [
        'editMode',
        'importEnabled',
        'removeInvalidUsersEnabled',
        'syncRegistrations',
        'vendor',
        'usernameLDAPAttribute',
        'rdnLDAPAttribute',
        'uuidLDAPAttribute',
        'userObjectClasses',
        'connectionUrl',
        'usersDn',
        'authType',
        'startTls',
        'bindDn',
        'bindCredential',
        'customUserSearchFilter',
        'searchScope',
        'trustEmail',
        'connectionPooling',
        'connectionTimeout',
        'readTimeout',
        'pagination',
        'referral',
      ],
      bools,
      {
        editMode: 'READ_ONLY',
        importEnabled: 'true',
        removeInvalidUsersEnabled: 'true',
        authType: 'simple',
        searchScope: '1',
        pagination: 'true',
        syncRegistrations: 'false',
        trustEmail: 'false',
        connectionPooling: 'false',
      },
    ).map((field) =>
      field.name === 'editMode' ? { ...field, type: 'List', options: ['READ_ONLY', 'UNSYNCED'] } : field,
    ),
  },
];
const groupStrategies = [
  'LOAD_GROUPS_BY_MEMBER_ATTRIBUTE',
  'GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE',
  'LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY',
];
const roleStrategies = [
  'LOAD_ROLES_BY_MEMBER_ATTRIBUTE',
  'GET_ROLES_FROM_USER_MEMBEROF_ATTRIBUTE',
  'LOAD_ROLES_BY_MEMBER_ATTRIBUTE_RECURSIVELY',
];
export function membershipObjectClass(p: Provider) {
  return value(p, 'vendor') === 'ad' ? 'group' : 'groupOfNames';
}
function membershipFields(role: boolean, provider: Provider) {
  const strategies = role ? roleStrategies : groupStrategies;
  const fields = role
    ? [
        'roles.dn',
        'role.name.ldap.attribute',
        'role.object.classes',
        'roles.ldap.filter',
        'use.realm.roles.mapping',
        'client.id',
      ]
    : [
        'groups.dn',
        'groups.path',
        'group.name.ldap.attribute',
        'group.object.classes',
        'groups.ldap.filter',
        'preserve.group.inheritance',
        'ignore.missing.groups',
        'drop.non.existing.groups.during.sync',
        'mapped.group.attributes',
      ];
  const options: Record<string, string[]> = {
    mode: ['READ_ONLY', 'IMPORT'],
    'membership.attribute.type': ['DN', 'UID'],
    'user.roles.retrieve.strategy': value(provider, 'vendor') === 'ad' ? strategies : strategies.slice(0, 2),
  };
  return properties(
    [
      ...fields,
      'membership.ldap.attribute',
      'membership.attribute.type',
      'membership.user.ldap.attribute',
      'mode',
      'user.roles.retrieve.strategy',
      'memberof.ldap.attribute',
    ],
    [
      'use.realm.roles.mapping',
      'preserve.group.inheritance',
      'ignore.missing.groups',
      'drop.non.existing.groups.during.sync',
    ],
    {
      'groups.path': '/',
      'group.name.ldap.attribute': 'cn',
      'group.object.classes': membershipObjectClass(provider),
      'role.name.ldap.attribute': 'cn',
      'role.object.classes': membershipObjectClass(provider),
      'use.realm.roles.mapping': 'true',
      'membership.ldap.attribute': 'member',
      'membership.attribute.type': 'DN',
      'membership.user.ldap.attribute': usernameAttribute(provider),
      'preserve.group.inheritance': 'false',
      'drop.non.existing.groups.during.sync': 'false',
      mode: 'READ_ONLY',
      'user.roles.retrieve.strategy': strategies[0]!,
      'memberof.ldap.attribute': 'memberOf',
    },
  ).map((field) => ({
    ...field,
    required: ['roles.dn', 'groups.dn', 'mode'].includes(field.name),
    ...(options[field.name] ? { type: 'List', options: options[field.name] } : {}),
    ...(field.name === 'client.id' ? { type: 'ClientList' } : {}),
  }));
}
export function usernameAttribute(p: Component) {
  return value(p, 'usernameLDAPAttribute', value(p, 'vendor') === 'ad' ? 'cn' : 'uid');
}
export function rdnAttribute(p: Component) {
  const username = usernameAttribute(p);
  return value(p, 'rdnLDAPAttribute', username.toLowerCase() === 'samaccountname' ? 'cn' : username);
}
const vendorIds = new Map([
  ['ad', 'objectGUID'],
  ['edirectory', 'guid'],
  ['rhds', 'nsuniqueid'],
  ['tivoli', 'uniqueidentifier'],
]);
export function idAttribute(p: Component) {
  return value(p, 'uuidLDAPAttribute', vendorIds.get(value(p, 'vendor')) ?? 'entryUUID');
}
export function guidFormat(p: Component) {
  const attr = idAttribute(p).toLowerCase();
  if (attr === 'objectguid') return 'ad';
  if (attr === 'guid' && value(p, 'vendor').toLowerCase() === 'edirectory') return 'edirectory';
}
export function binaryMapper(m: Component) {
  return m.providerId === attributeMapper && value(m, 'is.binary.attribute') === 'true';
}
export function accountControl(p: Provider, live = false) {
  return p.mappers.some(
    (m) =>
      m.providerId === accountControlMapper &&
      (!live || value(m, 'always.read.enabled.value.from.ldap') === 'true'),
  );
}
function timestampAttributes(p: Component) {
  return value(p, 'vendor') === 'ad'
    ? ['whenCreated', 'whenChanged']
    : ['createTimestamp', 'modifyTimestamp'];
}
export function mapperTypes(provider: Provider) {
  return [
    {
      id: attributeMapper,
      helpText: '',
      metadata: {},
      properties: properties(
        [
          'user.model.attribute',
          'ldap.attribute',
          'read.only',
          'always.read.value.from.ldap',
          'is.binary.attribute',
          'binary.attribute.decoder',
          'is.mandatory.in.ldap',
          'attribute.default.value',
        ],
        ['read.only', 'always.read.value.from.ldap', 'is.binary.attribute', 'is.mandatory.in.ldap'],
        { 'read.only': 'true', 'is.binary.attribute': 'false' },
      ).map((field) =>
        field.name === 'binary.attribute.decoder' ? { ...field, type: 'List', options: decoders } : field,
      ),
    },
    {
      id: accountControlMapper,
      metadata: {},
      helpText: 'Read account enablement from Active Directory userAccountControl.',
      properties: properties(
        ['ldap.password.policy.hints.enabled', 'always.read.enabled.value.from.ldap'],
        ['ldap.password.policy.hints.enabled', 'always.read.enabled.value.from.ldap'],
        { 'ldap.password.policy.hints.enabled': 'false', 'always.read.enabled.value.from.ldap': 'false' },
      ),
    },
    {
      id: fullNameMapper,
      helpText: 'Import first and last names from a single directory attribute.',
      metadata: {},
      properties: properties(
        ['ldap.full.name.attribute', 'read.only', 'write.only'],
        ['read.only', 'write.only'],
        {
          'ldap.full.name.attribute': 'cn',
          'read.only': 'true',
          'write.only': 'false',
        },
      ),
    },
    {
      id: fixedAttributeMapper,
      helpText: 'Set a user attribute or account flag for users of this directory.',
      metadata: {},
      properties: properties(['user.model.attribute', 'attribute.value'], []).map((field) => ({
        ...field,
        required: true,
        type: field.name === 'user.model.attribute' ? 'UserProfileAttributeList' : 'String',
      })),
    },
    {
      id: fixedRoleMapper,
      helpText: 'Assign one realm or client role to users of this provider.',
      metadata: {},
      properties: properties(['role'], []).map((field) => ({ ...field, type: 'Role', required: true })),
    },
    {
      id: fixedGroupMapper,
      helpText: 'Assign a group by its full path to users of this provider.',
      metadata: {},
      properties: properties(['group'], []).map((field) => ({ ...field, required: true })),
    },
    {
      id: groupMapper,
      helpText: 'Map directory groups into a realm group path.',
      metadata: {
        fedToKeycloakSyncSupported: true,
        fedToKeycloakSyncMessage: 'sync-ldap-groups-to-keycloak',
        keycloakToFedSyncSupported: false,
      },
      properties: membershipFields(false, provider),
    },
    {
      id: roleMapper,
      helpText: 'Map LDAP entries to realm roles or roles on a selected client.',
      metadata: {
        fedToKeycloakSyncSupported: true,
        fedToKeycloakSyncMessage: 'sync-ldap-roles-to-keycloak',
        keycloakToFedSyncSupported: false,
      },
      properties: membershipFields(true, provider),
    },
  ];
}

export function endpoint(value: string) {
  const url = URL.parse(value);
  if (
    !url ||
    !['ldap:', 'ldaps:'].includes(url.protocol) ||
    !url.hostname ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !['', '/'].includes(url.pathname) ||
    url.port === '0' ||
    !/^([a-zA-Z0-9.-]+|\[[:a-fA-F0-9]+\])$/.test(url.hostname)
  )
    fail(400, 'Expected an LDAP server URL with host and optional port');
  return (
    url.protocol +
    '//' +
    url.hostname.toLowerCase() +
    ':' +
    (url.port || (url.protocol === 'ldap:' ? '389' : '636'))
  );
}
export function value(p: Component, key: string, fallback = '') {
  return p.config[key]?.[0] || fallback;
}
function config(raw: unknown) {
  const out: Config = Object.create(null);
  for (const [k, list] of Object.entries(object(raw))) {
    const entries = strings(list);
    if (
      !/^[\w.-]{1,100}$/.test(k) ||
      entries.length > 1 ||
      entries.some((v) => v.length > 4096 || /[\0\r\n]/.test(v))
    )
      fail(400, 'Invalid LDAP configuration');
    if (entries[0]) out[k] = entries;
  }
  return out;
}
export function attribute(name: string) {
  if (
    !/^[a-zA-Z][a-zA-Z0-9-]{0,100}$/.test(name) ||
    /password|unicodepwd|authpassword|userpkcs12|privatekey|credential|secret/i.test(name)
  )
    fail(400, 'Invalid LDAP attribute');
  return name;
}
export function groupAttributes(m: Component) {
  return value(m, 'mapped.group.attributes')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map(attribute);
}
export function fromUser(m: Component) {
  return (
    value(m, 'user.roles.retrieve.strategy') ===
    (m.providerId === roleMapper ? roleStrategies[1] : groupStrategies[1])
  );
}
export function recursiveMembership(m: Component) {
  return (
    value(m, 'user.roles.retrieve.strategy') ===
    (m.providerId === roleMapper ? roleStrategies[2] : groupStrategies[2])
  );
}
export function membershipUserAttribute(p: Provider, m: Component) {
  if (m.providerId !== roleMapper && m.providerId !== groupMapper) return;
  if (fromUser(m)) return value(m, 'memberof.ldap.attribute', 'memberOf');
  if (value(m, 'membership.attribute.type') === 'UID')
    return value(m, 'membership.user.ldap.attribute', usernameAttribute(p));
}
function validateMembership(m: Component) {
  const role = m.providerId === roleMapper;
  const dn = role ? 'roles.dn' : 'groups.dn';
  const strategies = role ? roleStrategies : groupStrategies;
  string(value(m, dn), dn, 4096);
  for (const key of [
    role ? 'role.name.ldap.attribute' : 'group.name.ldap.attribute',
    'membership.ldap.attribute',
    'membership.user.ldap.attribute',
    'memberof.ldap.attribute',
  ])
    if (value(m, key)) attribute(value(m, key));
  if (
    !['READ_ONLY', 'IMPORT'].includes(value(m, 'mode')) ||
    !['DN', 'UID'].includes(value(m, 'membership.attribute.type', 'DN')) ||
    !strategies.includes(value(m, 'user.roles.retrieve.strategy', strategies[0]!))
  )
    fail(400, 'Invalid LDAP membership mode');
  if (
    !value(m, role ? 'role.object.classes' : 'group.object.classes', 'groupOfNames')
      .split(/[,\s]+/)
      .some(Boolean)
  )
    fail(400, 'Missing LDAP object classes');
  const filter = value(m, role ? 'roles.ldap.filter' : 'groups.ldap.filter');
  if (filter)
    try {
      FilterParser.parseString(filter);
    } catch {
      fail(400, 'Invalid LDAP membership filter');
    }
  if (role) {
    const realm = value(m, 'use.realm.roles.mapping');
    if (!['true', 'false'].includes(realm)) fail(400, 'Invalid role mapping target');
    if (realm === 'false') string(value(m, 'client.id'), 'client.id');
    return m;
  }
  const path = value(m, 'groups.path', '/').trim();
  if (
    !path.startsWith('/') ||
    (path !== '/' &&
      path
        .slice(1)
        .split('/')
        .some((part) => !part.trim() || part === '.' || part === '..'))
  )
    fail(400, 'Invalid LDAP groups path');
  m.config['groups.path'] = [path];
  groupAttributes(m);
  for (const key of [
    'preserve.group.inheritance',
    'ignore.missing.groups',
    'drop.non.existing.groups.during.sync',
  ])
    if (!['true', 'false'].includes(value(m, key, 'false'))) fail(400, 'Invalid LDAP group setting');
  if (value(m, 'preserve.group.inheritance') === 'true' && value(m, 'membership.attribute.type') === 'UID')
    fail(400, 'Invalid LDAP group mapping mode');
  return m;
}
const fields = ['username', 'firstName', 'lastName', 'email', 'createTimestamp', 'modifyTimestamp'];
export function newMapper(parentId: string, input: Data, old?: Component): Component {
  const c = config(input.config ?? old?.config);
  const providerId = input.providerId ?? old?.providerId;
  if (
    (providerId !== attributeMapper &&
      providerId !== accountControlMapper &&
      providerId !== fullNameMapper &&
      providerId !== fixedAttributeMapper &&
      providerId !== groupMapper &&
      providerId !== roleMapper &&
      providerId !== fixedRoleMapper &&
      providerId !== fixedGroupMapper) ||
    (old && old.providerId !== providerId) ||
    (input.parentId !== undefined && input.parentId !== parentId) ||
    (input.providerType !== undefined && input.providerType !== mapperType)
  )
    fail(400, 'Invalid LDAP mapper');
  const mapper: Component = {
    id: old?.id ?? randomUUID(),
    name: string(input.name ?? old?.name, 'mapper name'),
    parentId,
    providerId,
    providerType: mapperType,
    config: c,
  };
  if (providerId === accountControlMapper) {
    for (const flag of ['ldap.password.policy.hints.enabled', 'always.read.enabled.value.from.ldap'])
      if (!['true', 'false'].includes(value(mapper, flag, 'false')))
        fail(400, 'Invalid account control setting');
    return mapper;
  }
  if (providerId === fixedRoleMapper || providerId === fixedGroupMapper) {
    const field = providerId === fixedRoleMapper ? 'role' : 'group';
    string(value(mapper, field), field, 4096);
    return mapper;
  }
  if (providerId === fullNameMapper) {
    attribute(string(c['ldap.full.name.attribute']?.[0], 'ldap.full.name.attribute'));
    if (
      (c['read.only'] && !['true', 'false'].includes(value(mapper, 'read.only'))) ||
      value(mapper, 'write.only', 'false') !== 'false'
    )
      fail(400, 'Expected a readable full name mapper');
    return mapper;
  }
  if (providerId !== attributeMapper && providerId !== fixedAttributeMapper)
    return validateMembership(mapper);
  const target = string(c['user.model.attribute']?.[0], 'user.model.attribute');
  if (providerId === fixedAttributeMapper) {
    const fixed = string(c['attribute.value']?.[0], 'attribute.value', 4096);
    if (/^(username|email)$/i.test(target)) fail(400, 'A fixed attribute cannot identify a user');
    if (target === 'enabled' || target === 'emailVerified') {
      if (!/^(true|false)$/i.test(fixed)) fail(400, 'Expected a boolean account flag');
      return mapper;
    }
  }
  if (
    !fields.includes(target) &&
    (!/^[a-zA-Z][\w.-]{0,63}$/.test(target) ||
      /^(kc\.|ldap_|kerberos|credential|password|federationLink|enabled|emailVerified)/i.test(target))
  )
    fail(400, 'Invalid mapped user field');
  if (providerId === fixedAttributeMapper) return mapper;
  attribute(string(c['ldap.attribute']?.[0], 'ldap.attribute'));
  for (const key of [
    'always.read.value.from.ldap',
    'read.only',
    'is.mandatory.in.ldap',
    'is.binary.attribute',
  ])
    if (c[key] && !['true', 'false'].includes(value(mapper, key)))
      fail(400, 'Invalid LDAP attribute setting');
  if (value(mapper, 'read.only') === 'false') fail(400, 'Expected a read-only mapper');
  if (binaryMapper(mapper) && value(mapper, 'always.read.value.from.ldap') !== 'true')
    fail(400, 'Binary attributes require live LDAP reads');
  if (!decoders.includes(value(mapper, 'binary.attribute.decoder', 'auto')))
    fail(400, 'Invalid binary attribute decoder');
  return mapper;
}
export function unsynced(p: Component) {
  return value(p, 'editMode') === 'UNSYNCED';
}

export function directoryProfile(p: Provider) {
  const mapped = new Set(['LDAP_ID', 'LDAP_ENTRY_DN', 'username']);
  for (const mapper of p.mappers) {
    if (mapper.providerId === fullNameMapper) {
      mapped.add('firstName');
      mapped.add('lastName');
    }
    if (mapper.providerId === attributeMapper || mapper.providerId === fixedAttributeMapper)
      mapped.add(value(mapper, 'user.model.attribute'));
  }
  return { mapped, readOnly: !unsynced(p) };
}

export function fixedAttributes(p: Provider) {
  return new Map(
    p.mappers
      .filter((m) => m.providerId === fixedAttributeMapper)
      .map((m) => [value(m, 'user.model.attribute'), value(m, 'attribute.value')]),
  );
}
function defaults(p: Component) {
  const username = usernameAttribute(p);
  const cn = rdnAttribute(p).toLowerCase() === 'cn';
  const mappers = fields.map((field, i) => {
    if (field === 'firstName' && cn && username.toLowerCase() !== 'cn')
      return newMapper(p.id, {
        name: 'full name',
        providerId: fullNameMapper,
        config: {
          'ldap.full.name.attribute': ['cn'],
          'read.only': ['true'],
          'write.only': ['false'],
        },
      });
    return newMapper(p.id, {
      name: ['username', 'first name', 'last name', 'email', 'creation date', 'modify date'][i],
      providerId: attributeMapper,
      config: {
        'user.model.attribute': [field],
        'ldap.attribute': [[username, cn ? 'givenName' : 'cn', 'sn', 'mail', ...timestampAttributes(p)][i]!],
        'read.only': ['true'],
        'is.mandatory.in.ldap': [String(i < 3)],
        'always.read.value.from.ldap': [String(!unsynced(p) && i !== 0 && i !== 3)],
      },
    });
  });
  if (value(p, 'vendor') === 'ad')
    mappers.push(
      newMapper(p.id, {
        name: 'MSAD account controls',
        providerId: accountControlMapper,
        config: { 'always.read.enabled.value.from.ldap': [String(!unsynced(p))] },
      }),
    );
  return mappers;
}
export function provider(parentId: string, input: Data, old?: Provider, restore = false): Provider {
  if (
    (input.providerType ?? old?.providerType ?? storageType) !== storageType ||
    (input.providerId ?? old?.providerId) !== 'ldap' ||
    (input.parentId !== undefined && input.parentId !== parentId)
  )
    fail(400, 'Invalid LDAP provider');
  const c = config(input.config ?? old?.config);
  const p: Provider = {
    id: old?.id ?? randomUUID(),
    parentId,
    name: string(input.name ?? old?.name, 'provider name'),
    providerType: storageType,
    providerId: 'ldap',
    config: c,
    mappers: old?.mappers ?? [],
  };
  if (old?.config.removeInvalidUsersEnabled && !c.removeInvalidUsersEnabled)
    c.removeInvalidUsersEnabled = [...old.config.removeInvalidUsersEnabled];
  if (value(p, 'bindCredential') === mask) {
    if (restore) {
      delete c.bindCredential;
      c.enabled = ['false'];
    } else {
      if (
        !old ||
        !value(old, 'bindCredential') ||
        ['connectionUrl', 'bindDn', 'authType', 'startTls'].some((k) => value(p, k) !== value(old, k))
      )
        fail(400, 'Supply the directory credential for the new connection');
      c.bindCredential = [value(old, 'bindCredential')];
    }
  }
  const url = new URL(endpoint(value(p, 'connectionUrl')));
  if (
    url.protocol === 'ldap:' &&
    value(p, 'startTls') !== 'true' &&
    !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  )
    fail(400, 'Use LDAPS or StartTLS for a remote directory');
  if (url.protocol === 'ldaps:' && value(p, 'startTls') === 'true') fail(400, 'Select one LDAP TLS mode');
  for (const k of [...bools, 'enabled'])
    if (c[k] && !['true', 'false'].includes(value(p, k))) fail(400, 'Invalid LDAP option');
  if (
    !['READ_ONLY', 'UNSYNCED'].includes(value(p, 'editMode', 'READ_ONLY')) ||
    value(p, 'importEnabled', 'true') !== 'true' ||
    value(p, 'syncRegistrations') === 'true' ||
    value(p, 'allowKerberosAuthentication') === 'true' ||
    value(p, 'useKerberosForPasswordAuthentication') === 'true'
  )
    fail(400, 'Choose READ_ONLY or UNSYNCED LDAP with local imports');
  if (
    !['none', 'simple'].includes(value(p, 'authType', 'simple')) ||
    !['1', '2'].includes(value(p, 'searchScope', '1'))
  )
    fail(400, 'Invalid LDAP authentication type or search scope');
  if (
    value(p, 'enabled', 'true') === 'true' &&
    value(p, 'authType', 'simple') === 'simple' &&
    (!value(p, 'bindDn') || !value(p, 'bindCredential'))
  )
    fail(400, 'LDAP bind DN and credential required');
  string(value(p, 'usersDn'), 'usersDn', 4096);
  for (const field of ['fullSyncPeriod', 'changedSyncPeriod']) {
    const seconds = value(p, field, '-1');
    if (!/^(?:-1|[0-9]+)$/.test(seconds) || Number(seconds) > 2147483647)
      fail(400, 'Invalid LDAP synchronization period');
  }
  for (const k of ['batchSizeForSync', 'connectionTimeout', 'readTimeout', 'priority'])
    if (
      c[k] &&
      (!/^\d+$/.test(value(p, k)) ||
        Number(value(p, k)) > (k === 'batchSizeForSync' ? 10000 : 60000) ||
        (k !== 'priority' && Number(value(p, k)) === 0))
    )
      fail(400, 'Invalid LDAP limit');
  attribute(usernameAttribute(p));
  attribute(idAttribute(p));
  if (c.rdnLDAPAttribute) attribute(value(p, 'rdnLDAPAttribute'));
  if (c.customUserSearchFilter)
    try {
      FilterParser.parseString(value(p, 'customUserSearchFilter'));
    } catch {
      fail(400, 'Invalid LDAP search filter');
    }
  if (!old) p.mappers = defaults(p);
  else if (usernameAttribute(old) !== usernameAttribute(p))
    for (const m of p.mappers)
      if (m.providerId === attributeMapper && value(m, 'user.model.attribute') === 'username')
        m.config['ldap.attribute'] = [usernameAttribute(p)];
  return p;
}
export function publicProvider({ mappers: _, ...p }: Provider): Component {
  return { ...p, config: { ...p.config, ...(value(p, 'bindCredential') ? { bindCredential: [mask] } : {}) } };
}
export async function providers(dir: Directory, lock = false): Promise<Provider[]> {
  const query = dir.db('ldap_providers').where({ realm: dir.realm.id }).orderBy('name');
  if (lock) query.forUpdate();
  const items: Provider[] = (await query.select('data')).map((r) => JSON.parse(r.data));
  return items.sort((a, b) => Number(value(a, 'priority')) - Number(value(b, 'priority')));
}
export function schedule(p: Provider, start: number, pendingFull?: number | null) {
  const due = (field: string) => {
    const period = Number(value(p, field, '-1'));
    return period > 0 && value(p, 'enabled', 'true') === 'true' ? start + period * 1000 : null;
  };
  const next_full = pendingFull ?? due('fullSyncPeriod');
  const next_changed = due('changedSyncPeriod');
  const next_due =
    next_full && next_changed ? Math.min(next_full, next_changed) : (next_full ?? next_changed);
  return { next_full, next_changed, next_due };
}
export async function saveProvider(
  dir: Directory,
  p: Provider,
  mode: 'create' | 'update' | 'replace' = 'update',
) {
  const data = { name: p.name, data: JSON.stringify(p), ...schedule(p, Date.now()) };
  if (mode === 'create') await dir.db('ldap_providers').insert({ id: p.id, realm: dir.realm.id, ...data });
  else
    await dir
      .db('ldap_providers')
      .where({ id: p.id, realm: dir.realm.id })
      .update(mode === 'replace' ? { ...data, last_sync: null } : data);
}
export async function exportLdap(dir: Directory, offline = false) {
  const list = await providers(dir);
  return list.length
    ? {
        [storageType]: list.map((p) => ({
          id: p.id,
          name: p.name,
          providerId: 'ldap',
          config: offline ? p.config : publicProvider(p).config,
          subComponents: {
            [mapperType]: p.mappers.map(({ id, name, providerId, config }) => ({
              id,
              name,
              providerId,
              config,
            })),
          },
        })),
      }
    : {};
}
export async function restoreLdap(dir: Directory, raw: unknown) {
  if (raw === undefined) return;
  if (!Array.isArray(raw)) fail(400, 'Expected user storage components');
  for (const item of raw) {
    const data = object(item);
    const p = provider(dir.realm.id, data, undefined, true);
    const children = object(data.subComponents ?? {})[mapperType];
    if (Array.isArray(children))
      p.mappers = children
        .filter((m) => object(m).providerId !== 'kerberos-principal-attribute-mapper')
        .map((m) => newMapper(p.id, object(m)));
    await saveProvider(dir, p, 'create');
  }
}
