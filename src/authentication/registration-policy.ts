import { randomUUID } from 'node:crypto';
import type { DB } from '../database.js';
import type { Data, Directory } from '../model.js';
import { fail, found, object, string, strings } from '../http.js';

export const registrationPolicyType =
  'org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy';
type Config = Record<string, string[]>;
export interface RegistrationPolicy {
  id: string;
  name: string;
  providerId: string;
  providerType: string;
  parentId: string;
  subType: 'authenticated' | 'anonymous';
  config: Config;
}
const mappers = [
  'oidc-address-mapper',
  'oidc-usermodel-property-mapper',
  'oidc-full-name-mapper',
  'oidc-sha256-pairwise-sub-mapper',
  'oidc-usermodel-attribute-mapper',
  'saml-user-attribute-mapper',
  'saml-user-property-mapper',
  'saml-role-list-mapper',
];
const common: [string, string, Config][] = [
  ['scope', 'Full Scope Disabled', {}],
  ['allowed-client-templates', 'Allowed Client Scopes', { 'allow-default-scopes': ['true'] }],
  ['allowed-protocol-mappers', 'Allowed Protocol Mapper Types', { 'allowed-protocol-mapper-types': mappers }],
  ['registration-web-origins', 'Allowed Registration Web Origins', {}],
  ['default-roles', 'Default Roles Disabled', {}],
];
const anonymous: [string, string, Config][] = [
  [
    'trusted-hosts',
    'Trusted Hosts',
    { 'host-sending-registration-request-must-match': ['true'], 'client-uris-must-match': ['true'] },
  ],
  ['consent-required', 'Consent Required', {}],
  ['max-clients', 'Max Clients Limit', { 'max-clients': ['200'] }],
];
const providers = new Set([...common, ...anonymous].map(([id]) => id).concat('client-disabled'));
function policy(parentId: string, body: Data, existing?: RegistrationPolicy): RegistrationPolicy {
  const name = string(body.name ?? existing?.name, 'name');
  const providerId = string(body.providerId ?? existing?.providerId, 'providerId');
  const subType = body.subType ?? existing?.subType;
  if (
    !providers.has(providerId) ||
    (existing && providerId !== existing.providerId) ||
    (body.providerType !== undefined && body.providerType !== registrationPolicyType) ||
    (body.parentId !== undefined && body.parentId !== parentId) ||
    (subType !== 'authenticated' && subType !== 'anonymous')
  )
    fail(400, 'Invalid registration policy');
  const raw = object(body.config ?? existing?.config ?? {});
  const config: Config = Object.fromEntries(
    Object.entries(raw).map(([field, values]) => [field, strings(values)]),
  );
  const limit = config['max-clients'];
  if (limit && (limit.length !== 1 || !/^\d{1,9}$/.test(limit[0]!))) fail(400, 'Invalid client limit');
  for (const key of [
    'allow-default-scopes',
    'host-sending-registration-request-must-match',
    'client-uris-must-match',
  ]) {
    const flags = config[key];
    if (flags && (flags.length !== 1 || !['true', 'false'].includes(flags[0]!)))
      fail(400, 'Invalid registration policy setting');
  }
  return {
    id: existing?.id ?? randomUUID(),
    parentId,
    providerId,
    providerType: registrationPolicyType,
    subType,
    name,
    config,
  };
}

export async function seedRegistrationPolicies(db: DB, realm: string) {
  const rules: RegistrationPolicy[] = [];
  for (const subType of ['authenticated', 'anonymous']) {
    for (const [providerId, name, config] of subType === 'anonymous' ? [...common, ...anonymous] : common)
      rules.push(policy(realm, { providerId, name, subType, config }));
  }
  await db('registration_policies').insert({ realm, data: JSON.stringify(rules) });
}

export async function registrationPolicies(dir: Directory, lock = false): Promise<RegistrationPolicy[]> {
  const query = dir.db('registration_policies').where({ realm: dir.realm.id });
  if (lock) query.forUpdate();
  const row = found(await query.first(), 'Registration policy configuration');
  return JSON.parse(row.data);
}
async function save(dir: Directory, rules: RegistrationPolicy[]) {
  await dir
    .db('registration_policies')
    .where({ realm: dir.realm.id })
    .update({ data: JSON.stringify(rules) });
}
export async function restorePolicies(dir: Directory, raw: unknown) {
  if (raw === undefined) return;
  if (!Array.isArray(raw)) fail(400, 'Expected registration policies');
  const policies = raw.map((item) => policy(dir.realm.id, { ...object(item), parentId: dir.realm.id }));
  await save(dir, policies);
}
export async function changePolicy(dir: Directory, body: Data | null, id?: string) {
  const rules = await registrationPolicies(dir, true);
  const current = id
    ? found(
        rules.find((r) => r.id === id),
        'Registration policy',
      )
    : undefined;
  if (current) rules.splice(rules.indexOf(current), 1);
  const next = body ? policy(dir.realm.id, body, current) : undefined;
  if (next) rules.push(next);
  await save(dir, rules);
  return next?.id ?? current!.id;
}

export function rulesFor(rules: RegistrationPolicy[], subType: RegistrationPolicy['subType']) {
  return (id: string) =>
    rules.filter((r) => r.subType === subType && r.providerId === id).map((r) => r.config);
}
