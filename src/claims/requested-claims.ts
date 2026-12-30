import { claimPath, includeClaim, protectedClaims, writeClaim } from './claim-mapping.js';
import type { Data, User } from '../model.js';
import type { Mapper } from './scopes.js';

const profileMapper = 'oidc-claims-param-token-mapper';
const valueMapper = 'oidc-claims-param-value-idtoken-mapper';
const profile = new Map<string, (user: User) => string | undefined>([
  ['name', (user) => [user.firstName, user.lastName].filter(Boolean).join(' ')],
  ['given_name', (user) => user.firstName],
  ['family_name', (user) => user.lastName],
  ['preferred_username', (user) => user.username],
  ['email', (user) => user.email],
]);

// The value mapper carries application input. Identity and authorization stay server-controlled.
const reserved = new Set([
  ...protectedClaims,
  ...profile.keys(),
  'email_verified',
  'username',
  'middle_name',
  'nickname',
  'profile',
  'picture',
  'website',
  'gender',
  'birthdate',
  'zoneinfo',
  'locale',
  'phone_number',
  'phone_number_verified',
  'address',
  'updated_at',
  'act',
  'may_act',
  'client_id',
  'roles',
  'groups',
  'organization',
  'permissions',
  'allowed-origins',
  'c_hash',
  's_hash',
  '_claim_names',
  '_claim_sources',
]);

function record(value: unknown): value is Data {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}
function customName(mapper: Mapper) {
  if (mapper.protocolMapper !== valueMapper || !includeClaim(mapper.config, 'id')) return;
  const name = mapper.config['claim.name'];
  if (name && !reserved.has(claimPath(name)[0]!)) return name;
}

type Selection = Record<'id' | 'userinfo', Record<string, string | null>>;

// Persist only requests authorized by the grant's mappers, scoped to this client session.
export function selectRequestedClaims(raw: string | undefined, mappers: Mapper[]): string | null {
  if (!raw) return null;
  let request: unknown;
  try {
    request = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!record(request)) return null;
  const selected: Selection = { id: Object.create(null), userinfo: Object.create(null) };
  const custom = new Set(mappers.map(customName).filter(Boolean));
  for (const target of ['id', 'userinfo'] as const) {
    const section = request[target === 'id' ? 'id_token' : 'userinfo'];
    if (!record(section)) continue;
    const personal = mappers.some(
      (m) => m.protocolMapper === profileMapper && includeClaim(m.config, target),
    );
    for (const [name, spec] of Object.entries(section)) {
      if (!record(spec) || spec.essential !== true) continue;
      if (personal && profile.has(name)) selected[target][name] = null;
      if (target === 'id' && custom.has(name) && typeof spec.value === 'string')
        selected.id[name] = spec.value;
    }
  }
  return Object.keys(selected.id).length || Object.keys(selected.userinfo).length
    ? JSON.stringify(selected)
    : null;
}

export function applyRequestedClaims(
  result: Data,
  user: User,
  mappers: Mapper[],
  target: 'id' | 'userinfo',
  raw?: string | null,
) {
  if (!raw) return;
  const selected = (JSON.parse(raw) as Selection)[target];
  if (mappers.some((m) => m.protocolMapper === profileMapper && includeClaim(m.config, target))) {
    for (const [name, read] of profile) {
      if (!Object.hasOwn(selected, name)) continue;
      const value = read(user);
      if (value) result[name] = value;
    }
  }
  if (target !== 'id') return;
  for (const mapper of mappers) {
    const name = customName(mapper);
    if (!name || !Object.hasOwn(selected, name)) continue;
    const value = selected[name];
    if (typeof value === 'string') writeClaim(result, claimPath(name), value, 'String', { preserve: true });
  }
}
