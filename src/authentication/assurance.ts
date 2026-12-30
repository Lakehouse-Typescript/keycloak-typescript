import type { Authentication, Flow, Step } from '../browser/flows.js';
import type { Client, Realm } from '../model.js';
import { digest, fail, now } from '../http.js';
function parseMap(raw?: string): Record<string, unknown> {
  if (!raw) return {};
  try {
    const value = JSON.parse(raw);
    if (value && typeof value === 'object' && !Array.isArray(value)) return value;
  } catch {
    /* Invalid assurance settings are handled before sign-in. */
  }
  return fail(400, 'Invalid authentication context mapping');
}
export function levels(raw?: string) {
  const result = new Map<string, number>();
  for (const [key, value] of Object.entries(parseMap(raw))) {
    if (
      (typeof value !== 'number' && typeof value !== 'string') ||
      !/^\d+$/.test(String(value)) ||
      Number(value) > 2147483647
    )
      fail(400, 'Invalid authentication context level');
    result.set(key, Number(value));
  }
  return result;
}
export function contextLevels(client: Client, realm: Realm) {
  const result = levels(client.attributes['acr.loa.map']);
  if (result.size) return result;
  const contexts = parseMap(realm.attributes?.['acr.uri.map']);
  for (const [name, level] of levels(realm.attributes?.['acr.loa.map'])) {
    const uri = contexts[name];
    if (typeof uri === 'string' && uri) result.set(uri, Math.max(result.get(uri) ?? 0, level));
  }
  return result;
}

export const levelProvider = 'conditional-level-of-authentication';
export const levelProperties = [
  {
    name: 'loa-condition-level',
    label: 'loa-condition-level',
    type: 'String',
    helpText: 'loa-condition-level.tooltip',
  },
  {
    name: 'loa-max-age',
    label: 'loa-max-age',
    type: 'String',
    helpText: 'loa-max-age.tooltip',
    defaultValue: 36000,
  },
];

export interface Assurance {
  requested: number;
  essential: boolean;
  values: string[];
  // Only completed executions can raise this level. The request is never a proof.
  level: number;
  earned: Record<string, number>;
  prior?: number;
  policy?: string;
  mappingId: string;
}

function levelNumber(value?: string) {
  if (value === undefined || !/^\+?\d+$/.test(value) || Number(value) > 2147483647) return;
  return Number(value);
}
export function levelConfig(c?: Record<string, string>) {
  const level = levelNumber(c?.['loa-condition-level']);
  if (level === undefined) fail(400, 'Invalid authentication level');
  const maxAge =
    levelNumber(c?.['loa-max-age']) ??
    (c?.['loa-store-in-user-session']?.toLowerCase() === 'true' ? 36000 : 0);
  return { level, maxAge };
}
function definitions(state: Authentication, flow: Flow) {
  const result = new Map<number, number>();
  const collect = (f: Flow) => {
    for (const step of f.steps) {
      if (step.requirement === 'DISABLED') continue;
      if (step.flow) collect(step.flow);
      if (step.providerId !== levelProvider) continue;
      const c = state.configs.find((x) => x.id === step.configId)?.config;
      if (levelNumber(c?.['loa-condition-level']) === undefined) continue;
      const { level, maxAge } = levelConfig(c);
      result.set(level, Math.min(result.get(level) ?? Infinity, maxAge));
    }
  };
  collect(flow);
  return result;
}
function numericLevels(state: Authentication, realm: Realm) {
  const flow = state.flows.find((f) => f.alias === realm.browserFlow);
  const configured = flow && definitions(state, flow);
  return ['0', ...(configured?.size ? [...configured.keys()].map(String) : ['1'])];
}
export function supportedLevels(state: Authentication, realm: Realm) {
  return [...levels(realm.attributes?.['acr.loa.map']).keys(), ...numericLevels(state, realm)];
}
export function validateClientLevels(client: Client, realm: Realm, state: Authentication) {
  const minimum = client.attributes['minimum.acr.value'];
  if (client.protocol === 'saml') {
    const map = contextLevels(client, realm);
    if ([...map.keys()].some((uri) => /\s/.test(uri)) || (minimum && !map.has(minimum)))
      fail(400, 'Invalid SAML authentication context');
    return;
  }
  const names = mapping(client, realm);
  const supported = numericLevels(state, realm);
  for (const value of [
    ...(client.attributes['default.acr.values']?.split('##') ?? []),
    ...(minimum ? [minimum] : []),
  ])
    if (!names.has(value) && !supported.includes(value))
      fail(400, 'Unknown authentication context', 'invalid_input');
}
export function tokenLevel(client: Client, realm: Realm, acr: unknown) {
  if (typeof acr === 'string') return mapping(client, realm).get(acr) ?? levelNumber(acr);
}
function mapping(client: Client, realm: Realm) {
  const local = levels(client.attributes['acr.loa.map']);
  return local.size ? local : levels(realm.attributes?.['acr.loa.map']);
}

function requestedClaim(raw?: string): { essential: boolean; values: string[] } {
  let acr;
  if (raw) {
    try {
      acr = JSON.parse(raw)?.id_token?.acr;
    } catch {
      /* Other claims are processed by the configured mappers. */
    }
  }
  const items = acr?.values ?? (acr?.value === undefined ? [] : [acr.value]);
  if (!Array.isArray(items) || items.some((value) => typeof value !== 'string')) {
    if (acr?.essential === true) fail(400, 'Invalid parameter: claims', 'invalid_request');
    return { essential: false, values: [] };
  }
  return { essential: acr?.essential === true && items.length > 0, values: items };
}

function mappingId(client: Client, realm: Realm) {
  return digest(
    JSON.stringify([
      client.attributes['acr.loa.map'],
      client.attributes['minimum.acr.value'],
      client.attributes['default.acr.values'],
      realm.attributes?.['acr.loa.map'],
    ]),
  );
}
export function checkMapping(client: Client, realm: Realm, proof?: Assurance) {
  if (proof && proof.mappingId !== mappingId(client, realm))
    fail(400, 'Authentication levels changed. Sign in again.');
}
// Policies see all requested alternatives, including those outside the essential claim.
export function policyAcrValues(client: Client, realm: Realm, raw?: string, claims?: string) {
  return eligibleValues(
    client,
    realm,
    [...(raw?.split(' ').filter(Boolean) ?? []), ...requestedClaim(claims).values],
    false,
  );
}

function eligibleValues(client: Client, realm: Realm, choices: string[], essential: boolean) {
  const values = choices.length
    ? choices
    : (client.attributes['default.acr.values']?.split('##').filter(Boolean) ?? []);
  const minimum = client.attributes['minimum.acr.value'];
  if (!minimum) return values;
  const map = mapping(client, realm);
  const resolve = (name: string) => map.get(name) ?? levelNumber(name);
  const floor = resolve(minimum);
  if (floor === undefined) return values;
  const allowed = values.filter((name) => (resolve(name) ?? -1) >= floor);
  if (essential && allowed.length !== values.length)
    fail(400, 'Invalid parameter: claims', 'invalid_request');
  return allowed.length ? allowed : [minimum];
}

export function requestAssurance(
  client: Client,
  realm: Realm,
  raw?: string,
  claims?: string,
  samlLevel?: number | null,
): Assurance {
  const claim = requestedClaim(claims);
  const map = mapping(client, realm);
  const resolve = (value: string) => map.get(value) ?? levelNumber(value);
  const essential = claim.essential || (samlLevel ?? 0) > 0;
  const alternatives = claim.essential
    ? claim.values
    : [...(raw?.split(' ').filter(Boolean) ?? []), ...claim.values];
  const values = eligibleValues(client, realm, alternatives, claim.essential);
  let requested = Infinity;
  for (const value of values) {
    const level = resolve(value);
    if (level === undefined && claim.essential) fail(400, 'Invalid parameter: claims', 'invalid_request');
    requested = Math.min(requested, level ?? 0);
  }
  return {
    values,
    mappingId: mappingId(client, realm),
    essential,
    requested: samlLevel ?? (Number.isFinite(requested) ? requested : 0),
    level: -1,
    earned: {},
  };
}

export function checkLevelPolicy(state: Authentication, flow: Flow, proof: Assurance, selected = false) {
  const rules = definitions(state, flow);
  if (!selected && !rules.size && !proof.policy) return;
  const settings: unknown[] = [];
  function collect(group: Flow) {
    for (const step of group.steps) {
      if (step.configId) settings.push(state.configs.find((c) => c.id === step.configId)?.config);
      if (step.flow) collect(step.flow);
    }
  }
  collect(flow);
  const fingerprint = digest(JSON.stringify([flow, settings]));
  if (proof.policy && proof.policy !== fingerprint)
    fail(400, 'Authentication settings changed. Sign in again.');
  proof.policy = fingerprint;
}

export function priorLevel(state: Authentication, flow: Flow, raw?: string | null, at = now()) {
  if (!raw) return -1;
  const saved: Record<string, number> = JSON.parse(raw);
  const rules = definitions(state, flow);
  if (!rules.size) return -1;
  let result = -1;
  for (const level of Object.keys(saved)
    .map(Number)
    .sort((a, b) => a - b)) {
    const age = rules.get(level);
    if (!age) continue;
    const time = saved[level]!;
    if (!Number.isInteger(time) || time > at || time + age < at) break;
    result = level;
  }
  return result;
}

export function levelCondition(flow: Flow, config: (s: Step) => Record<string, string> | undefined) {
  const step = flow.steps.find((s) => s.requirement !== 'DISABLED' && s.providerId === levelProvider);
  return step && levelConfig(config(step));
}
export function beginEvaluation(proof: Assurance) {
  proof.level = proof.prior ?? -1;
}
export function recordLevel(proof: Assurance, rule: ReturnType<typeof levelConfig>) {
  proof.level = rule.level;
  if (rule.maxAge > 0) proof.earned[rule.level] ??= now();
}
export function effectiveLevel(proof?: Assurance, cookie = false) {
  return proof && proof.level >= 0 ? proof.level : cookie ? 0 : 1;
}
export function sessionAssurance(proof?: Assurance, cookie = false) {
  return JSON.stringify({ level: effectiveLevel(proof, cookie), values: proof?.values ?? [] });
}
export function acrClaim(client: Client, realm: Realm, raw?: string | null, own = true) {
  const { level, values }: { level: number; values: string[] } = raw
    ? JSON.parse(raw)
    : { level: 1, values: [] };
  const map = mapping(client, realm);
  if (!map.size) return String(level);
  function select(choices: Iterable<string>) {
    let highest = -1,
      selected;
    for (const name of choices) {
      const n = map.get(name) ?? levelNumber(name);
      if (n !== undefined && n > highest && n <= level) {
        highest = n;
        selected = name;
      }
    }
    return selected;
  }
  const preferences =
    own && values.length ? values : (client.attributes['default.acr.values']?.split('##') ?? []);
  return select(preferences) ?? select(map.keys()) ?? String(level);
}
