import type { Login } from '../browser/browser.js';
import { now } from '../http.js';
import type { Directory } from '../model.js';
import type { Provider } from '../providers/providers.js';
import { authorizationFields } from '../oidc/request-object.js';

type Parameters = Record<string, string>;
const configured = ['acr_values', 'display', 'resource', 'claims'];
const dedicated = ['login_hint', 'prompt', 'max_age'];
const reserved = new Set([
  'request',
  'request_uri',
  'password',
  'username',
  'client_secret',
  'client_assertion',
  'client_assertion_type',
  'code',
  'code_verifier',
  'access_token',
  'refresh_token',
  'id_token',
  'id_token_hint',
  'token',
  'grant_type',
  'assertion',
  'subject_token',
  'actor_token',
  'device_code',
  'user_code',
  'authorization',
  'authorization_details',
  'kc_locale',
  '__proto__',
  'prototype',
  'constructor',
]);

function custom(name: string) {
  return (
    !authorizationFields.has(name) &&
    !reserved.has(name.toLowerCase()) &&
    !name.startsWith('par.') &&
    /^[A-Za-z0-9_.~-]{1,2000}$/.test(name)
  );
}
function names(p: Provider) {
  return (p.config.forwardParameters || 'acr_values').split(',').map((name) => name.trim());
}

// Keep only provider-selected extensions in browser and PAR tickets. A user may
// select the provider on the next page, so check the selected provider again there.
export async function customParameters(dir: Directory, params: Parameters) {
  const values = Object.keys(params).filter(
    (name) => custom(name) && params[name] && params[name]!.length <= 2000,
  );
  if (!values.length) return {};
  const rows = await dir.db('identity_providers').where({ realm: dir.realm.id }).select('data');
  const requested = new Set<string>();
  for (const row of rows) {
    const p: Provider = JSON.parse(row.data);
    if (p.enabled && p.providerId !== 'saml') for (const name of names(p)) requested.add(name);
  }
  return Object.fromEntries(values.filter((k) => requested.has(k)).map((k) => [k, params[k]!]));
}

export async function brokerParameters(dir: Directory, params: Parameters) {
  const selected: Parameters = await customParameters(dir, params);
  for (const name of [...configured, ...dedicated]) {
    if (params[name] !== undefined) selected[name] = params[name];
  }
  return selected;
}

export function upstreamParameters(p: Provider, flow: Login) {
  const source = flow.brokerParameters ?? {};
  const c = p.config;
  const out: Parameters = Object.create(null);
  const prompt = c.prompt || source.prompt;
  if (prompt) out.prompt = prompt;
  if (c.loginHint?.toLowerCase() === 'true' && source.login_hint !== undefined)
    out.login_hint = source.login_hint;
  if (c.uiLocales?.toLowerCase() === 'true') out.ui_locales = (flow.locale ?? 'en').replaceAll('_', '-');
  if (c.passMaxAge?.toLowerCase() === 'true' && source.max_age !== undefined)
    out.max_age = String(Number(source.max_age));
  for (const name of names(p)) {
    if ((configured.includes(name) || custom(name)) && Object.hasOwn(source, name) && source[name])
      out[name] = source[name];
  }
  return out;
}

// Only the signed ID token establishes the upstream authentication instant.
export function upstreamAuthTime(p: Provider, value: unknown, maxAge?: number) {
  if (p.config.passMaxAge?.toLowerCase() !== 'true') return;
  if (value === undefined && maxAge === undefined) return;
  const current = now();
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > current ||
    (maxAge !== undefined && value + maxAge < current)
  )
    throw Error('Invalid provider authentication time');
  return value;
}
