import {
  compactDecrypt,
  createLocalJWKSet,
  decodeProtectedHeader,
  decodeJwt,
  importJWK,
  jwtVerify,
} from 'jose';
import {
  clientSigningKeys,
  contentAlgorithms,
  encryptionAlgorithms,
  requestSignatures,
} from '../clients/client-keys.js';
import { grantFor, responsePlan } from './response-types.js';
import { executors } from '../clients/client-policies.js';
import type { Executor } from '../clients/client-policy-catalog.js';
import { fail, now } from '../http.js';
import type { Client } from '../model.js';
import { ordered, status } from '../realm/realm-keys.js';
import { remoteDocument } from '../providers/remote-document.js';
import type { Tokens } from './tokens.js';

type Parameters = Record<string, string>;
export const authorizationFields = new Set([
  'client_id',
  'redirect_uri',
  'response_type',
  'response_mode',
  'state',
  'scope',
  'nonce',
  'login_hint',
  'ui_locales',
  'display',
  'max_age',
  'code_challenge',
  'code_challenge_method',
  'dpop_jkt',
  'kc_idp_hint',
  'kc_action',
  'prompt',
  'claims',
  'acr_values',
  'resource',
]);
const registered = new Set(['iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'jti']);
const credentials = ['client_secret', 'client_assertion', 'client_assertion_type', 'request', 'request_uri'];
export interface RequestEvidence {
  alg: string;
  encryption?: { alg: string; enc: string };
  uri?: string;
  requestedAt: number;
  matched: boolean;
  scope: boolean;
  audience: boolean;
  exp?: number;
  nbf?: number;
  iat?: number;
}

async function verify(tokens: Tokens, client: Client, value: string, outerScope: string, outerType?: string) {
  const a = client.attributes;
  let encryption: RequestEvidence['encryption'];
  if (value.split('.').length === 5) {
    const { alg, enc, kid, cty, zip } = decodeProtectedHeader(value);
    if (
      typeof alg !== 'string' ||
      typeof enc !== 'string' ||
      !encryptionAlgorithms.includes(alg) ||
      !contentAlgorithms.includes(enc) ||
      (cty !== undefined && cty !== 'JWT') ||
      zip !== undefined ||
      (a['request.object.encryption.alg'] && a['request.object.encryption.alg'] !== alg) ||
      (a['request.object.encryption.enc'] && a['request.object.encryption.enc'] !== enc)
    )
      throw Error();
    const record = ordered(tokens.realm.signing).find(
      (r) =>
        r.key.use === 'enc' &&
        r.key.alg === alg &&
        status(r) !== 'DISABLED' &&
        (kid === undefined ? status(r) === 'ACTIVE' : r.key.kid === kid),
    );
    if (!record) throw Error();
    const { plaintext } = await compactDecrypt(value, await importJWK(record.key, alg), {
      keyManagementAlgorithms: [alg],
      contentEncryptionAlgorithms: [enc],
    });
    value = new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
    encryption = { alg, enc };
  }
  const { alg, typ } = decodeProtectedHeader(value);
  if (
    typeof alg !== 'string' ||
    !requestSignatures.includes(alg) ||
    (typ !== undefined &&
      !['jwt', 'oauth-authz-req+jwt', 'application/oauth-authz-req+jwt'].includes(
        String(typ).toLowerCase(),
      )) ||
    (a['request.object.signature.alg'] && a['request.object.signature.alg'] !== alg)
  )
    throw Error();
  // Scope selects the applicable clock skew. Only the verified payload supplies request parameters.
  const hint = decodeJwt(value);
  const scope = typeof hint.scope === 'string' ? hint.scope : outerScope;
  const tolerances = executors(tokens.realm, client, {
    grant: grantFor(responsePlan(typeof hint.response_type === 'string' ? hint.response_type : outerType)),
    scope,
  })
    .filter((r) => r.executor === 'secure-request-object' && String(r.configuration['verify-nbf']) === 'true')
    .map((r) => Number(r.configuration['allowed-clock-skew'] ?? 15));
  const options = { algorithms: [alg], clockTolerance: tolerances.length ? Math.min(...tolerances) : 0 };
  if (alg.startsWith('HS')) {
    if (client.publicClient) throw Error();
    const secret = await tokens.dir.secret(client);
    const expires = Number(a['client.secret.expiration.time'] ?? 0);
    if (!secret || (expires && expires <= now())) throw Error();
    const { payload } = await jwtVerify(value, new TextEncoder().encode(secret), options);
    return { alg, encryption, payload };
  }
  const keys = await clientSigningKeys(tokens, client);
  const { payload } = await jwtVerify(value, createLocalJWKSet({ keys }), options);
  return { alg, encryption, payload };
}

export function requestMethodAllowed(client: Client, pushed: boolean, evidence?: RequestEvidence) {
  const mode = client.attributes['request.object.required'];
  const uri = !!evidence?.uri || pushed;
  if (mode === 'request only' && (!evidence || uri)) return false;
  if (mode === 'request_uri only' && !uri) return false;
  if (mode === 'request or request_uri' && !evidence) return false;
  if (!evidence) return true;
  const a = client.attributes;
  if (evidence.uri && !a['request.uris']?.split('##').includes(evidence.uri)) return false;
  if (a['request.object.signature.alg'] && a['request.object.signature.alg'] !== evidence.alg) return false;
  if (client.publicClient && evidence.alg.startsWith('HS')) return false;
  if (evidence.encryption) {
    if (a['request.object.encryption.alg'] && a['request.object.encryption.alg'] !== evidence.encryption.alg)
      return false;
    if (a['request.object.encryption.enc'] && a['request.object.encryption.enc'] !== evidence.encryption.enc)
      return false;
  }
  return true;
}

export async function requestObject(
  tokens: Tokens,
  client: Client,
  outer: Parameters,
  source: 'direct' | 'push' | 'pushed',
) {
  const uri = source === 'direct' ? outer.request_uri : undefined;
  let value = outer.request;
  if (value === undefined && uri === undefined) {
    const required = client.attributes['request.object.required'];
    if (source === 'push' && (required === 'request only' || required === 'request or request_uri'))
      fail(400, 'invalidRequestMessage', 'invalid_request');
    return;
  }
  try {
    if (uri !== undefined) {
      if (
        value !== undefined ||
        uri.length > 4096 ||
        !client.attributes['request.uris']?.split('##').includes(uri)
      )
        throw Error();
      value = await remoteDocument(
        new URL(uri),
        tokens.clientRequestOrigins,
        'application/oauth-authz-req+jwt, application/jwt',
      );
    }
    if (!value || value.length > 32768) throw Error();
    const { alg, encryption, payload } = await verify(
      tokens,
      client,
      value,
      source === 'direct' ? (outer.scope ?? '') : '',
      source === 'direct' ? outer.response_type : undefined,
    );
    // The request policy permits clock skew for nbf and iat only.
    if (payload.exp !== undefined && payload.exp <= now()) throw Error();
    if (
      credentials.some((k) => Object.hasOwn(payload, k)) ||
      (payload.iss !== undefined && payload.iss !== client.clientId) ||
      (payload.client_id !== undefined && payload.client_id !== client.clientId)
    )
      throw Error();
    const aud = payload.aud;
    if (
      aud !== undefined &&
      aud !== tokens.issuer &&
      !(Array.isArray(aud) && aud.every((a) => typeof a === 'string') && aud.includes(tokens.issuer))
    )
      throw Error();
    const fields: Parameters = Object.create(null);
    let extra = 0;
    for (const [name, claim] of Object.entries(payload)) {
      if (registered.has(name)) continue;
      const known = authorizationFields.has(name);
      if (!known && (++extra > 5 || name.length > 2000)) throw Error();
      if (
        typeof claim !== 'string' &&
        !(name === 'max_age' && typeof claim === 'number' && Number.isSafeInteger(claim)) &&
        !(['claims', 'resource'].includes(name) && typeof claim === 'object' && claim !== null) &&
        known
      )
        throw Error();
      const text = typeof claim === 'string' ? claim : JSON.stringify(claim);
      if (text.length > (known ? 4000 : 2000)) throw Error();
      if (known || typeof claim === 'string') fields[name] = text;
    }
    const direct = source === 'direct';
    if (direct && outer.scope?.split(' ').includes('openid') && !outer.response_type) throw Error();
    if (
      direct &&
      outer.response_type !== undefined &&
      fields.response_type !== undefined &&
      fields.response_type !== outer.response_type
    )
      throw Error();
    const params: Parameters = Object.assign(Object.create(null), direct ? outer : {}, fields, {
      client_id: client.clientId,
    });
    delete params.request;
    delete params.request_uri;
    const evidence: RequestEvidence = {
      alg,
      ...(encryption ? { encryption } : {}),
      ...(uri ? { uri } : {}),
      requestedAt: now(),
      matched: Object.keys(outer).every((k) => !authorizationFields.has(k) || fields[k] === outer[k]),
      audience: aud !== undefined,
      scope: params.scope !== undefined,
      ...(payload.exp !== undefined ? { exp: payload.exp } : {}),
      ...(payload.nbf !== undefined ? { nbf: payload.nbf } : {}),
      ...(payload.iat !== undefined ? { iat: payload.iat } : {}),
    };
    return { params, evidence };
  } catch {
    fail(400, source === 'push' ? 'invalidRequestMessage' : 'Invalid Request', 'invalid_request_object');
  }
}

export function requestPolicyError(rules: Executor[], pushed: boolean, proof?: RequestEvidence) {
  const error = (
    error_description: string,
    error = pushed ? 'invalid_request_uri' : 'invalid_request_object',
  ) => ({ error, error_description });
  for (const { executor, configuration: c } of rules) {
    if (executor !== 'secure-request-object') continue;
    if (!proof)
      return error(
        pushed
          ? "Invalid parameter: : 'request' or 'request_uri'"
          : "Missing parameter: 'request' or 'request_uri'",
        'invalid_request',
      );
    if (!proof.scope)
      return error(
        "Parameter 'scope' missing in the request parameters or in 'request' object",
        'invalid_request',
      );
    if (proof.exp === undefined) return error("Missing parameter in the 'request' object: exp");
    const skew = Number(c['allowed-clock-skew'] ?? 15);
    if (String(c['verify-nbf']) === 'true') {
      if (proof.nbf === undefined) return error("Missing parameter in the 'request' object: nbf");
      if (proof.nbf > proof.requestedAt + skew) return error('Request not yet being processed');
      if (proof.exp - proof.nbf > Number(c['available-period'] ?? 3600))
        return error("Request's available period is long");
    }
    if (proof.iat !== undefined && proof.iat > proof.requestedAt + skew)
      return error('Request issued in the future');
    if (!proof.audience) return error("Missing parameter in the 'request' object: aud");
    if (!proof.matched)
      return error(
        "Invalid parameter. Parameters in 'request' object not matching with request parameters",
        'invalid_request',
      );
    if (String(c['encryption-required']) === 'true' && !proof.encryption)
      return error('Request object not encrypted', 'invalid_request_object');
  }
}
