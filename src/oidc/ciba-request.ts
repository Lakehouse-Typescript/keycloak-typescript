import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, errors, type JWTPayload } from 'jose';
import { clientSigningKeys } from '../clients/client-keys.js';
import { signatureAlgorithms } from '../realm/realm-keys.js';
import { requestPolicies } from '../clients/client-policies.js';
import { cibaGrant, signingAlg } from './ciba-config.js';
import { fail, now, digest } from '../http.js';
import type { Client } from '../model.js';
import type { Tokens } from './tokens.js';
import { remoteDocument } from '../providers/remote-document.js';
import { reserveProof } from '../sessions/tickets.js';

export function invalidCiba(message: string): never {
  fail(400, message, 'invalid_request');
}
const reserved = new Set(
  'client_id client_secret client_assertion client_assertion_type request request_uri grant_type scope binding_message login_hint login_hint_token id_token_hint is_consent_required acr_values requested_expiry user_code client_notification_token prompt nonce max_age ui_locales claims iss sub aud azp jti exp iat nbf typ auth_result_id auth_req_id'.split(
    ' ',
  ),
);
export function channelExtras(input: Record<string, string>) {
  const extras = Object.entries(input).filter(([key]) => !reserved.has(key));
  if (extras.length > 5 || extras.some(([k, v]) => k.length > 2000 || v.length > 2000))
    invalidCiba('Invalid additional parameters');
  return Object.fromEntries(extras);
}

async function signedRequest(tokens: Tokens, client: Client, input: Record<string, string>) {
  let value = input.request;
  if (input.request_uri !== undefined) {
    if (value !== undefined)
      invalidCiba("Illegal to use both 'request' and 'request_uri' parameters together");
    if (!client.attributes['request.uris']?.split('##').includes(input.request_uri))
      invalidCiba("Specified 'request_uri' not allowed for this client.");
    try {
      value = await remoteDocument(
        new URL(input.request_uri),
        tokens.clientRequestOrigins,
        'application/oauth-authz-req+jwt, application/jwt',
      );
    } catch {
      invalidCiba("Specified 'request_uri' not allowed for this client.");
    }
  }
  if (value === undefined) return;
  if (!value || value.length > 32768) invalidCiba('Invalid signed request');
  let alg;
  try {
    alg = decodeProtectedHeader(value).alg;
  } catch {
    invalidCiba('Invalid signed request');
  }
  if (!alg || !signatureAlgorithms.includes(alg)) invalidCiba('Signed algorithm is not allowed');
  if (client.attributes[signingAlg] !== alg)
    invalidCiba(
      'Client requested algorithm not registered in advance or request signed with different algorithm other than client requested algorithm',
    );
  try {
    const keys = await clientSigningKeys(tokens, client);
    const { payload } = await jwtVerify(value, createLocalJWKSet({ keys }), { algorithms: [alg] });
    return payload;
  } catch (e) {
    if (e instanceof errors.JWTExpired) invalidCiba('Request Expired');
    if (e instanceof errors.JWTClaimValidationFailed && e.claim === 'nbf')
      invalidCiba('Request not yet being processed');
    invalidCiba('Failed to verify signature');
  }
}
function validateSigned(payload: JWTPayload, period: number) {
  for (const key of ['exp', 'nbf'] as const) {
    if (!Number.isSafeInteger(payload[key]))
      invalidCiba('Missing parameter in the signed authentication request: ' + key);
  }
  if (payload.exp! - payload.nbf! > period)
    invalidCiba("signed authentication request's available period is long");
  for (const key of ['aud', 'iss'] as const)
    if (payload[key] === undefined) invalidCiba("Missing parameter in the 'request' object: " + key);
  if (!Number.isSafeInteger(payload.iat))
    invalidCiba('Missing parameter in the signed authentication request: iat');
  if (typeof payload.jti !== 'string' || !payload.jti)
    invalidCiba('Missing parameter in the signed authentication request: jti');
}
function policy(tokens: Tokens, client: Client, scope: string) {
  const rules = requestPolicies(tokens.realm, client, { grant: cibaGrant, scope }).filter(
    (r) => r.executor === 'secure-ciba-session' || r.executor === 'secure-ciba-signed-authn-req',
  );
  return {
    rules,
    stamp: digest(JSON.stringify([client.attributes[signingAlg], client.consentRequired, rules])),
  };
}
export function cibaPolicyStamp(tokens: Tokens, client: Client, scope: string) {
  return policy(tokens, client, scope).stamp;
}
export async function cibaRequest(tokens: Tokens, client: Client, input: Record<string, string>) {
  const signed = await signedRequest(tokens, client, input);
  const params: Record<string, string> = Object.assign(Object.create(null), input);
  if (signed) {
    for (const [k, v] of Object.entries(signed)) {
      if (
        ['client_secret', 'client_assertion', 'client_assertion_type', 'request', 'request_uri'].includes(k)
      )
        invalidCiba('Invalid signed request');
      if (v == null) {
        if (reserved.has(k)) invalidCiba('Invalid signed parameter: ' + k);
        continue;
      }
      const value = typeof v === 'object' ? JSON.stringify(v) : String(v);
      if (value.length > 4000) invalidCiba('Invalid signed parameter');
      params[k] = value;
    }
  }
  const { rules, stamp } = policy(tokens, client, params.scope ?? '');
  for (const { executor, configuration } of rules) {
    if (executor === 'secure-ciba-session' && params.binding_message === undefined)
      invalidCiba('Missing parameter: binding_message');
    if (executor === 'secure-ciba-signed-authn-req') {
      if (!signed) invalidCiba("Missing parameter: 'request' or 'request_uri'");
      validateSigned(signed, Number(configuration['available-period'] ?? 3600));
      for (const key of Object.keys(input)) {
        if (
          [
            'client_id',
            'client_secret',
            'client_assertion',
            'client_assertion_type',
            'request',
            'request_uri',
          ].includes(key)
        )
          continue;
        if (!Object.hasOwn(signed, key) || signed[key] == null)
          invalidCiba('Unsigned authentication parameter: ' + key);
      }
    }
  }
  if (signed) {
    if (
      (signed.iss !== undefined && signed.iss !== client.clientId) ||
      (signed.client_id !== undefined && signed.client_id !== client.clientId)
    )
      invalidCiba("Invalid parameter in the 'request' object: iss");
    if (signed.aud !== undefined && ![signed.aud].flat().includes(tokens.issuer))
      invalidCiba("Invalid parameter in the 'request' object: aud");
    if (signed.iat !== undefined && (!Number.isSafeInteger(signed.iat) || signed.iat > now() + 15))
      invalidCiba('Invalid issue time');
    if (signed.jti !== undefined) {
      if (typeof signed.jti !== 'string' || !signed.jti || !signed.exp || signed.exp > now() + 31536000)
        invalidCiba('Invalid signed request lifetime');
      if (!(await reserveProof(tokens, 'ciba', [client.id, signed.jti], signed.exp)))
        invalidCiba('Signed request has already been used');
    }
  }
  return { params, stamp };
}
