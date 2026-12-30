import { federation } from '../broker/federated-config.js';
import { selectFederated } from '../broker/federated-client.js';
import { createLocalJWKSet, decodeJwt, errors, jwtVerify, type JWTVerifyResult } from 'jose';
import { clientSigningKeys, requestSignatures } from './client-keys.js';
import { verifySecret } from './client-secrets.js';
import { reserveProof } from '../sessions/tickets.js';
import { fail, now } from '../http.js';
import type { Client } from '../model.js';
import type { Tokens } from '../oidc/tokens.js';

const assertionType = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
export const clientMethods = [
  'client_secret_basic',
  'client_secret_post',
  'private_key_jwt',
  'client_secret_jwt',
  'tls_client_auth',
];

function invalid(description = 'Invalid client assertion'): never {
  fail(400, description, 'invalid_client');
}

// Use the unverified subject only to select a registered client and its verification keys.
export async function assertionTarget(tokens: Tokens, data: Record<string, string>) {
  if (data.client_assertion_type !== assertionType || !data.client_assertion) invalid();
  let subject, issuer;
  try {
    if (data.client_assertion.length > 65536) invalid();
    const claims = decodeJwt(data.client_assertion);
    subject = claims.sub;
    issuer = claims.iss;
  } catch {
    return invalid();
  }
  if (!subject || typeof subject !== 'string') invalid('Token sub claim is required');
  const target =
    typeof issuer === 'string' && issuer !== subject && federation(tokens.db).federated
      ? await selectFederated(tokens, issuer, subject)
      : { id: subject, provider: undefined };
  if (data.client_id !== undefined && data.client_id !== target.id) {
    if (target.provider) fail(401, 'Invalid client or Invalid client credentials', 'invalid_client');
    invalid('client_id parameter does not match authenticated client');
  }
  return target;
}

async function verifiedClaims(tokens: Tokens, client: Client, value: string) {
  const symmetric = client.clientAuthenticatorType === 'client-secret-jwt';
  const pin = client.attributes['token.endpoint.auth.signing.alg'];
  const algorithms = requestSignatures.filter(
    (alg) => alg.startsWith('HS') === symmetric && (!pin || pin === alg),
  );
  const options = { algorithms, issuer: client.clientId, subject: client.clientId, clockTolerance: 15 };
  let result: JWTVerifyResult | undefined;
  if (symmetric) {
    await verifySecret(tokens.dir, client, async (secret) => {
      try {
        result = await jwtVerify(value, new TextEncoder().encode(secret), options);
        return true;
      } catch (error) {
        if (error instanceof errors.JWSSignatureVerificationFailed) return false;
        throw error;
      }
    });
  } else {
    const keys = await clientSigningKeys(tokens, client);
    result = await jwtVerify(value, createLocalJWKSet({ keys }), options);
  }
  return result;
}

export async function authenticateAssertion(tokens: Tokens, client: Client, value: string) {
  let verified;
  try {
    verified = await verifiedClaims(tokens, client, value);
  } catch {
    return invalid();
  }
  if (!verified) invalid();
  const { aud, jti, exp, iat } = verified.payload;
  const base = tokens.issuer + '/protocol/openid-connect/';
  const audiences = [
    tokens.issuer,
    base + 'token',
    base + 'token/introspect',
    base + 'ext/par/request',
    base + 'ext/ciba/auth',
  ];
  const audience = Array.isArray(aud) ? aud : [aud];
  const target = audience[0];
  if (typeof target !== 'string' || !audiences.includes(target)) invalid('Invalid token audience');
  if (audience.length !== 1) invalid('Multiple audiences not allowed');
  const t = now(),
    maxAge = Number(client.attributes['token.endpoint.auth.signing.max.exp'] ?? 60);
  if (exp === undefined || !Number.isSafeInteger(exp)) invalid('Token exp claim is required');
  if (exp <= t) invalid('Token is not active');
  if (iat === undefined) {
    if (exp - t > maxAge)
      invalid('Token expiration is too far in the future and iat claim not present in token');
  } else {
    if (!Number.isSafeInteger(iat) || iat > t + 15) invalid('Token was issued in the future');
    if (t > iat + maxAge) invalid('Token was issued too far in the past to be used now');
  }
  if (!jti || typeof jti !== 'string') invalid('Token jti claim is required');
  const expires = iat === undefined ? exp : Math.min(exp, iat + maxAge + 1);
  if (expires > 2147483647) invalid();
  if (!(await reserveProof(tokens, 'assertion', [client.id, jti], expires))) invalid('Token reuse detected');
  return { audience: target, algorithm: verified.protectedHeader.alg };
}
