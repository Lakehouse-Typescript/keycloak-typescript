import { checkNonce } from './dpop-nonce.js';
import type { FastifyRequest } from 'fastify';
import { calculateJwkThumbprint, decodeProtectedHeader, importJWK, jwtVerify, type JWTPayload } from 'jose';
import { readClientKeys } from '../clients/client-keys.js';
import { signatureAlgorithms } from '../realm/realm-keys.js';
import type { Client } from '../model.js';
import type { Tokens } from './tokens.js';
import { digest, fail, now, invalidGrant } from '../http.js';
import { reserveProof } from '../sessions/tickets.js';
import { executors } from '../clients/client-policies.js';

export const requiresDPoP = (client: Client) =>
  client.attributes['dpop.bound.access.tokens']?.toLowerCase() === 'true';
export const confirmation = (jkt: string) => ({ jkt, 'kc-jkt-type': 'DPoP' });
export function thumbprint(payload: JWTPayload) {
  const cnf = payload.cnf;
  if (cnf && typeof cnf === 'object' && 'jkt' in cnf && typeof cnf.jkt === 'string') return cnf.jkt;
}
export function checkRefreshBinding(client: Client, payload: JWTPayload, proof?: string) {
  const key = thumbprint(payload);
  if (!key && requiresDPoP(client) && client.publicClient) invalidGrant('DPoP proof key binding is required');
  if (key && !proof) invalidGrant('DPoP proof is missing');
  if (key && key !== proof) invalidGrant("DPoP confirmation doesn't match DPoP proof");
}
function targetUri(value: string) {
  const url = URL.parse(value);
  if (!url || !['https:', 'http:'].includes(url.protocol) || url.username || url.password) return;
  return url.origin + url.pathname;
}

async function verifySignature(value: string) {
  const { typ, alg, jwk } = decodeProtectedHeader(value);
  if (
    typ !== 'dpop+jwt' ||
    typeof alg !== 'string' ||
    !signatureAlgorithms.includes(alg) ||
    !jwk ||
    ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'].some((name) => Object.hasOwn(jwk, name)) ||
    (jwk.alg !== undefined && jwk.alg !== alg) ||
    (jwk.use !== undefined && jwk.use !== 'sig')
  )
    throw Error();
  const [key] = readClientKeys(JSON.stringify({ keys: [jwk] }));
  if (!key || (key.key_ops && !key.key_ops.includes('verify'))) throw Error();
  const { payload } = await jwtVerify(value, await importJWK(key, alg), {
    algorithms: [alg],
    clockTolerance: 15,
  });
  return { payload, jkt: await calculateJwkThumbprint(key) };
}

// Match the externally configured origin and the routed path, independent of proxy headers.
export async function verifyProof(
  tokens: Tokens,
  req: FastifyRequest,
  context?: 'revocation' | { access: string; client: Client; binding?: string },
) {
  const resource = typeof context === 'object' ? context : undefined;
  const access = resource?.access;
  function invalid(reason: string): never {
    if (access !== undefined) fail(401, reason, 'invalid_token');
    fail(400, reason, context === 'revocation' ? 'invalid_dpop_proof' : 'invalid_request');
  }
  const header = req.headers.dpop;
  if (!header) invalid('DPoP proof is missing');
  if (typeof header !== 'string' || header.includes(',')) invalid('DPoP header verification failure');
  let proof;
  try {
    proof = await verifySignature(header);
  } catch {
    return invalid('DPoP header verification failure');
  }
  const { iat, htm, htu, jti, ath } = proof.payload;
  if (
    typeof iat !== 'number' ||
    !Number.isSafeInteger(iat) ||
    typeof htm !== 'string' ||
    !htm ||
    typeof htu !== 'string' ||
    !htu ||
    typeof jti !== 'string' ||
    !jti
  )
    invalid('DPoP mandatory claims are missing');
  const target = targetUri(htu);
  if (!target || target !== targetUri(new URL(tokens.issuer).origin + req.url))
    invalid('DPoP HTTP URL mismatch');
  if (htm !== req.method) invalid('DPoP HTTP method mismatch');
  const t = now();
  if (iat > t + 15 || iat < t - 25) invalid('DPoP proof is not active');
  if (access !== undefined && ath !== digest(access)) invalid('DPoP proof access token hash mismatch');
  if (resource?.binding !== undefined && resource.binding !== proof.jkt) invalid('DPoP proof key mismatch');
  await checkNonce(tokens, req, proof.jkt, proof.payload.nonce, resource?.client);
  // Cover the entire acceptance window, including clock skew.
  if (!(await reserveProof(tokens, 'dpop', [target, jti], iat + 26)))
    invalid('DPoP proof has already been used');
  return proof.jkt;
}
export function proofRules(tokens: Tokens, client: Client, data: Record<string, string>) {
  return executors(tokens.realm, client, {
    ...(data.grant_type ? { grant: data.grant_type } : {}),
    scope: data.scope ?? '',
  }).filter((r) => r.executor === 'dpop-bind-enforcer');
}
export async function tokenProof(
  tokens: Tokens,
  req: FastifyRequest,
  client: Client,
  data: Record<string, string>,
) {
  const required = requiresDPoP(client);
  const refreshOnly =
    (data.grant_type === 'authorization_code' || data.grant_type === 'refresh_token') &&
    client.publicClient &&
    !required &&
    proofRules(tokens, client, data).some(
      (r) => String(r.configuration['allow-only-refresh-token-binding']) === 'true',
    );
  if (!required && req.headers.dpop === undefined) {
    if (refreshOnly)
      fail(
        400,
        'DPoP proof is missing',
        data.grant_type === 'authorization_code' ? 'invalid_grant' : 'invalid_dpop_proof',
      );
    return;
  }
  return { jkt: await verifyProof(tokens, req), refreshOnly };
}
