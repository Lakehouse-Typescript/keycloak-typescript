import { fail } from '../http.js';
import { requiresDPoP, thumbprint } from '../oidc/dpop.js';
import { validCertificate } from '../certificates/mtls.js';
import type { Tokens } from '../oidc/tokens.js';
import type { Client } from '../model.js';

export type PermissionClaims = Record<string, string[]>;
const jsonFormat = 'urn:ietf:params:oauth:token-type:jwt';
const idFormat = 'http://openid.net/specs/openid-connect-core-1_0.html#IDToken';

export function claimFormat(data: Record<string, string>, client: Client) {
  if (data.claim_token !== undefined && client.publicClient && !data.ticket)
    fail(403, 'Public clients are not allowed to send claims', 'invalid_grant');
  const format = data.claim_token_format ?? (data.claim_token === undefined ? jsonFormat : idFormat);
  if (format !== jsonFormat && format !== idFormat)
    fail(400, 'Claim token format [' + format + '] not supported', 'invalid_request');
  return format === idFormat;
}
function invalid(): never {
  return fail(400, 'Invalid claims', 'invalid_request');
}

// The UMA JWT format carries unsigned, base64url-encoded context attributes.
// Keep them separate from verified identity claims and server attributes.
export function readClaims(value: unknown): PermissionClaims {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return invalid();
  const claims: PermissionClaims = Object.create(null);
  for (const [key, values] of Object.entries(value)) {
    if (key === 'kc' || key.startsWith('kc.')) continue;
    if (!Array.isArray(values) || values.some((v) => typeof v !== 'string')) return invalid();
    claims[key] = [...new Set<string>(values)];
  }
  return claims;
}
export function requestClaims(encoded: string | undefined, ticket?: PermissionClaims) {
  if (encoded === undefined) return ticket;
  if (!/^[\w-]+={0,2}$/.test(encoded)) return invalid();
  const bytes = Buffer.from(encoded, 'base64url');
  if (
    (encoded.includes('=') && encoded.length % 4 !== 0) ||
    bytes.toString('base64url') !== encoded.replace(/=+$/, '')
  )
    return invalid();
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    return invalid();
  }
  const claims = { ...readClaims(value), ...ticket };
  return Object.keys(claims).length ? claims : undefined;
}

export async function permissionSubject(
  tokens: Tokens,
  client: Client,
  token: string | undefined,
  id: boolean,
) {
  if (token === undefined)
    fail(400, 'Subject token can not be null and must be a valid ID or Access Token', 'invalid_request');
  const subject = (await tokens.inspect(token)) ?? (id ? await tokens.inspectId(token) : undefined);
  if (!subject) fail(400, id ? 'Invalid signature' : 'Invalid identity', 'unauthorized_client');
  if (subject.client.id !== client.id) fail(400, 'Token issued to a different client', 'invalid_claim_token');
  const { payload } = subject;
  if (
    !validCertificate(client, payload, tokens.certificate, tokens.enforceCertificate) ||
    (payload.typ === 'DPoP'
      ? !tokens.proof || tokens.proof.jkt !== thumbprint(payload)
      : requiresDPoP(client))
  )
    fail(400, 'Invalid identity', 'unauthorized_client');
  if (payload.typ === 'ID') return { ...subject, payload: { ...payload, typ: 'Bearer' } };
  return subject;
}
