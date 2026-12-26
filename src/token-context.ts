import { randomBytes, randomUUID } from 'node:crypto';
import type { Client } from './model.js';
import type { Session } from './tokens.js';

const grants = new Map([
  ['authorization_code', 'ac'],
  ['password', 'ro'],
  ['client_credentials', 'cc'],
  ['refresh_token', 'rt'],
  ['urn:ietf:params:oauth:grant-type:device_code', 'dg'],
  ['urn:openid:params:grant-type:ciba', 'ci'],
  ['urn:ietf:params:oauth:grant-type:jwt-bearer', 'ag'],
  ['urn:ietf:params:oauth:grant-type:token-exchange', 'te'],
  ['urn:ietf:params:oauth:grant-type:uma-ticket', 'pg'],
]);
export const lightweightClient = (client: Client) =>
  client.attributes['client.use.lightweight.access.token.enabled']?.toLowerCase() === 'true';
export const lightweightToken = (id: unknown) =>
  typeof id === 'string' && /^(?:on|of|tr)lt[a-z]{2}:/.test(id);
export const assertionToken = (id: unknown) => typeof id === 'string' && /^tr(?:lt|rt)ag:/.test(id);
export const transientToken = (id: unknown) =>
  assertionToken(id) || (typeof id === 'string' && /^trlt[a-z]{2}:/.test(id));

// Keep the downscoping decision with this individual signed token across policy edits.
export const downscopedToken = (id: unknown) =>
  typeof id === 'string' && /^(?:on|of|tr)(?:lt|rt)(?:te|ag):~/.test(id);

export function tokenPrefix(lightweight: boolean, grant?: string, offline = false, transient = false) {
  const session = transient ? 'tr' : offline ? 'of' : 'on';
  return session + (lightweight ? 'lt' : 'rt') + (grants.get(grant ?? '') ?? 'na') + ':';
}

// A browser sid is shared by several grants. Bind each token to the exact
// issuing grant while keeping its identifier inside the 64-byte revocation key.
export function grantTokenId(session: Session, prefix = '') {
  if (assertionToken(prefix)) return prefix + randomUUID();
  if (!transientToken(prefix) && (!session.sign_in || session.sign_in === session.id))
    return prefix + randomUUID();
  const grant = Buffer.from(session.id.replaceAll('-', ''), 'hex').toString('base64url');
  return prefix + randomBytes(16).toString('base64url') + '.' + grant;
}
export function tokenGrant(jti: string, sid: string | undefined) {
  const raw = jti.slice(jti.indexOf(':') + (downscopedToken(jti) ? 2 : 1));
  const index = raw.indexOf('.');
  if (index === -1) return sid;
  // The previous format used a hyphenated UUID before the encoded grant ID.
  if ((index !== 22 && index !== 36) || raw.length !== index + 23) return;
  const hex = Buffer.from(raw.slice(index + 1), 'base64url').toString('hex');
  if (hex.length !== 32) return;
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
}
