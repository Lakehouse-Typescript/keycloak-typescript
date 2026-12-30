import { duplicate } from '../database.js';
import type { Tokens } from '../oidc/tokens.js';
import { digest, invalidGrant, now, random } from '../http.js';
export async function ticket(
  tokens: Pick<Tokens, 'db' | 'realm'>,
  kind: string,
  payload: object,
  ttl: number,
  userId?: string,
) {
  const value = random();
  await tokens.db('tickets').insert({
    hash: digest(value),
    realm: tokens.realm.id,
    kind,
    user_id: userId ?? null,
    payload: JSON.stringify(payload),
    expires: now() + ttl,
  });
  return value;
}
export async function consume<T>(tokens: Tokens, kind: string, value: string): Promise<T> {
  const where = { hash: digest(value), realm: tokens.realm.id, kind };
  const row = await tokens.db('tickets').where(where).where('expires', '>', now()).first();
  if (!row || !(await tokens.db('tickets').where(where).delete()))
    return invalidGrant('Expired or invalid ' + kind);
  return JSON.parse(row.payload);
}

// A unique insert arbitrates simultaneous requests from separate server instances.
export async function reserveProof(
  tokens: Pick<Tokens, 'db' | 'realm'>,
  kind: 'assertion' | 'dpop' | 'saml-incoming' | 'ciba' | 'jwt-grant' | 'federated-jwt',
  identity: string[],
  expires: number,
) {
  const prefix = kind === 'assertion' ? 'client-assertion' : kind;
  const hash = digest(JSON.stringify([prefix, tokens.realm.id, ...identity]));
  await tokens.db('tickets').where({ hash }).where('expires', '<=', now()).del();
  try {
    await tokens.db('tickets').insert({ hash, realm: tokens.realm.id, kind, expires, payload: '{}' });
    return true;
  } catch (error) {
    if (duplicate(error)) return false;
    throw error;
  }
}
