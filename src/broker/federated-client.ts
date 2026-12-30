import { kubernetesKeys } from '../providers/provider-key-cache.js';
import { compactVerify, decodeJwt } from 'jose';
import { fail, now } from '../http.js';
import type { Tokens } from '../oidc/tokens.js';
import type { Client } from '../model.js';
import { jwtProviders, type Provider } from '../providers/providers.js';
import {
  federation,
  assertionProvider,
  providerAttribute,
  subjectAttribute,
  federated,
  mappingId,
} from './federated-config.js';
import { providerVerifier } from '../providers/provider-verifier.js';
import { signatureAlgorithms } from '../realm/realm-keys.js';
import { reserveProof } from '../sessions/tickets.js';

function invalid(): never {
  fail(401, 'Invalid client or Invalid client credentials', 'invalid_client');
}

// Unverified claims can only select a preconfigured realm provider and client.
export async function selectFederated(tokens: Tokens, issuer: string, subject: string) {
  const { dir, db } = tokens;
  if (!federation(db).federated) invalid();
  const [provider, other] = await jwtProviders(dir, issuer, assertionProvider);
  if (!provider || other || (provider.providerId === 'kubernetes' && !federation(db).kubernetes)) invalid();
  const row = await db('federated_clients')
    .where({ realm: dir.realm.id, mapping: mappingId(provider.alias, subject) })
    .first('client_id');
  if (!row) invalid();
  const saved = await dir.table('client').where({ id: row.client_id }).first('data');
  if (!saved) invalid();
  const client: Client = JSON.parse(saved.data);
  if (
    client.clientAuthenticatorType !== federated ||
    client.attributes[providerAttribute] !== provider.alias ||
    client.attributes[subjectAttribute] !== subject
  )
    invalid();
  return { id: client.clientId, provider };
}

export async function verifyFederated(tokens: Tokens, client: Client, p: Provider, value: string) {
  const c = p.config,
    kube = p.providerId === 'kubernetes',
    subject = client.attributes[subjectAttribute];
  if (!subject || !c.issuer || client.attributes[providerAttribute] !== p.alias) invalid();
  const audience =
    !kube && c.allowClientIdAsAudience?.toLowerCase() === 'true' && c.clientId ? c.clientId : tokens.issuer;
  const skew = Number(c.allowedClockSkew || 0);
  const age = Number(c.fedClientAssertionMaxExp) || (kube ? 3600 : 300);
  let verified;
  try {
    const provider = kube ? await kubernetesKeys(tokens, p) : p;
    const key = providerVerifier(tokens, provider);
    if (!key) invalid();
    verified = await compactVerify(value, key, { algorithms: signatureAlgorithms });
  } catch {
    return invalid();
  }
  const { aud, exp, iat, nbf, jti, iss, sub } = decodeJwt(value);
  if (iss !== c.issuer || sub !== subject) invalid();
  const reject = (reason: string): never => fail(400, reason, 'invalid_client');
  const audiences = Array.isArray(aud) ? aud : [aud];
  if (!audiences.includes(audience)) reject('Invalid token audience');
  if (audiences.length !== 1) reject('Multiple audiences not allowed');
  const time = now();
  if (exp === undefined || !Number.isSafeInteger(exp)) return reject('Token exp claim is required');
  if (exp <= time || (nbf !== undefined && (!Number.isSafeInteger(nbf) || nbf > time + skew)))
    reject('Token is not active');
  if (iat === undefined) {
    if (exp - time > age)
      reject('Token expiration is too far in the future and iat claim not present in token');
  } else {
    if (!Number.isSafeInteger(iat) || iat > time + skew) reject('Token was issued in the future');
    if (time > iat + age) reject('Token was issued too far in the past to be used now');
  }
  if (!kube && c.supportsClientAssertionReuse?.toLowerCase() !== 'true') {
    if (!jti || typeof jti !== 'string') return reject('Token jti claim is required');
    const until = iat === undefined ? exp : Math.min(exp, iat + age + 1);
    if (until > 2147483647) invalid();
    if (!(await reserveProof(tokens, 'federated-jwt', [jti], until))) reject('Token reuse detected');
  }
  return { audience, algorithm: verified.protectedHeader.alg };
}
