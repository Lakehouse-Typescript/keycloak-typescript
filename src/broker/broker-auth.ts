import { randomUUID } from 'node:crypto';
import { importJWK, SignJWT } from 'jose';
import * as oidc from 'openid-client';
import { fail, now } from '../http.js';
import { publicKeys, rsaSigning, selectKey, signatureAlgorithms } from '../realm/realm-keys.js';
import type { Provider } from '../providers/providers.js';
import type { Tokens } from '../oidc/tokens.js';

export function brokerAuth(tokens: Tokens, c: Provider['config'], tokenUrl: string): oidc.ClientAuth {
  const secret = c.clientSecret;
  const method = c.clientAuthMethod || (secret ? 'client_secret_post' : 'none');
  if (method === 'none' && !secret) return oidc.None();
  if (method === 'client_secret_post' && secret) return oidc.ClientSecretPost(secret);
  if (method === 'client_secret_basic' && secret) return oidc.ClientSecretBasic(secret);
  if (method === 'client_secret_basic_unencoded' && secret) {
    return (_as, client, _body, headers) => {
      const value = Buffer.from(client.client_id + ':' + secret).toString('base64');
      headers.set('authorization', 'Basic ' + value);
    };
  }
  const shared = method === 'client_secret_jwt';
  if (shared ? !secret : method !== 'private_key_jwt') fail(400, 'Unsupported client authentication method');
  const alg = c.clientAssertionSigningAlg || (shared ? 'HS256' : 'RS256');
  if (!(shared ? ['HS256', 'HS384', 'HS512'] : signatureAlgorithms).includes(alg))
    fail(400, 'Invalid provider client assertion algorithm');

  // Select the active key at exchange time, including when it changed during browser sign-in.
  return async (_as, client, body) => {
    const record = shared ? undefined : await selectKey(tokens.db, tokens.realm, alg);
    const key = record ? await importJWK(record.key, alg) : new TextEncoder().encode(secret!);
    const kid = record?.key.kid;
    const x5t =
      kid && c.jwtX509HeadersEnabled === 'true' && rsaSigning.includes(alg)
        ? publicKeys(tokens.realm).find((k) => k.kid === kid)?.x5t
        : undefined;
    const issued = now();
    const assertion = await new SignJWT({ typ: 'JWT' })
      .setProtectedHeader({ typ: 'JWT', alg, ...(kid ? { kid } : {}), ...(x5t ? { x5t } : {}) })
      .setIssuer(client.client_id)
      .setSubject(client.client_id)
      .setAudience(c.clientAssertionAudience?.trim() || tokenUrl)
      .setJti(randomUUID())
      .setIssuedAt(issued)
      .setExpirationTime(issued + tokens.realm.accessCodeLifespan)
      .sign(key);
    body.set('client_id', client.client_id);
    body.set('client_assertion_type', 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
    body.set('client_assertion', assertion);
  };
}
