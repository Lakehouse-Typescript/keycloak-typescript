import { maxSize, remoteDocument } from '../providers/remote-document.js';
import { createPublicKey, X509Certificate } from 'node:crypto';
import { CompactEncrypt, importJWK, type JWK, type JWTPayload } from 'jose';
import { fail, object, string } from '../http.js';
import type { Client } from '../model.js';
import type { Tokens } from '../oidc/tokens.js';
import { signatureAlgorithms, signClaims } from '../realm/realm-keys.js';

export const requestSignatures = [...signatureAlgorithms, 'HS256', 'HS384', 'HS512'];
export const encryptionAlgorithms = [
  'RSA-OAEP',
  'RSA-OAEP-256',
  'ECDH-ES',
  'ECDH-ES+A128KW',
  'ECDH-ES+A192KW',
  'ECDH-ES+A256KW',
];
export const contentAlgorithms = [
  'A128GCM',
  'A192GCM',
  'A256GCM',
  'A128CBC-HS256',
  'A192CBC-HS384',
  'A256CBC-HS512',
];

export function readClientKeys(text: string, { publicOnly = false } = {}): JWK[] {
  try {
    if (Buffer.byteLength(text) > maxSize) throw Error();
    const { keys } = object(JSON.parse(text));
    if (!Array.isArray(keys) || !keys.length || keys.length > 64) throw Error();
    return keys.map((raw) => {
      const entry = object(raw);
      if (
        publicOnly &&
        ['k', 'd', 'p', 'q', 'dp', 'dq', 'qi', 'oth'].some((name) => Object.hasOwn(entry, name))
      )
        throw Error();
      const { kty, n, e, x, y, crv } = entry;
      if (!['RSA', 'EC', 'OKP'].includes(String(kty))) throw Error();
      const key = createPublicKey({ format: 'jwk', key: { kty, n, e, x, y, crv } as JWK });
      if (key.asymmetricKeyType === 'rsa' && (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048)
        throw Error();
      const pub: JWK = key.export({ format: 'jwk' });
      for (const prop of ['kid', 'use', 'alg'] as const)
        if (entry[prop] != null) pub[prop] = string(entry[prop], prop, 512);
      if (pub.use && !['sig', 'enc'].includes(pub.use)) throw Error();
      if (entry.key_ops !== undefined) {
        if (!Array.isArray(entry.key_ops) || entry.key_ops.some((o) => typeof o !== 'string')) throw Error();
        pub.key_ops = entry.key_ops.filter((o) =>
          ['verify', 'encrypt', 'wrapKey', 'deriveBits', 'deriveKey'].includes(o),
        );
      }
      if (entry.x5c !== undefined) {
        if (!Array.isArray(entry.x5c) || !entry.x5c.length) throw Error();
        const chain = entry.x5c.map(
          (c) => new X509Certificate(Buffer.from(string(c, 'certificate', maxSize), 'base64')),
        );
        if (!chain[0]!.publicKey.equals(key)) throw Error();
        pub.x5c = chain.map((c) => c.raw.toString('base64'));
      }
      return pub;
    });
  } catch {
    return fail(400, 'Invalid client JSON Web Key Set');
  }
}
export function validateClientKeys(attributes: Client['attributes']) {
  for (const [name, value] of Object.entries(attributes)) {
    if (/private[._-]?key/i.test(name) || /-----BEGIN [^-]*PRIVATE KEY-----/.test(value))
      fail(400, 'Only client public keys may be configured');
  }
  for (const name of [
    'access.token.signed.response.alg',
    'authorization.signed.response.alg',
    'id.token.signed.response.alg',
    'user.info.response.signature.alg',
  ]) {
    const alg = attributes[name];
    if (alg && !signatureAlgorithms.includes(alg)) fail(400, 'Unsupported token signature algorithm');
  }
  const pin = attributes['token.endpoint.auth.signing.alg'];
  const maxAge = attributes['token.endpoint.auth.signing.max.exp'];
  if (pin && !requestSignatures.includes(pin)) fail(400, 'Unsupported client authentication algorithm');
  if (maxAge && (!/^[1-9][0-9]*$/.test(maxAge) || Number(maxAge) > 2147483647))
    fail(400, 'Invalid client assertion lifetime');
  const signature = attributes['request.object.signature.alg'];
  const algorithm = attributes['request.object.encryption.alg'];
  const content = attributes['request.object.encryption.enc'];
  if (signature && !requestSignatures.includes(signature))
    fail(400, 'Unsupported request signature algorithm');
  if (algorithm && !encryptionAlgorithms.includes(algorithm))
    fail(400, 'Unsupported request encryption algorithm');
  if (content && !contentAlgorithms.includes(content)) fail(400, 'Unsupported request content encryption');
  for (const prefix of ['id.token', 'user.info', 'authorization']) {
    const alg = attributes[prefix + '.encrypted.response.alg'],
      enc = attributes[prefix + '.encrypted.response.enc'];
    if (alg && !encryptionAlgorithms.includes(alg)) fail(400, 'Unsupported key management algorithm');
    if (enc && (!alg || !contentAlgorithms.includes(enc))) fail(400, 'Invalid content encryption settings');
  }
  if (attributes['use.jwks.string'] === 'true' && !attributes['jwks.string'])
    fail(400, 'Missing client keys');
  if (attributes['jwks.string'])
    attributes['jwks.string'] = JSON.stringify({ keys: readClientKeys(attributes['jwks.string']) });
}
export async function clientKeys(tokens: Tokens, client: Client) {
  const a = client.attributes;
  return a['use.jwks.url'] === 'true'
    ? readClientKeys(
        await remoteDocument(
          new URL(a['jwks.url'] ?? ''),
          tokens.clientJwksOrigins,
          'application/jwk-set+json, application/json',
        ),
      )
    : a['use.jwks.string'] === 'true'
      ? readClientKeys(a['jwks.string'] ?? '')
      : [];
}
export async function clientSigningKeys(tokens: Tokens, client: Client): Promise<JWK[]> {
  if (client.attributes['use.jwks.url'] === 'true' || client.attributes['use.jwks.string'] === 'true')
    return clientKeys(tokens, client);
  const a = client.attributes,
    cert = a['jwt.credential.certificate'],
    pem = a['jwt.credential.public.key'],
    kid = a['jwt.credential.kid'];
  if (!cert && !pem) return [];
  const key = cert
    ? new X509Certificate(cert.includes('-----BEGIN') ? cert : Buffer.from(cert, 'base64')).publicKey
    : createPublicKey(
        pem!.includes('-----BEGIN')
          ? pem!
          : { key: Buffer.from(pem!, 'base64'), format: 'der', type: 'spki' },
      );
  return [{ ...key.export({ format: 'jwk' }), use: 'sig', ...(kid ? { kid } : {}) }];
}

type ResponseType = 'id.token' | 'user.info' | 'authorization';
export async function encryptResponse(
  tokens: Tokens,
  client: Client,
  prefix: ResponseType,
  content: string,
  nested: boolean,
) {
  const encrypt = await responseEncryptor(tokens, client, prefix, nested);
  return encrypt(content);
}
export async function responseEncryptor(
  tokens: Tokens,
  client: Client,
  prefix: ResponseType,
  nested: boolean,
) {
  const a = client.attributes,
    alg = a[prefix + '.encrypted.response.alg'];
  if (!alg) return async (content: string) => content;
  const enc = a[prefix + '.encrypted.response.enc'] || 'A128CBC-HS256';
  try {
    if (!encryptionAlgorithms.includes(alg) || !contentAlgorithms.includes(enc)) throw Error();
    const keys = await clientKeys(tokens, client);
    const recipient = keys.find(
      (key) =>
        key.use === 'enc' &&
        key.alg === alg &&
        (alg.startsWith('RSA') ? key.kty === 'RSA' : key.kty === 'EC') &&
        (!key.key_ops ||
          key.key_ops.some((op) =>
            alg.startsWith('RSA')
              ? ['encrypt', 'wrapKey'].includes(op)
              : ['deriveKey', 'deriveBits'].includes(op),
          )),
    );
    if (!recipient) throw Error();
    const key = await importJWK(recipient, alg);
    const header = {
      alg,
      enc,
      ...(recipient.kid ? { kid: recipient.kid } : {}),
      ...(nested ? { cty: 'JWT' } : {}),
    };
    return async (content: string) => {
      try {
        return await new CompactEncrypt(new TextEncoder().encode(content))
          .setProtectedHeader(header)
          .encrypt(key);
      } catch {
        return fail(500, 'Unable to encrypt the client response', 'unknown_error');
      }
    };
  } catch {
    return fail(500, 'Unable to encrypt the client response', 'unknown_error');
  }
}
export async function userInfoResponse(tokens: Tokens, client: Client, claims: JWTPayload) {
  const alg = client.attributes['user.info.response.signature.alg'];
  if (!alg && !client.attributes['user.info.encrypted.response.alg']) return claims;
  const body = alg
    ? await signClaims(tokens.db, tokens.realm, alg, { ...claims, iss: tokens.issuer, aud: client.clientId })
    : JSON.stringify(claims);
  return encryptResponse(tokens, client, 'user.info', body, !!alg);
}
