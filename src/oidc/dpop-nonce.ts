import type { FastifyRequest, FastifyReply } from 'fastify';
import { decodeProtectedHeader, importJWK, jwtVerify } from 'jose';
import type { DB } from '../database.js';
import { HttpError, now, random } from '../http.js';
import type { Client, Realm } from '../model.js';
import { claimSigner, status } from '../realm/realm-keys.js';
import type { Tokens } from './tokens.js';
import { cors } from '../web.js';

const defaults = new WeakSet<FastifyRequest>();
export function requireNonce(req: FastifyRequest) {
  defaults.add(req);
}
const typ = 'dpop-nonce+jwt';
const lifetime = 60;

export class NonceChallenge extends HttpError {
  readonly #realm: Realm;
  readonly #resource: Client | undefined;
  constructor(
    realm: Realm,
    private readonly issuer: string,
    private readonly audience: string,
    private readonly jkt: string,
    resource?: Client,
  ) {
    super(resource ? 401 : 400, 'A fresh nonce is required in the DPoP proof', 'use_dpop_nonce');
    this.#realm = realm;
    this.#resource = resource;
  }
  async respond(db: DB, req: FastifyRequest, reply: FastifyReply) {
    // Issue after any surrounding resource transaction has rolled back. A newly
    // provisioned signing key must be visible on every node handling the retry.
    const sign = await claimSigner(db, this.#realm, 'HS512', typ);
    const iat = now();
    const nonce = await sign({
      iss: this.issuer,
      aud: this.audience,
      sub: this.jkt,
      iat,
      exp: iat + lifetime,
      jti: random(),
    });
    reply.header('DPoP-Nonce', nonce);
    if (this.#resource) {
      cors(req, reply, this.#resource);
      reply.header('WWW-Authenticate', 'DPoP error="use_dpop_nonce"');
    }
    if (reply.hasHeader('access-control-allow-origin'))
      reply.header(
        'Access-Control-Expose-Headers',
        this.#resource ? 'DPoP-Nonce, WWW-Authenticate' : 'DPoP-Nonce',
      );
    return reply.code(this.status).send({ error: this.oauth, error_description: this.message });
  }
}

async function valid(realm: Realm, issuer: string, audience: string, jkt: string, nonce: unknown) {
  if (typeof nonce !== 'string' || !nonce || nonce.length > 2048) return false;
  try {
    const { kid } = decodeProtectedHeader(nonce);
    if (!kid) return false;
    const record = realm.signing.find(
      (r) => r.key.kid === kid && r.key.alg === 'HS512' && r.key.use === 'sig' && status(r) !== 'DISABLED',
    );
    if (!record) return false;
    await jwtVerify(nonce, await importJWK(record.key, 'HS512'), {
      algorithms: ['HS512'],
      typ,
      issuer,
      audience,
      subject: jkt,
      requiredClaims: ['jti', 'exp', 'iat'],
      maxTokenAge: lifetime,
      currentDate: new Date(now() * 1000),
    });
    return true;
  } catch {
    return false;
  }
}

export async function checkNonce(
  tokens: Tokens,
  req: FastifyRequest,
  jkt: string,
  nonce: unknown,
  resource?: Client,
) {
  const override = tokens.realm.attributes?.['dpop.nonce.required'];
  if (override === 'false' || (override === undefined && !defaults.has(req))) return;
  // RFC 9449 separates resource and authorization server nonces even on one origin.
  const audience = 'urn:dpop:' + (resource ? 'resource' : 'authorization') + ':' + tokens.realm.id;
  if (!(await valid(tokens.realm, tokens.issuer, audience, jkt, nonce)))
    throw new NonceChallenge(tokens.realm, tokens.issuer, audience, jkt, resource);
}
