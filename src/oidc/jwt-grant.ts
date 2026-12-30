import { compactVerify, decodeJwt, decodeProtectedHeader, type JWTPayload } from 'jose';
import { claimFilter } from '../broker/broker-profile.js';
import { checkSubjectPolicies, requestPolicies } from '../clients/client-policies.js';
import { missingConsent } from '../account/consent.js';
import { subjectKey } from '../broker/federation.js';
import { fail, invalidGrant, now } from '../http.js';
import { jwtGrant, jwtGrantEnabled, jwtGrantProviders, jwtGrantAudience } from './jwt-grant-config.js';
import type { Client } from '../model.js';
import { jwtProviders, type Provider } from '../providers/providers.js';
import { providerVerifier } from '../providers/provider-verifier.js';
import { signatureAlgorithms } from '../realm/realm-keys.js';
import { effective, requestedScopes } from '../claims/scopes.js';
import { reserveProof } from '../sessions/tickets.js';
import { requireReady, type Tokens } from './tokens.js';

function audiences(tokens: Tokens, client: Client, p: Provider) {
  const raw = client.attributes[jwtGrantAudience];
  if (raw) {
    try {
      const pairs: unknown = JSON.parse(raw);
      if (!Array.isArray(pairs)) throw Error();
      const accepted: string[] = [];
      for (const pair of pairs) {
        if (typeof pair?.key !== 'string' || typeof pair.value !== 'string' || !pair.value) throw Error();
        if (pair.key === p.alias) accepted.push(pair.value);
      }
      if (accepted.length) return accepted;
    } catch {
      return invalidGrant('Invalid JWT authorization grant audience configuration');
    }
  }
  if (
    p.providerId !== 'jwt-authorization-grant' &&
    p.config.allowClientIdAsAudience === 'true' &&
    p.config.clientId
  )
    return [p.config.clientId];
  return [tokens.issuer, tokens.issuer + '/protocol/openid-connect/token'];
}

async function lifetime(tokens: Tokens, p: Provider, claims: JWTPayload) {
  const time = now();
  const c = p.config;
  const max = Number(c.jwtAuthorizationGrantMaxAllowedAssertionExpiration || 300);
  const skew = Number(c.jwtAuthorizationGrantAllowedClockSkew || 0);
  const { exp, iat, nbf, jti } = claims;
  if (exp === undefined || !Number.isSafeInteger(exp)) return invalidGrant('Token exp claim is required');
  if (exp <= time || (nbf !== undefined && (!Number.isSafeInteger(nbf) || nbf > time + skew)))
    return invalidGrant('Token is not active');
  if (iat === undefined) {
    if (exp - time > max)
      return invalidGrant('Token expiration is too far in the future and iat claim not present in token');
  } else {
    if (!Number.isSafeInteger(iat) || iat > time + skew)
      return invalidGrant('Token was issued in the future');
    if (time > iat + max) return invalidGrant('Token was issued too far in the past to be used now');
  }
  if (c.jwtAuthorizationGrantAssertionReuseAllowed?.toLowerCase() !== 'true') {
    if (typeof jti !== 'string' || !jti) return invalidGrant('Token jti claim is required');
    // An issuer ahead by the configured skew can have a later acceptance
    // deadline. The age check includes the final second of that window.
    const deadline = Math.min(exp, (iat ?? time) + max + 1, 2147483647);
    if (!(await reserveProof(tokens, 'jwt-grant', [jti], deadline)))
      return invalidGrant('Token reuse detected');
  }
  return c.jwtAuthorizationGrantLimitAccessTokenExp?.toLowerCase() === 'true' ? exp : Infinity;
}

export async function authorizationGrant(tokens: Tokens, client: Client, data: Record<string, string>) {
  const { assertion } = data;
  if (assertion === undefined) return invalidGrant('Missing parameter:assertion');
  let claims: JWTPayload, alg: string;
  try {
    if (assertion.length > 65536) throw Error();
    alg = decodeProtectedHeader(assertion).alg ?? '';
    claims = decodeJwt(assertion);
  } catch {
    return invalidGrant('The provided assertion is not a valid JWT');
  }
  if (client.publicClient) return invalidGrant('Public client not allowed to use authorization grant');
  if (client.attributes[jwtGrantEnabled]?.toLowerCase() !== 'true')
    return invalidGrant('JWT Authorization Grant is not supported for the requested client');
  const { iss, sub } = claims;
  if (typeof iss !== 'string' || !iss) return invalidGrant('Missing claim: iss');
  if (typeof sub !== 'string' || !sub) return invalidGrant('Missing claim: sub');
  // An unverified issuer only selects an existing provider in the current realm.
  const { dir } = tokens;
  const [p, ambiguous] = await jwtProviders(dir, iss);
  if (!p || ambiguous) return invalidGrant('No Identity Provider for provided issuer');
  if (p.linkOnly) return invalidGrant('Identity Provider is not allowed to perform a login');
  if (!client.attributes[jwtGrantProviders]?.split('##').includes(p.alias))
    return invalidGrant('Identity Provider is not allowed for the client');
  const expected = p.config.jwtAuthorizationGrantAssertionSignatureAlg;
  if (!signatureAlgorithms.includes(alg) || (expected && expected !== alg))
    return invalidGrant('Invalid signature algorithm');
  try {
    if (!p.config.publicKeySignatureVerifier && !(p.config.useJwksUrl === 'true' && p.config.jwksUrl))
      throw Error();
    const verify = providerVerifier(tokens, p);
    if (!verify) throw Error();
    await compactVerify(assertion, verify, { algorithms: [alg] });
  } catch {
    return invalidGrant('Invalid signature');
  }
  const filter = claimFilter(p.config);
  if (filter && !filter(claims)) {
    const name = p.config.claimFilterName!;
    return invalidGrant(
      Object.hasOwn(claims, name)
        ? 'Provider claim filter rejected the assertion'
        : 'Claim ' + name + ' not found',
    );
  }
  const until = await lifetime(tokens, p, claims);
  const link = await dir
    .db('federated_identities')
    .where({ provider_id: p.internalId, subject_key: subjectKey(sub), pending_enrollment: false })
    .first('subject', 'user_id');
  if (!link || link.subject !== sub) return invalidGrant('User not found');
  const user = await dir.get('user', link.user_id);
  if (!user.enabled || user.serviceAccountClientId) return invalidGrant('User is not enabled');
  requireReady(dir, user);
  const scope = await requestedScopes(dir, client, data.scope);
  if (client.consentRequired) {
    const { active } = await effective(dir, client, scope, user, null);
    if ((await missingConsent(dir, user, client, active)).length)
      fail(400, 'Missing consents for the client ' + client.clientId, 'invalid_scope');
  }
  const rules = requestPolicies(tokens.realm, client, {
    grant: jwtGrant,
    identityProvider: p.alias,
    scope: data.scope ?? '',
  });
  const restricted = checkSubjectPolicies(rules, claims, data.scope);
  const allowed = audiences(tokens, client, p);
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.some((value) => typeof value === 'string' && allowed.includes(value)))
    return invalidGrant('Invalid token audience');
  if (aud.length !== 1) return invalidGrant('Multiple audiences not allowed');
  if (rules.some((r) => r.executor === 'holder-of-key-enforcer')) tokens.enforceCertificate = true;
  if (rules.some((r) => r.executor === 'use-lightweight-access-token')) tokens.lightweight = true;
  const evaluated = await effective(dir, client, scope, user, null, undefined, restricted);
  const session = await tokens.create(client, user, scope, {
    transient: true,
    authenticatedAt: null,
    evaluated,
  });
  tokens.assertionUser = user.id;
  return tokens.issue(client, user, session, {
    refresh: false,
    evaluated,
    assertion: { until, restricted: !!restricted },
  });
}
