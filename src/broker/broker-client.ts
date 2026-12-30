import { upstreamAuthTime } from './broker-request.js';
import { claimFilter, oidcProfile } from './broker-profile.js';
import { brokerAuth } from './broker-auth.js';
import { pinnedProviderKeys } from './broker-keys.js';
import { signatureAlgorithms } from '../realm/realm-keys.js';
import { boundedDocument } from '../providers/remote-document.js';
import { createHash } from 'node:crypto';
import { createLocalJWKSet, jwtVerify } from 'jose';
import type { Data } from '../model.js';
import { providerKeyCache } from '../providers/provider-key-cache.js';
import * as oidc from 'openid-client';
import type { Provider } from '../providers/providers.js';
import type { Tokens } from '../oidc/tokens.js';
import { fail, string } from '../http.js';
import { validProviderUrl } from '../providers/provider-url.js';
import { sealLogout } from './upstream-logout.js';

export function remoteClient(tokens: Tokens, p: Provider) {
  const c = p.config;
  const issuer = c.issuer;
  if (!issuer || !URL.canParse(issuer) || !validProviderUrl(new URL(issuer)) || issuer === tokens.issuer)
    fail(400, 'Invalid identity provider issuer');
  const url = new URL(issuer);
  const same = url.origin === new URL(tokens.issuer).origin;
  if (same ? !/^\/realms\/[^/]+$/.test(url.pathname) : !tokens.identityProviderOrigins.has(url.origin))
    fail(400, 'Identity provider origin is not configured');
  const endpoint = (key: string, action: string) => {
    const path = issuer + '/protocol/openid-connect/' + action;
    const value = c[key] || (same ? path : undefined);
    if (!value || !URL.canParse(value)) fail(400, 'Missing identity provider endpoint');
    const target = new URL(value);
    if (target.origin !== url.origin || !validProviderUrl(target) || (same && target.href !== path))
      fail(400, 'Invalid identity provider endpoint');
    return target.href;
  };
  const clientId = string(c.clientId, 'clientId');
  const pinned = pinnedProviderKeys(c);
  const authUrl = endpoint('authorizationUrl', 'auth'),
    tokenUrl = endpoint('tokenUrl', 'token'),
    jwks = pinned ? undefined : endpoint('jwksUrl', 'certs');
  const info =
    c.userInfoUrl && c.disableUserInfo !== 'true' ? endpoint('userInfoUrl', 'userinfo') : undefined;
  const algorithm = c.idTokenSignatureAlgorithm || 'RS256';
  if (!signatureAlgorithms.includes(algorithm)) fail(400, 'Unsupported ID token signature algorithm');
  const config = new oidc.Configuration(
    {
      issuer,
      authorization_endpoint: authUrl,
      token_endpoint: tokenUrl,
      ...(jwks ? { jwks_uri: jwks } : {}),
      ...(info
        ? { userinfo_endpoint: info, userinfo_signing_alg_values_supported: signatureAlgorithms }
        : {}),
    },
    clientId,
    { id_token_signed_response_alg: algorithm },
    brokerAuth(tokens, c, tokenUrl),
  );
  if (jwks) {
    const cache = providerKeyCache(tokens, p, jwks);
    if (cache) oidc.setJwksCache(config, cache);
    oidc.enableNonRepudiationChecks(config);
  }
  config.timeout = 10;
  if (url.protocol === 'http:') oidc.allowInsecureRequests(config);
  let signedInfo = false;
  config[oidc.customFetch] = async (target, options) => {
    if (target !== tokenUrl && target !== jwks && target !== info)
      throw Error('Unexpected provider endpoint');
    const body = options.body;
    if (body != null && typeof body !== 'string' && !(body instanceof URLSearchParams))
      throw Error('Unexpected request body');
    const response = await fetch(target, { ...options, body: body ?? null, redirect: 'error' });
    // The library's signature check requires a JWKS URL. Verify signed UserInfo locally for pinned keys.
    if (
      target === info &&
      response.ok &&
      response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() === 'application/jwt'
    ) {
      signedInfo = true;
      if (!pinned) return response;
      const jwt = await boundedDocument(response);
      await jwtVerify(jwt, pinned, { issuer, audience: clientId, algorithms: signatureAlgorithms });
      return new Response(jwt, { status: response.status, headers: response.headers });
    }
    return response;
  };
  const userInfo = async (access: string, subject: string) => {
    if (!info) return;
    const claims = await oidc.fetchUserInfo(config, access, subject);
    // The library compares these claims when present. Signed profiles must include both.
    if (signedInfo && (claims.iss === undefined || claims.aud === undefined)) throw Error();
    return claims;
  };
  return {
    config,
    userInfo,
    pinned,
    algorithm,
    redirect: tokens.issuer + '/broker/' + encodeURIComponent(p.alias) + '/endpoint',
  };
}
// Keep the verified upstream IDs independent of profile mappers and user-visible notes.
export function brokerKey(provider: Provider, claim: 'sub' | 'sid', value: string) {
  const { issuer, clientId } = provider.config;
  // Lowercase hex also compares exactly under case-insensitive database collations.
  return createHash('sha256')
    .update(JSON.stringify([provider.internalId, issuer, clientId, claim, value]))
    .digest('hex');
}
export interface BrokerBinding {
  subject: string;
  session: string | null;
  logout?: string | null;
}
export interface Authorization {
  maxAge?: number;
  verifier: string;
  nonce: string;
}
export async function authorization(
  tokens: Tokens,
  p: Provider,
  state: string,
  request: Authorization,
  params: Record<string, string>,
) {
  const { config, redirect } = remoteClient(tokens, p);
  const scope = [
    ...new Set(['openid', ...(p.config.defaultScope || 'email profile').split(/\s+/).filter(Boolean)]),
  ].join(' ');
  return oidc.buildAuthorizationUrl(config, {
    ...params,
    scope,
    redirect_uri: redirect,
    state,
    nonce: request.nonce,
    code_challenge: await oidc.calculatePKCECodeChallenge(request.verifier),
    code_challenge_method: 'S256',
  });
}
export async function exchangeIdentity(
  tokens: Tokens,
  p: Provider,
  q: Record<string, string>,
  request: Authorization,
  verifyAccess: boolean,
) {
  const { config, userInfo, pinned, algorithm, redirect } = remoteClient(tokens, p);
  const url = new URL(redirect);
  url.search = new URLSearchParams(q).toString();
  try {
    const grant = await oidc.authorizationCodeGrant(config, url, {
      pkceCodeVerifier: request.verifier,
      expectedState: q.state!,
      expectedNonce: request.nonce,
      idTokenExpected: true,
    });
    if (pinned) {
      if (!grant.id_token) throw Error();
      await jwtVerify(grant.id_token, pinned, {
        algorithms: [algorithm],
        issuer: p.config.issuer!,
        audience: p.config.clientId!,
      });
    }
    const claims = grant.claims();
    if (!claims?.sub || (claims.azp !== undefined && claims.azp !== p.config.clientId)) throw Error();
    const authTime = upstreamAuthTime(p, claims.auth_time, request.maxAge);
    const accepts = claimFilter(p.config);
    if (accepts && !accepts(claims)) return null;
    let access: Data | undefined;
    if (verifyAccess) {
      const cached = oidc.getJwksCache(config);
      const verify = pinned ?? (cached && createLocalJWKSet(cached.jwks));
      if (!verify) throw Error();
      const keycloak = p.providerId === 'keycloak-oidc';
      const { payload } = await jwtVerify(grant.access_token, verify, {
        issuer: p.config.issuer!,
        subject: claims.sub,
        algorithms: keycloak ? [algorithm] : signatureAlgorithms,
        requiredClaims: keycloak ? ['exp', 'iat', 'azp'] : ['exp'],
      });
      if (payload.azp !== undefined && payload.azp !== p.config.clientId) throw Error();
      if (keycloak && payload.typ !== 'Bearer') throw Error();
      access = payload;
    }
    const profile = await userInfo(grant.access_token, claims.sub);
    const sid = claims.sid ?? grant.session_state;
    const binding: BrokerBinding = {
      subject: brokerKey(p, 'sub', claims.sub),
      session: typeof sid === 'string' && sid ? brokerKey(p, 'sid', sid) : null,
    };
    binding.logout = await sealLogout(tokens, p, binding.subject, grant.id_token);
    const identity = oidcProfile(claims, profile);
    const combined: Data = { ...claims, ...profile, sub: claims.sub };
    if (identity.email_verified === undefined) delete combined.email_verified;
    else combined.email_verified = identity.email_verified;
    return { claims: combined, identity, authTime, verified: { id: claims, access }, binding };
  } catch {
    fail(400, 'Identity provider sign-in could not be verified');
  }
}
