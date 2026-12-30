import { checkSubjectPolicies, executors } from '../clients/client-policies.js';
import { boundCertificate, certificateMismatch } from '../certificates/mtls.js';
import { thumbprint } from './dpop.js';
import { requestedScopes } from '../claims/scopes.js';
import { fail, invalidGrant } from '../http.js';
import type { Client } from '../model.js';
import { requireReady, type Tokens } from './tokens.js';

export const exchangeGrant = 'urn:ietf:params:oauth:grant-type:token-exchange';
const prefix = 'urn:ietf:params:oauth:token-type:';
const access = prefix + 'access_token',
  identity = prefix + 'id_token';

export async function exchange(
  tokens: Tokens,
  client: Client,
  data: Record<string, string>,
  audiences: string[],
) {
  if (client.publicClient || client.attributes['standard.token.exchange.enabled'] !== 'true')
    fail(400, 'Client not allowed to exchange tokens', 'unauthorized_client');
  if (
    data.subject_token_type !== access ||
    !data.subject_token ||
    data.actor_token ||
    data.actor_token_type ||
    data.requested_subject ||
    data.requested_issuer ||
    data.subject_issuer
  )
    fail(400, 'Invalid token exchange request', 'invalid_request');
  const type = data.requested_token_type ?? access;
  if (type !== access && type !== identity) fail(400, 'requested_token_type unsupported', 'invalid_request');
  const subject = await tokens.inspect(data.subject_token);
  if (!subject) return invalidGrant('Invalid subject token');
  if (subject.payload.cnf && subject.client.id !== client.id)
    fail(
      400,
      'Sender-constrained token exchange rejected as the token was not issued for the requesting client',
      'invalid_request',
    );
  const cert = boundCertificate(subject.payload);
  if (cert !== undefined) {
    if (!tokens.certificate || cert !== tokens.certificate) fail(400, certificateMismatch, 'invalid_request');
    tokens.enforceCertificate = true;
  }
  if (subject.payload.typ === 'DPoP') {
    if (!tokens.proof) fail(400, 'DPoP proof is missing', 'invalid_request');
    if (tokens.proof.jkt !== thumbprint(subject.payload))
      fail(400, "DPoP confirmation doesn't match DPoP proof", 'invalid_request');
  } else if (subject.payload.cnf && !cert) return invalidGrant('Invalid subject token');
  const aud = subject.payload.aud;
  if (
    subject.client.id !== client.id &&
    !(Array.isArray(aud) ? aud.includes(client.clientId) : aud === client.clientId)
  )
    fail(403, 'Client is not within the token audience', 'access_denied');
  const restrictedScopes = checkSubjectPolicies(
    executors(tokens.realm, client, { grant: exchangeGrant, scope: data.scope ?? '' }),
    subject.payload,
    data.scope,
  );
  for (const name of audiences) {
    const target = await tokens.dir.byName('client', name);
    if (!target?.enabled || target.protocol !== 'openid-connect')
      fail(400, 'Requested audience not available: ' + name, 'invalid_request');
  }
  requireReady(tokens.dir, subject.user);
  const result = await tokens.issue(client, subject.user, subject.session, {
    refresh: false,
    scope: await requestedScopes(tokens.dir, client, data.scope),
    exchange: {
      restrictedScopes,
      audiences,
      identityOnly: type === identity,
      until:
        client.attributes['standard.token.exchange.allowTokenExpirationAfterSubjectTokenExpiration'] ===
        'true'
          ? Infinity
          : subject.payload.exp!,
    },
  });
  if (type === identity)
    return {
      ...result,
      access_token: result.id_token,
      id_token: undefined,
      token_type: 'N_A',
      issued_token_type: type,
    };
  return { ...result, issued_token_type: type };
}
