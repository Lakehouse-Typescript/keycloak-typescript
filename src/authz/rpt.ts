import { acrClaim } from '../assurance.js';
import type { JWTPayload } from 'jose';
import type { Client, Directory, User } from '../model.js';
import type { Session } from '../tokens.js';
import type { Grant } from './evaluate.js';
import { tokenClaims } from '../oidc-claims.js';
import { effective } from '../scopes.js';
import { sessionNotes } from '../session-notes.js';
import { lightweightToken, transientToken } from '../token-context.js';
import { pairwiseSubject } from '../pairwise.js';

export function hasAudience(audience: JWTPayload['aud'], client: string) {
  return Array.isArray(audience) ? audience.includes(client) : audience === client;
}

// Java compares permissions by resource and scope overlap. The flag is
// response metadata. Callers still need to check the returned scopes.
export function isUpgrade(previous: Grant[] | undefined, next: Grant[]) {
  if (!previous) return false;
  const retained = new Map<string | undefined, Set<string>>();
  for (const p of next) {
    const scopes = retained.get(p.rsid) ?? new Set<string>();
    for (const scope of p.scopes ?? []) scopes.add(scope);
    retained.set(p.rsid, scopes);
  }
  return previous.every((p) => {
    const current = retained.get(p.rsid);
    return current && (p.scopes?.length ? p.scopes.some((s) => current.has(s)) : !current.size);
  });
}

export async function permissionClaims(
  dir: Directory,
  target: Client,
  identity: { user: User; client: Client; session: Session; payload: JWTPayload },
  issuer: string,
  iat: number,
  exp: number,
) {
  const { client, user, session, payload } = identity;
  const scopes = await effective(
    dir,
    target,
    target.defaultClientScopes.join(' '),
    user,
    session.organization_id,
  );
  const { access } = await tokenClaims(
    dir,
    target,
    user,
    scopes,
    {
      iss: issuer,
      sid: session.sign_in ?? session.id,
      iat,
      exp,
      ...(session.auth_time !== null ? { auth_time: session.auth_time } : {}),
    },
    {
      identity: false,
      lightweight: lightweightToken(payload.jti),
      transient: transientToken(payload.jti),
      notes: sessionNotes(session),
      completed: session.completed_executions,
      acr: acrClaim(target, dir.realm, session.assurance, target.id === session.client_id),
    },
  );
  // The resource server supplies the first token's mappers. Keep the issuing
  // application's identity, its sender binding and any private subject.
  access.azp = client.clientId;
  access.typ = payload.typ;
  if (payload.cnf) access.cnf = payload.cnf;
  const privateSubject = client.id === session.client_id ? session.pairwise_sub : payload.sub;
  if (privateSubject && privateSubject !== user.id && (!access.sub || access.sub === user.id))
    access.sub = privateSubject;
  const mappedAudience = access.aud;
  if (!hasAudience(access.aud, target.clientId)) access.aud = target.clientId;
  const names = scopes.active.map((s) => s.name);
  if (target.serviceAccountsEnabled && !names.includes('service_account')) names.push('service_account');
  return { access, mappedAudience, scope: names.join(' ') };
}

// A target's pairwise mapper can produce a different subject from the login.
// Only accept that subject for this signed grant and the current target sector.
export async function matchesPermissionSubject(
  dir: Directory,
  payload: JWTPayload,
  user: User,
  session: Session,
) {
  if (
    !payload.authorization ||
    typeof payload.resource_server !== 'string' ||
    typeof payload.sub !== 'string'
  )
    return false;
  const row = await dir.table('client').where({ id: payload.resource_server }).first('data');
  if (!row) return false;
  const target: Client = JSON.parse(row.data);
  if (!target.enabled || !target.authorizationServicesEnabled) return false;
  const scopes = await effective(
    dir,
    target,
    target.defaultClientScopes.join(' '),
    user,
    session.organization_id,
  );
  return pairwiseSubject(target, scopes.mappers, user.id) === payload.sub;
}
