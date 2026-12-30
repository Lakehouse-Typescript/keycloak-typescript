import { claimFormat, permissionSubject, requestClaims, type PermissionClaims } from './claims.js';
import { hasAudience, isUpgrade } from './rpt.js';
import { sharedScopes, submitRequests } from './sharing.js';
import { userEvent } from '../observability/events.js';
import { HttpError } from '../http.js';
import { thumbprint, tokenProof } from '../oidc/dpop.js';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type { JWTPayload } from 'jose';
import { fail, invalidGrant, object } from '../http.js';
import { boundCertificate } from '../certificates/mtls.js';
import { clientAuth, requireReady, type Tokens } from '../oidc/tokens.js';
import type { Client, User } from '../model.js';
import { cors } from '../web.js';
import { consume } from '../sessions/tickets.js';
import { evaluate, type Grant } from './evaluate.js';
import { Resources } from './resources.js';
import { fromTicket, prior, select, permissionLimit, satisfies } from './selection.js';
import { readServer } from './store.js';

export const umaGrant = 'urn:ietf:params:oauth:grant-type:uma-ticket';
export interface PermissionTicket {
  claims?: PermissionClaims;
  client: string;
  requests: (
    { id: string; owner: string; managed: boolean; scopes: string[] } | { id: null; scopes: string[] }
  )[];
}
export interface Authorization {
  client: string;
  audience: string;
  permissions: Grant[];
  refreshScope?: string;
}
export async function renewAuthorization(
  tokens: Tokens,
  client: Client,
  user: User,
  scope: string,
  claims: JWTPayload,
  auth: Authorization,
) {
  const target = await tokens.dir.byName('client', auth.audience);
  if (!target?.enabled || target.id !== auth.client || !target.authorizationServicesEnabled)
    return invalidGrant();
  const server = await readServer(tokens.dir, target);
  const resources = new Resources(server, target.id);
  const { grants } = await evaluate(
    tokens.dir,
    resources,
    { client, user, scope, claims },
    prior(resources, auth.permissions),
    await sharedScopes(tokens.dir, target, user, server),
  );
  if (!grants.length) return invalidGrant('Permission no longer granted');
  const hidden = new Set(auth.permissions.filter((p) => p.rsname === undefined).map((p) => p.rsid));
  for (const g of grants) if (hidden.has(g.rsid)) delete g.rsname;
  return { ...auth, permissions: grants };
}
export async function uma(
  tokens: Tokens,
  req: FastifyRequest,
  reply: FastifyReply,
  data: Record<string, string>,
  permissions: string[],
) {
  const { dir } = tokens;
  if (data.response_mode && !['permissions', 'decision'].includes(data.response_mode))
    fail(400, 'Invalid response_mode', 'invalid_request');
  const bearer = req.headers.authorization?.match(/^(?:Bearer|DPoP) (\S+)$/i)?.[1];
  let identity = await tokens.resource(req);
  if (bearer && !identity) fail(401, 'Invalid bearer token', 'invalid_token');
  let temporary = false,
    idFormat: boolean | undefined;
  if (!identity) {
    const client = await clientAuth(req, tokens, data, 'PERMISSION_TOKEN', true);
    cors(req, reply, client);
    tokens.proof = await tokenProof(tokens, req, client, data);
    idFormat = claimFormat(data, client);
    if (idFormat || data.subject_token !== undefined) {
      identity = await permissionSubject(
        tokens,
        client,
        idFormat ? data.claim_token : data.subject_token,
        idFormat,
      );
    } else {
      temporary = true;
      const user = await dir.byName('user', 'service-account-' + client.clientId.toLowerCase());
      if (!client.serviceAccountsEnabled || !user?.enabled || user.serviceAccountClientId !== client.clientId)
        fail(401, 'Service account required', 'invalid_client');
      requireReady(dir, user);
      const scope = client.defaultClientScopes.join(' ');
      const session = await tokens.create(client, user, scope);
      const issued = await tokens.issue(client, user, session, { refresh: false });
      identity = await tokens.inspect(issued.access_token);
    }
  }
  if (!identity) fail(401, 'Invalid identity', 'invalid_token');
  const { user, client, payload, session } = identity;
  requireReady(dir, user);
  cors(req, reply, client);
  const actor = {
    userId: user.id,
    clientId: client.clientId,
    sessionId: session.sign_in ?? session.id,
    details: { grant_type: umaGrant },
  };
  let keepSession = !temporary;
  try {
    idFormat ??= claimFormat(data, client);
    const limit = permissionLimit(data.response_permissions_limit);
    let ticket: PermissionTicket | undefined;
    if (data.ticket) {
      if (permissions.length) fail(400, 'Use one permission source', 'invalid_request');
      ticket = await consume<PermissionTicket>(tokens, 'uma', data.ticket).catch((e: unknown) => {
        if (e instanceof HttpError) fail(400, 'Invalid permission ticket', 'invalid_ticket');
        throw e;
      });
    }
    const context = requestClaims(idFormat ? undefined : data.claim_token, ticket?.claims);
    const target = ticket
      ? await dir.get('client', ticket.client)
      : await dir.byName('client', data.audience ?? '');
    if (
      !target?.enabled ||
      !target.authorizationServicesEnabled ||
      (data.audience && data.audience !== target.clientId)
    )
      fail(400, 'Unknown resource server', 'invalid_request');
    const server = await readServer(dir, target);
    const shares = await sharedScopes(dir, target, user, server);
    const resources = new Resources(server, target.id);
    const owner = user.serviceAccountClientId === target.clientId ? target.id : user.id;
    const plan = ticket
      ? fromTicket(resources, ticket, data, limit)
      : select(resources, permissions, data, owner, shares, limit);
    if (context) for (const item of plan.items) item.claims = context;
    let previousPermissions: Grant[] | undefined;
    if (data.rpt) {
      const old = await tokens.inspect(data.rpt);
      if (
        !old ||
        boundCertificate(old.payload) !== boundCertificate(payload) ||
        (old.payload.typ === 'DPoP' && thumbprint(old.payload) !== thumbprint(payload)) ||
        old.client.id !== client.id ||
        old.user.id !== user.id ||
        (old.payload.resource_server !== undefined
          ? old.payload.resource_server !== target.id
          : !hasAudience(old.payload.aud, target.clientId)) ||
        !old.payload.authorization
      )
        fail(400, 'Invalid requesting party token', 'invalid_request');
      previousPermissions = object(old.payload.authorization).permissions as Grant[];
      // An incremental request carries forward resources. Standalone
      // scopes must be requested again, while a refresh rechecks them.
      if (!plan.full)
        plan.include(
          prior(
            resources,
            previousPermissions.filter((p) => p.rsid),
          ),
        );
    }
    const { grants } = await evaluate(
      dir,
      resources,
      // A new authorization request evaluates every resource against the
      // current context. Only refresh uses each grant's stored attributes.
      { user, client, claims: payload, scope: session.scope, attributes: context ?? {} },
      plan.items,
      shares,
    );
    const submit = ticket && data.submit_request !== 'false';
    if (submit) await submitRequests(dir, target, user, server, plan.explicit, grants);
    if (!grants.length || (data.rpt && (plan.skipped || !satisfies(plan.required, grants, resources))))
      fail(403, submit ? 'request_submitted' : 'not_authorized', 'access_denied');

    if (!data.response_mode) {
      let size = 0;
      const lengths = new Map<PermissionClaims, number>();
      for (const grant of grants) {
        if (!grant.claims) continue;
        const bytes = lengths.get(grant.claims) ?? Buffer.byteLength(JSON.stringify(grant.claims));
        lengths.set(grant.claims, bytes);
        size += bytes;
        if (size > 1024 * 1024) fail(400, 'Permission claims are too large', 'invalid_request');
      }
    }
    if (
      data.response_include_resource_name !== undefined &&
      data.response_include_resource_name.toLowerCase() !== 'true'
    )
      for (const g of grants) delete g.rsname;
    if (data.response_mode) {
      await userEvent(dir, req.ip, 'PERMISSION_TOKEN', actor);
      return data.response_mode === 'permissions' ? grants : { result: true };
    }
    const authorization = { client: target.id, audience: target.clientId, permissions: grants };
    const result = await tokens.requestingParty(
      identity,
      target,
      authorization,
      isUpgrade(previousPermissions, grants),
    );
    await userEvent(dir, req.ip, 'PERMISSION_TOKEN', actor);
    keepSession = true;
    return result;
  } catch (e) {
    if (e instanceof HttpError)
      await userEvent(dir, req.ip, 'PERMISSION_TOKEN_ERROR', {
        ...actor,
        error: e.oauth ?? 'invalid_request',
      });
    throw e;
  } finally {
    if (!keepSession) await tokens.end(session);
  }
}
