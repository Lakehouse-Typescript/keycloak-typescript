import { policyAcrValues } from '../authentication/assurance.js';
import { customParameters } from '../broker/broker-request.js';
import { verifyProof } from './dpop.js';
import { responseModes } from './authorization-response.js';
import { responsePlan, modeFor, grantFor, flowError } from './response-types.js';
import { authorizationFields as known, requestObject } from './request-object.js';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { validAge } from '../authentication/action-age.js';
import { allowed } from '../browser/browser-page.js';
import { requestPolicies } from '../clients/client-policies.js';
import { userEvent } from '../observability/events.js';
import { digest, fail, form, HttpError, now } from '../http.js';
import type { Client, Realm } from '../model.js';
import { requestedScopes } from '../claims/scopes.js';
import { ticket } from '../sessions/tickets.js';
import { clientAuth, type Tokens } from './tokens.js';
import { cors } from '../web.js';

type Parameters = Record<string, string>;
type Pushed = { jkt?: string; client: string; created: number; expires: number; params: Parameters };
const prefix = 'urn:ietf:params:oauth:request_uri:';
const kind = 'par';
const ignored = new Set([
  'client_secret',
  'client_assertion',
  'client_assertion_type',
  'par.client.id',
  'par.created.time',
  'par.dpop.proof.jkt',
]);
const additional = new Set(['kc_locale']);
const lifetime = (realm: Realm) => Number(realm.attributes?.parRequestUriLifespan ?? 60);
export const requiresPar = (client: Client) =>
  client.attributes['require.pushed.authorization.requests']?.toLowerCase() === 'true';
function invalid(message: string): never {
  fail(400, message, 'invalid_request');
}

export function pkceError(client: Client, q: Parameters, enforced: boolean) {
  if (grantFor(responsePlan(q.response_type)) === 'implicit') return;
  const method = q.code_challenge_method,
    challenge = q.code_challenge;
  if (
    !client.publicClient &&
    !enforced &&
    !client.attributes['pkce.code.challenge.method'] &&
    method === undefined &&
    challenge === undefined
  )
    return;
  if (!challenge) return 'Missing parameter: code_challenge';
  if (!method) return 'Missing parameter: code_challenge_method';
  if (method !== 'S256') return 'Invalid parameter: code_challenge_method';
  if (!/^[\w-]{43}$/.test(challenge)) return 'Invalid parameter: code_challenge';
}

function collect(input: Parameters, client: Client) {
  if (input.request_uri !== undefined) invalid('It is not allowed to include request_uri to PAR.');

  const q: Parameters = Object.create(null);
  let extra = 0;
  for (const [name, value] of Object.entries(input)) {
    if (ignored.has(name) || name === 'request') continue;
    if (known.has(name)) {
      if (value.length > 4000) invalid("The size of OIDC parameter '" + name + "' is longer than allowed.");
    } else {
      if (++extra > 5) invalid('The maximum number of allowed parameters (5) is exceeded.');
      if (name.length > 2000)
        invalid('The OIDC additional parameter name is longer (' + name.length + ') than allowed (2000).');
      if (value.length > 2000)
        invalid(
          "The OIDC additional parameter '" +
            name +
            "'s size is longer (" +
            value.length +
            ') than allowed (2000).',
        );
      if (!additional.has(name)) continue;
    }
    q[name] = value;
  }
  q.client_id = client.clientId;
  return q;
}
export async function pushAuthorization(req: FastifyRequest, reply: FastifyReply, tokens: Tokens) {
  let client: Client | undefined;
  try {
    let input: Parameters;
    try {
      input = form(req);
    } catch (e) {
      if (e instanceof HttpError && e.status === 400) invalid('duplicated parameter');
      throw e;
    }
    try {
      client = await clientAuth(req, tokens, input, undefined);
    } catch (e) {
      if (e instanceof HttpError && e.status === 401) fail(401, 'Authentication failed.', 'invalid_request');
      throw e;
    }
    cors(req, reply, client);
    const jkt = req.headers.dpop !== undefined ? await verifyProof(tokens, req) : undefined;
    const outer = collect(input, client);
    const signed = await requestObject(tokens, client, input, 'push');
    if (!signed) Object.assign(outer, await customParameters(tokens.dir, input));
    const q = signed?.params ?? outer;
    if (q.dpop_jkt !== undefined && !/^[\w-]{43}$/.test(q.dpop_jkt)) invalid('Invalid parameter: dpop_jkt');
    if (jkt && q.dpop_jkt !== undefined && jkt !== q.dpop_jkt)
      invalid('DPoP Proof public key thumbprint does not match dpop_jkt.');
    const plan = responsePlan(q.response_type);
    const rules = requestPolicies(tokens.realm, client, {
      acr: policyAcrValues(client, tokens.realm, q.acr_values, q.claims),
      grant: grantFor(plan),
      scope: q.scope ?? '',
    });
    if (!q.redirect_uri && rules.some((r) => r.executor === 'secure-par-content'))
      invalid("PAR is required to have a 'redirect_uri' parameter");
    if (!q.redirect_uri || !allowed(q.redirect_uri, client.redirectUris, tokens.issuer))
      invalid('Invalid parameter: redirect_uri');
    if (!q.response_type) invalid('Missing parameter: response_type');
    if (!plan) invalid('Unsupported response type');
    if (q.response_type !== 'code' && rules.some((r) => r.executor === 'reject-implicit-grant'))
      invalid('Implicit/Hybrid flow is prohibited.');
    if (q.response_mode !== undefined && !responseModes.includes(q.response_mode))
      invalid('Invalid parameter: response_mode');
    const invalidFlow = flowError(client, plan, modeFor(plan, q.response_mode));
    if (invalidFlow)
      fail(
        invalidFlow.error === 'unauthorized_client' ? 401 : 400,
        invalidFlow.error_description,
        invalidFlow.error,
      );
    if (plan.frontChannel?.identity && !q.nonce) invalid('Missing parameter: nonce');
    try {
      await requestedScopes(tokens.dir, client, q.scope);
    } catch (e) {
      if (e instanceof HttpError && e.oauth === 'invalid_scope') invalid('Invalid scopes: ' + q.scope);
      throw e;
    }
    if (q.max_age !== undefined && !validAge(q.max_age)) invalid('invalidRequestMessage');
    const error = pkceError(
      client,
      q,
      rules.some((r) => r.executor === 'pkce-enforcer'),
    );
    if (error) invalid(error);
    const expires_in = lifetime(tokens.realm);
    const created = Date.now();
    const payload: Pushed = {
      ...(jkt ? { jkt } : {}),
      client: client.id,
      created,
      expires: created + expires_in * 1000,
      params: signed ? { client_id: client.clientId, request: input.request! } : q,
    };
    // The browser may finish an already opened form after the URI stops accepting new visits.
    const key = await ticket(
      tokens,
      kind,
      payload,
      expires_in + Math.max(300, tokens.realm.accessCodeLifespanUserAction),
    );
    return reply.code(201).send({ request_uri: prefix + key, expires_in });
  } catch (error) {
    if (error instanceof HttpError)
      await userEvent(tokens.dir, req.ip, 'PUSHED_AUTHORIZATION_REQUEST_ERROR', {
        ...(client ? { clientId: client.clientId } : {}),
        error: error.oauth ?? 'invalid_request',
      });
    throw error;
  }
}

export async function pushedAuthorization(tokens: Tokens, client: Client, input: Parameters) {
  const uri = input.request_uri;
  if (!uri?.toLowerCase().startsWith(prefix)) return;
  if (input.request !== undefined || !/^[\w-]{43}$/.test(uri.slice(prefix.length)))
    invalid('Invalid Request');
  const hash = digest(uri.slice(prefix.length));
  const where = { hash, realm: tokens.realm.id, kind };
  const row = await tokens.db('tickets').where(where).where('expires', '>', now()).first('payload');
  if (!row) invalid('Invalid Request');
  const saved: Pushed = JSON.parse(row.payload);
  if (
    saved.client !== client.id ||
    saved.params.client_id !== client.clientId ||
    Date.now() >= Math.min(saved.expires, saved.created + lifetime(tokens.realm) * 1000)
  )
    invalid('Invalid Request');
  const signed = await requestObject(tokens, client, saved.params, 'pushed');
  const params = signed?.params ?? saved.params;
  if (saved.jkt) params.dpop_jkt = saved.jkt;
  const rules = requestPolicies(tokens.realm, client, {
    acr: policyAcrValues(client, tokens.realm, params.acr_values, params.claims),
    grant: grantFor(responsePlan(params.response_type)),
    scope: params.scope ?? '',
  });
  if (
    rules.some((r) => r.executor === 'secure-par-content') &&
    Object.keys(input).some((k) => k !== 'request_uri' && !Object.hasOwn(params, k))
  ) {
    await tokens.db('tickets').where(where).del();
    fail(400, 'PAR request did not include query parameter', 'invalid_request_object');
  }
  return { hash, params, evidence: signed?.evidence };
}
