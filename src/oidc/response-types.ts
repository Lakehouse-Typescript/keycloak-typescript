import { requiresCertificate } from '../certificates/mtls.js';
import { requiresDPoP } from './dpop.js';
import type { Client } from '../model.js';
import type { Executor } from '../clients/client-policy-catalog.js';

export const responseTypes = [
  'code',
  'none',
  'id_token',
  'token',
  'id_token token',
  'code id_token',
  'code token',
  'code id_token token',
];
export interface ResponsePlan {
  noCode?: boolean;
  frontChannel?: { identity: boolean; access: boolean };
}
export function responsePlan(type?: string): ResponsePlan | undefined {
  const names = type?.trim().split(' ') ?? [];
  const unique = new Set(names);
  if (
    unique.size !== names.length ||
    !names.length ||
    names.some((k) => !['code', 'none', 'token', 'id_token'].includes(k)) ||
    (unique.has('none') && names.length !== 1)
  )
    return;
  const identity = unique.has('id_token'),
    access = unique.has('token');
  return {
    noCode: !unique.has('code'),
    ...(identity || access ? { frontChannel: { identity, access } } : {}),
  };
}
export function grantFor(plan?: ResponsePlan) {
  return plan?.noCode ? (plan.frontChannel ? 'implicit' : '') : 'authorization_code';
}
export function modeFor(plan: ResponsePlan | undefined, mode?: string) {
  if (plan?.frontChannel) return mode === 'jwt' ? 'fragment.jwt' : (mode ?? 'fragment');
  return mode ?? 'query';
}
export function disabledFlow(client: Client, plan: ResponsePlan) {
  if ((!plan.noCode || !plan.frontChannel) && !client.standardFlowEnabled) return 'Standard';
  if (plan.frontChannel && !client.implicitFlowEnabled) return 'Implicit';
}
export function flowError(client: Client, plan: ResponsePlan, mode: string) {
  const error = 'invalid_request';
  if (plan.frontChannel) {
    if (plan.frontChannel.access && requiresCertificate(client))
      return {
        error: 'unauthorized_client',
        error_description: 'Certificate-bound access tokens require the token endpoint.',
      };
    if (requiresDPoP(client))
      return {
        error: 'unauthorized_client',
        error_description:
          'DPoP is not supported for implicit nor hybrid flows. Client requires DPoP bound access tokens.',
      };
    if (mode === 'query')
      return { error, error_description: "Response_mode 'query' not allowed for implicit or hybrid flow" };
    if (
      mode === 'query.jwt' &&
      (!client.attributes['authorization.encrypted.response.alg'] ||
        !client.attributes['authorization.encrypted.response.enc'])
    )
      return {
        error,
        error_description:
          "Response_mode 'query.jwt' is allowed only when the authorization response token is encrypted",
      };
  }
  const disabled = disabledFlow(client, plan);
  if (disabled)
    return {
      error: 'unauthorized_client',
      error_description:
        'Client is not allowed to initiate browser login with given response_type. ' +
        disabled +
        ' flow is disabled for the client.',
    };
}
export function responsePolicyError(
  rules: Executor[],
  flow: ResponsePlan & {
    mode: string;
    dpopJkt?: string | undefined;
    requestedScope?: string;
    nonce?: string | undefined;
    state?: string | undefined;
  },
) {
  for (const { executor, configuration } of rules) {
    if (
      executor === 'dpop-bind-enforcer' &&
      String(configuration['enforce-authorization-code-binding-to-dpop']) === 'true' &&
      !flow.dpopJkt
    )
      return 'Missing parameter: dpop_jkt';
    if (executor === 'reject-implicit-grant' && flow.frontChannel)
      return 'Implicit/Hybrid flow is prohibited.';
    if (executor === 'secure-session') {
      const oidc = flow.requestedScope?.split(' ').includes('openid');
      if (oidc && flow.nonce === undefined) return 'Missing parameter: nonce';
      if (!oidc && flow.state === undefined) return 'Missing parameter: state';
    }
    if (executor !== 'secure-response-type') continue;
    // Java checks the literal jwt alias on the code flow, and requires a front-channel ID token on hybrid flows.
    if (
      !flow.noCode &&
      (flow.frontChannel
        ? flow.frontChannel.identity &&
          (!flow.frontChannel.access || String(configuration['allow-token-response-type']) === 'true')
        : flow.mode === 'jwt')
    )
      continue;
    return 'invalid response_type';
  }
}
