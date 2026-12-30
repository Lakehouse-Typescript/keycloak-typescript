import type { Authentication, Flow, Requirement } from '../browser/flows.js';

const choices: readonly Requirement[] = ['REQUIRED', 'ALTERNATIVE', 'DISABLED'];
function method(id: string, displayName: string, description: string, supportsSecret = false) {
  return { id, displayName, description, supportsSecret, configurable: false, choices };
}
const methods = [
  method(
    'client-secret',
    'Client Id and Secret',
    "Validates client based on 'client_id' and 'client_secret' sent either in request parameters or in 'Authorization: Basic' header",
    true,
  ),
  method(
    'client-jwt',
    'Signed JWT',
    'Validates client based on signed JWT issued by client and signed with the Client private key',
  ),
  method(
    'client-secret-jwt',
    'Signed JWT with Client Secret',
    'Validates client based on signed JWT issued by client and signed with the Client Secret',
    true,
  ),
  method('client-x509', 'X509 Certificate', 'Validates client based on a X509 Certificate'),
  method(
    'federated-jwt',
    'Signed JWT - Federated',
    'Validates client based on signed JWT issued and signed by an external identity provider',
  ),
];
export const clientAuthenticators = new Map(methods.map((m) => [m.id, m]));
export const clientProviders = (federated: boolean) =>
  methods.filter((m) => federated || m.id !== 'federated-jwt');

export function clientFlowBinding(state: Authentication, alias: string) {
  return state.flows.find((f) => f.alias === alias && f.topLevel && f.providerId === 'client-flow');
}

// Java selects the first required execution. Alternatives participate only in its absence.
export function allowsClientMethod(flow: Flow | undefined, method: string) {
  if (!flow) return false;
  const required = flow.steps.find((s) => s.requirement === 'REQUIRED');
  return required
    ? required.providerId === method
    : flow.steps.some((s) => s.requirement === 'ALTERNATIVE' && s.providerId === method);
}
