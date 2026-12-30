import type { Executor } from '../clients/client-policy-catalog.js';
import type { Data } from '../model.js';
import { digest } from '../http.js';
import { boundedDocument } from '../providers/remote-document.js';

const invalid = (error_description: string) => ({ error: 'invalid_request', error_description });
const endpointError = {
  error: 'server_error',
  error_description: 'invalid Intent Client Bind Check Endpoint setting',
};
const malformed = 'invalid claim for an intent value';
const unavailable = 'checking intent bound with client failed';
const record = (v: unknown): v is Data => !!v && typeof v === 'object' && !Array.isArray(v);

function bindingChecks(rules: Executor[], origins: ReadonlySet<string>, clientId: string, claims?: string) {
  const checks: { url: URL; body: string; name: string }[] = [];
  for (const { executor, configuration } of rules) {
    if (executor !== 'intent-client-bind-checker') continue;
    const endpoint = configuration['intent-client-bind-check-endpoint'];
    const url = typeof endpoint === 'string' ? URL.parse(endpoint) : null;
    if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash)
      return endpointError;
    if (!claims) return invalid('no claim for an intent value in an authorization request');
    const name = configuration['intent-name'];
    if (typeof name !== 'string' || !name) return invalid('invalid intent name setting');
    let parsed: unknown;
    try {
      parsed = JSON.parse(claims);
    } catch {
      return invalid(malformed);
    }
    if (!record(parsed)) return invalid(malformed);
    const id = parsed.id_token;
    if (id != null && !record(id)) return invalid(malformed);
    if (!id || !Object.hasOwn(id, name) || id[name] == null)
      return invalid('no claim for an intent value for ID token');
    const claim = id[name];
    if (!record(claim)) return invalid(malformed);
    if (claim.essential !== true) return invalid('not specifying a claim for an intent as essential claim');
    if (typeof claim.value !== 'string') return invalid('invalid intent value');
    if (!origins.has(url.origin)) return endpointError;
    checks.push({ url, body: JSON.stringify({ client_id: clientId, intent_id: claim.value }), name });
  }
  return { checks, approval: checks.length ? digest(JSON.stringify(checks)) : undefined };
}

// A pending browser flow must still refer to the same approved intents and endpoints.
// Finishing a login or consent form never repeats the remote operation.
export function intentApprovalMatches(
  rules: Executor[],
  origins: ReadonlySet<string>,
  clientId: string,
  claims: string | undefined,
  approval?: string,
) {
  const result = bindingChecks(rules, origins, clientId, claims);
  return 'checks' in result && result.approval === approval;
}

export async function checkIntentBindings(
  rules: Executor[],
  origins: ReadonlySet<string>,
  clientId: string,
  claims?: string,
) {
  const result = bindingChecks(rules, origins, clientId, claims);
  if ('error' in result || !result.checks.length) return result;
  const signal = AbortSignal.timeout(5000);
  for (const { url, body } of result.checks) {
    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: { accept: 'application/json', 'content-type': 'application/json' },
        redirect: 'error',
        signal,
        body,
      });
      const decision: unknown = JSON.parse(await boundedDocument(response));
      if (!record(decision) || typeof decision.is_bound !== 'boolean') return invalid(unavailable);
      if (!decision.is_bound) return invalid('The intent is not bound with the client');
    } catch {
      return invalid(unavailable);
    }
  }
  return result;
}
