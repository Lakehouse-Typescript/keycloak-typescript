import { dockerAuthenticator } from '../integrations/docker-config.js';
import { clientAuthenticators } from '../clients/client-auth-flow.js';
import { validateActionConfig } from '../authentication/action-age.js';
import { randomUUID } from 'node:crypto';
import {
  allFlows,
  flowModel,
  providers,
  type Authentication,
  type Flow,
  type Requirement,
  type Step,
} from '../browser/flows.js';
import { fail, object, string } from '../http.js';
import type { Data } from '../model.js';
import { stringMap } from '../claims/scopes.js';

function list(value: unknown) {
  if (value == null) return [];
  if (!Array.isArray(value)) fail(400, 'Invalid authentication configuration');
  return value.map(object);
}
function priority(value: unknown) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > 2147483647)
    fail(400, 'Invalid priority');
  return value;
}
function flag(raw: unknown, current: boolean) {
  if (raw == null) return current;
  if (typeof raw !== 'boolean') fail(400, 'Invalid authentication flag');
  return raw;
}

// Execution and configuration IDs belong to the destination realm. Exports connect them by alias.
export function restoreAuthentication(
  state: Authentication,
  body: Data,
  settings: { clientAuthenticationFlow: string; dockerAuthenticationFlow: string },
) {
  if (!body.authenticationFlows && !body.authenticatorConfig && !body.requiredActions) return false;
  const configs = new Map(state.configs.map((c) => [c.alias, c]));
  const seen = new Set<string>();
  for (const item of list(body.authenticatorConfig)) {
    const alias = string(item.alias, 'configuration alias');
    if (seen.has(alias)) fail(409, 'Duplicate authenticator configuration');
    seen.add(alias);
    const current = configs.get(alias);
    configs.set(alias, { id: current?.id ?? randomUUID(), alias, config: stringMap(item.config ?? {}) });
  }
  state.configs = [...configs.values()];
  const incoming = list(body.authenticationFlows);
  // Preserve custom aliases from exports made before a built-in flow was added.
  for (const binding of ['clientAuthenticationFlow', 'dockerAuthenticationFlow'] as const) {
    const builtin = state.flows.find(
      (f) =>
        f.builtIn &&
        (binding === 'clientAuthenticationFlow'
          ? f.providerId === 'client-flow'
          : f.steps[0]?.providerId === dockerAuthenticator),
    );
    if (!builtin) continue;
    const names = new Set([
      ...allFlows(state.flows)
        .filter((f) => f !== builtin)
        .map((f) => f.alias),
      ...incoming.filter((f) => f.builtIn !== true).map((f) => f.alias),
    ]);
    const alias = body[binding];
    if (
      typeof alias === 'string' &&
      alias.startsWith(builtin.alias) &&
      /^( built-in)*$/.test(alias.slice(builtin.alias.length)) &&
      incoming.some((f) => f.builtIn === true && f.alias === alias && f.providerId === builtin.providerId)
    )
      builtin.alias = alias;
    while (names.has(builtin.alias)) builtin.alias += ' built-in';
    if (alias == null) settings[binding] = builtin.alias;
  }
  const builtins = new Set(allFlows(state.flows).map((f) => f.alias));
  const custom = new Map<string, Data>();
  for (const item of incoming) {
    const alias = string(item.alias, 'flow alias');
    if (item.builtIn === true) continue;
    if (builtins.has(alias) || custom.has(alias)) fail(409, 'Duplicate authentication flow');
    if (alias.includes('/')) fail(400, 'Invalid flow alias');
    custom.set(alias, item);
  }
  const used = new Set<string>();
  function load(alias: string, top: boolean, depth: number): Flow {
    if (depth > 64 || used.has(alias)) fail(400, 'Recursive or shared authentication subflow');
    const item = custom.get(alias) ?? fail(400, 'Unknown subflow: ' + alias);
    if (flag(item.topLevel, true) !== top) fail(400, 'Invalid flow nesting');
    used.add(alias);
    const flow = flowModel(alias, typeof item.description === 'string' ? item.description : '', top);
    const clients = top && item.providerId === 'client-flow';
    if (clients) flow.providerId = 'client-flow';
    else if (item.providerId === 'form-flow') flow.providerId = item.providerId;
    else if (item.providerId != null && item.providerId !== 'basic-flow')
      fail(400, 'Unsupported flow provider');
    for (const raw of list(item.authenticationExecutions)) {
      const choices: readonly Requirement[] = ['REQUIRED', 'ALTERNATIVE', 'DISABLED', 'CONDITIONAL'];
      const requirement =
        choices.find((v) => v === raw.requirement) ?? fail(400, 'Invalid execution requirement');
      const step: Step = { id: randomUUID(), priority: priority(raw.priority ?? 0), requirement };
      if (clients && raw.flowAlias != null) fail(400, 'Client flows accept client authenticators only');
      if (raw.flowAlias != null) step.flow = load(string(raw.flowAlias, 'flow alias'), false, depth + 1);
      if (raw.authenticator != null) {
        step.providerId = string(raw.authenticator, 'authenticator');
        const provider =
          (clients ? clientAuthenticators : providers).get(step.providerId) ??
          fail(400, 'Unknown authenticator');
        if (!provider.choices.includes(requirement)) fail(400, 'Unsupported execution requirement');
      }
      if (!step.flow && !step.providerId) fail(400, 'Missing authenticator');
      if (raw.authenticatorConfig != null)
        step.configId =
          configs.get(string(raw.authenticatorConfig, 'config alias'))?.id ??
          fail(400, 'Unknown authenticator configuration');
      flow.steps.push(step);
    }
    flow.steps.sort((a, b) => a.priority - b.priority);
    return flow;
  }
  for (const [alias, item] of custom) if (flag(item.topLevel, true)) state.flows.push(load(alias, true, 0));
  if (used.size !== custom.size) fail(400, 'Unbound authentication subflow');
  const actions = list(body.requiredActions);
  if (actions.length) {
    const aliases = new Set<string>();
    for (const item of actions) {
      const alias = string(item.alias, 'required action');
      if (aliases.has(alias)) fail(409, 'Duplicate required action');
      aliases.add(alias);
      const action = state.actions.find((a) => a.alias === alias);
      if (!action) continue;
      if (item.providerId != null && item.providerId !== action.providerId)
        fail(400, 'Invalid action provider');
      action.priority = priority(item.priority ?? action.priority);
      action.enabled = flag(item.enabled, action.enabled);
      action.defaultAction = flag(item.defaultAction, action.defaultAction);
      if (action.defaultAction && alias === 'delete_credential')
        fail(400, 'Credential removal requires a selected credential');
      action.name = string(item.name ?? action.name, 'action name');
      action.config = stringMap(item.config ?? {});
      validateActionConfig(alias, action.config);
    }
    state.actions = state.actions.filter((a) => aliases.has(a.alias));
  }
  return true;
}
