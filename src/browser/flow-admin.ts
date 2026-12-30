import { clientAuthenticators, clientProviders } from '../clients/client-auth-flow.js';
import { resetProperties } from '../authentication/reset-flow.js';
import { conditionalOtp, otpProperties } from '../authentication/conditional-otp.js';
import { federation, federatedComponent } from '../broker/federated-config.js';
import { browserCertificate, certificateGrant, certificateProperties } from '../certificates/x509-config.js';
import { levelProvider, levelProperties } from '../authentication/assurance.js';
import { sessionLimiter, limitProperties } from '../sessions/session-count.js';
import { defaultActionAge, validateActionConfig } from '../authentication/action-age.js';
import { recoveryAction, recoveryType } from '../authentication/recovery-config.js';
import { randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Provider } from '../providers/providers.js';
import { storedRealm, type Client, type Data, type Directory } from '../model.js';
import { created, noContent } from '../admin/admin-helpers.js';
import { fail, found, object, string } from '../http.js';
import { stringMap } from '../claims/scopes.js';
import {
  allFlows,
  authentication,
  availableActions,
  deleteAccountAction,
  execution,
  flowModel,
  newAction,
  providers,
  steps,
  validateBindings,
  validateOverrides,
  type Authentication,
  type Flow,
  type Step,
  type Requirement,
  type Config,
} from './flows.js';

function checkFlow(flow: Flow) {
  if (flow.builtIn) fail(400, 'Copy the built-in flow before editing');
}
function priority(raw: unknown, fallback: number) {
  if (raw === undefined) return fallback;
  if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw < 0 || raw > 2147483647)
    fail(400, 'Invalid priority');
  return raw;
}
function flag(value: unknown, fallback: boolean) {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') fail(400, 'Expected a boolean');
  return value;
}
function move<T extends { priority: number }>(list: T[], item: T, direction: string) {
  list.sort((a, b) => a.priority - b.priority);
  const i = list.indexOf(item),
    j = i + (direction === 'raise-priority' ? -1 : 1),
    other = list[j];
  if (!other) return;
  [item.priority, other.priority] = [other.priority, item.priority];
  list[i] = other;
  list[j] = item;
}
function requirement(value: unknown, choices: readonly Requirement[]) {
  return found(
    choices.find((choice) => choice === value),
    'Authentication requirement',
  );
}
function newConfig(state: Authentication, body: Data, id?: string): Config {
  const alias = string(body.alias, 'configuration alias');
  if (state.configs.some((c) => c.alias === alias && c.id !== id)) fail(409, 'Configuration already exists');
  return { id: id ?? randomUUID(), alias, config: stringMap(body.config ?? {}) };
}
function copyFlow(state: Authentication, source: Flow, alias: string) {
  const clone = structuredClone(source);
  const nested = allFlows([clone]);
  const reserved = new Set(allFlows(state.flows).map((f) => f.alias));
  for (const flow of nested) {
    flow.id = randomUUID();
    flow.alias = flow === clone ? alias : string(alias + ' ' + flow.alias, 'flow alias');
    if (reserved.has(flow.alias)) fail(409, 'Flow already exists');
    reserved.add(flow.alias);
    flow.builtIn = false;
    for (const step of flow.steps) {
      step.id = randomUUID();
      if (step.configId) {
        const original = found(
          state.configs.find((c) => c.id === step.configId),
          'Configuration',
        );
        const config = newConfig(state, {
          alias: alias + ' ' + original.alias,
          config: { ...original.config },
        });
        state.configs.push(config);
        step.configId = config.id;
      }
    }
  }
  state.flows.push(clone);
  return clone;
}
function details(s: Step) {
  return {
    authenticator: s.providerId,
    authenticatorFlow: !!s.flow,
    autheticatorFlow: !!s.flow,
    flowAlias: s.flow?.alias,
    requirement: s.requirement,
    priority: s.priority,
  };
}
function representation({ steps: executions, ...flow }: Flow) {
  return {
    ...flow,
    authenticationExecutions: executions.map((s) => ({ ...details(s), userSetupAllowed: false })),
  };
}
function listing(state: Authentication, flow: Flow) {
  return steps(flow).map(({ step: s, index, level }) => {
    const provider = (flow.providerId === 'client-flow' ? clientAuthenticators : providers).get(
      s.providerId ?? '',
    );
    return {
      id: s.id,
      requirement: s.requirement,
      displayName: s.flow?.alias ?? provider?.displayName,
      description: s.flow?.description || undefined,
      requirementChoices: provider?.choices ?? ['REQUIRED', 'ALTERNATIVE', 'DISABLED', 'CONDITIONAL'],
      configurable: provider?.configurable ?? false,
      providerId: s.providerId,
      authenticationFlow: s.flow ? true : undefined,
      flowId: s.flow?.id,
      alias: state.configs.find((c) => c.id === s.configId)?.alias,
      authenticationConfig: s.configId,
      level,
      index,
      priority: s.priority,
    };
  });
}
function addExecution(flow: Flow, body: Data, federated: boolean) {
  checkFlow(flow);
  const id = string(body.provider ?? body.authenticator, 'provider');
  const provider = found(
    flow.providerId === 'client-flow'
      ? clientProviders(federated).find((p) => p.id === id)
      : providers.get(id),
    'Authenticator',
  );
  const req =
    body.requirement === undefined
      ? provider.choices.includes('DISABLED')
        ? 'DISABLED'
        : 'REQUIRED'
      : requirement(body.requirement, provider.choices);
  const step = execution(
    id,
    req,
    priority(body.priority, flow.steps.length ? flow.steps.at(-1)!.priority + 10 : 0),
  );
  flow.steps.push(step);
  flow.steps.sort((a, b) => a.priority - b.priority);
  return step;
}
function route(
  req: FastifyRequest,
  reply: FastifyReply,
  state: Authentication,
  parts: string[],
  root: string,
  federated: boolean,
) {
  const [resource, id, op, child] = parts;
  const get = req.method === 'GET',
    post = req.method === 'POST',
    put = req.method === 'PUT',
    del = req.method === 'DELETE';
  const body = () => object(req.body);
  const flows = allFlows(state.flows);
  const action = state.actions.find((a) => a.alias === id);
  const sorted = () => state.actions.sort((a, b) => a.priority - b.priority);
  const createdAt = (key: string, value: string) => created(reply, root + '/' + key, value);
  const aliasFor = (raw: unknown, except?: string) => {
    const alias = string(raw, 'flow alias');
    if (alias.includes('/')) fail(400, 'Invalid flow alias');
    if (flows.some((f) => f.alias === alias && f.id !== except)) fail(409, 'Flow already exists');
    return alias;
  };
  if (resource === 'required-actions') {
    if (get && !id) return sorted();
    const a = found(action, 'Required action');
    if (!op) {
      if (get) return a;
      if (del) {
        state.actions.splice(state.actions.indexOf(a), 1);
        return noContent(reply);
      }
      if (put) {
        const data = body();
        if (data.providerId !== undefined && data.providerId !== a.providerId)
          fail(400, 'Provider cannot change');
        a.enabled = flag(data.enabled, a.enabled);
        a.defaultAction = flag(data.defaultAction, a.defaultAction);
        if (a.alias === 'delete_credential' && a.defaultAction)
          fail(400, 'Credential removal requires a selected credential');
        a.name = string(data.name ?? a.name, 'name');
        a.priority = priority(data.priority, a.priority);
        if (data.config !== undefined) a.config = stringMap(data.config);
        validateActionConfig(a.alias, a.config);
        return noContent(reply);
      }
    }
    if (post && (op === 'raise-priority' || op === 'lower-priority')) {
      move(state.actions, a, op);
      return noContent(reply);
    }
    if (a.alias === deleteAccountAction) {
      if (op === 'config-description') fail(404, 'Could not find configurable RequiredAction provider');
      if (op === 'config') fail(400, 'RequiredAction is not configurable');
    }
    if (op === 'config-description' && get)
      return {
        properties: [
          {
            name: 'max_auth_age',
            label: 'Maximum Age of Authentication',
            type: 'String',
            defaultValue: defaultActionAge,
            required: false,
          },
          ...(a.alias === 'CONFIGURE_TOTP'
            ? [
                {
                  name: 'add-recovery-codes',
                  label: 'Add Recovery Codes',
                  type: 'boolean',
                  defaultValue: false,
                  required: false,
                  helpText:
                    'Ask users to set up recovery codes after authenticator setup when the action and flow are enabled.',
                },
              ]
            : []),
          ...(a.alias === recoveryAction
            ? [
                {
                  name: 'warning_threshold',
                  label: 'Warning Threshold',
                  type: 'Integer',
                  defaultValue: 4,
                  required: false,
                  helpText: 'Show a warning when fewer than this many recovery codes remain.',
                },
              ]
            : []),
          ...(a.alias === 'UPDATE_EMAIL'
            ? [
                {
                  name: 'verifyEmail',
                  label: 'Verify email',
                  type: 'boolean',
                  defaultValue: 'false',
                  required: false,
                },
              ]
            : []),
        ],
      };
    if (op === 'config') {
      if (get) return { config: a.config };
      if (del || put) {
        const config = del ? {} : stringMap(body().config ?? {});
        validateActionConfig(a.alias, config);
        a.config = config;
        return noContent(reply);
      }
    }
  }
  if (resource === 'unregistered-required-actions' && get && !id) {
    return availableActions
      .filter(([alias]) => !state.actions.some((a) => a.alias === alias))
      .map(([providerId, name]) => ({ providerId, name }));
  }
  if (resource === 'register-required-action' && post && !id) {
    const input = body(),
      [alias, name, order] = found(
        availableActions.find(([key]) => key === input.providerId),
        'Required action',
      );
    if (state.actions.some((a) => a.alias === alias)) fail(409, 'Action already registered');
    state.actions.push(newAction(alias, string(input.name ?? name, 'name'), order));
    return noContent(reply);
  }
  if (get && !id) {
    if (resource === 'client-authenticator-providers')
      return clientProviders(federated).map(({ id, displayName, description, supportsSecret }) => ({
        id,
        displayName,
        description,
        supportsSecret,
      }));
    if (resource === 'per-client-config-description')
      return {
        'client-secret': [],
        'client-jwt': [],
        'client-secret-jwt': [],
        'client-x509': [],
        ...(federated
          ? {
              'federated-jwt': federatedComponent.clientProperties,
            }
          : {}),
      };
    const category = (id: string) =>
      id === 'registration-page-form'
        ? 'form-providers'
        : id.startsWith('registration-')
          ? 'form-action-providers'
          : 'authenticator-providers';
    if (['authenticator-providers', 'form-providers', 'form-action-providers'].includes(resource!))
      return [...providers]
        .filter(([id]) => category(id) === resource)
        .map(([id, { displayName, description }]) => ({ id, displayName, description }));
  }
  if (resource === 'config-description' && get && id && !op) {
    const p = found(providers.get(id) ?? clientProviders(federated).find((c) => c.id === id), 'Provider');
    if (id === browserCertificate || id === certificateGrant)
      return {
        providerId: id,
        name: p.displayName,
        helpText: p.description,
        properties: certificateProperties,
      };
    if (id === 'reset-credential-email' || id === 'reset-otp')
      return {
        providerId: id,
        name: p.displayName,
        helpText: p.description,
        properties: resetProperties[id],
      };
    if (id === conditionalOtp)
      return { providerId: id, name: p.displayName, helpText: p.description, properties: otpProperties };
    if (id === levelProvider)
      return { providerId: id, name: p.displayName, helpText: p.description, properties: levelProperties };
    if (id === 'conditional-sub-flow-executed')
      return {
        providerId: id,
        name: p.displayName,
        helpText: p.description,
        properties: [
          {
            name: 'flow_to_check',
            type: 'String',
            label: 'Flow name',
            required: true,
            helpText: 'The name of the earlier subflow to check.',
          },
          {
            name: 'check_result',
            type: 'List',
            label: 'Check result',
            required: true,
            options: ['executed', 'not-executed'],
            defaultValue: 'executed',
            helpText: 'Choose whether to match a successful subflow or a subflow that has yet to succeed.',
          },
        ],
      };
    if (id === 'conditional-client-scope')
      return {
        providerId: id,
        name: p.displayName,
        helpText: p.description,
        properties: [
          {
            name: 'client_scope',
            type: 'String',
            label: 'Client scope name',
            required: true,
            helpText:
              'Default client scopes always match. Optional client scopes match when requested at login.',
          },
          {
            name: 'negate',
            type: 'boolean',
            label: 'Negate output',
            required: true,
            helpText: 'Match when the configured client scope is absent.',
          },
        ],
      };
    if (id === 'identity-provider-redirector')
      return {
        providerId: id,
        name: p.displayName,
        helpText: p.description,
        properties: [
          {
            name: 'defaultProvider',
            label: 'Default Identity Provider',
            type: 'String',
            helpText:
              'To automatically redirect to an identity provider set to the alias of the identity provider',
          },
        ],
      };
    if (id === sessionLimiter)
      return { providerId: id, name: p.displayName, helpText: p.description, properties: limitProperties };
    const properties =
      id === 'conditional-user-role'
        ? [
            { name: 'condUserRole', type: 'Role', label: 'User role' },
            { name: 'negate', type: 'boolean', label: 'Negate output', defaultValue: 'false' },
          ]
        : id === 'conditional-user-attribute'
          ? [
              { name: 'attribute_name', type: 'String', label: 'Attribute name' },
              { name: 'attribute_expected_value', type: 'String', label: 'Expected attribute value' },
              {
                name: 'include_group_attributes',
                type: 'boolean',
                label: 'Include group attributes',
                defaultValue: 'false',
              },
              { name: 'not', type: 'boolean', label: 'Negate output', defaultValue: 'false' },
              { name: 'regex', type: 'boolean', label: 'Regular expression', defaultValue: 'false' },
            ]
          : id === 'deny-access-authenticator'
            ? [{ name: 'denyErrorMessage', type: 'String', label: 'Error message' }]
            : id === 'idp-review-profile'
              ? [
                  {
                    name: 'update.profile.on.first.login',
                    label: 'Update Profile on First Login',
                    type: 'List',
                    defaultValue: 'missing',
                    options: ['on', 'missing', 'off'],
                  },
                ]
              : id === 'idp-create-user-if-unique'
                ? [
                    {
                      name: 'require.password.update.after.registration',
                      label: 'Require Password Update After Registration',
                      type: 'boolean',
                      defaultValue: 'false',
                    },
                  ]
                : id === 'registration-password-action'
                  ? [
                      {
                        name: 'always_set_password_on_register_form',
                        label: 'Always set password on register form',
                        type: 'boolean',
                      },
                    ]
                  : id === 'conditional-credential'
                    ? [
                        {
                          name: 'credentials',
                          type: 'MultivaluedList',
                          label: 'Credentials',
                          options: [
                            'password',
                            'otp',
                            'webauthn',
                            'webauthn-passwordless',
                            recoveryType,
                            'none',
                          ],
                        },
                        { name: 'included', label: 'Include', type: 'boolean', defaultValue: 'false' },
                      ]
                    : [];
    return { providerId: id, name: p.displayName, helpText: p.description, properties };
  }
  if (resource === 'config' && !op) {
    if (post && !id) {
      const config = newConfig(state, body());
      state.configs.push(config);
      return createdAt('config', config.id);
    }
    const config = found(
      state.configs.find((c) => c.id === id),
      'Configuration',
    );
    if (get) return config;
    if (put || del) {
      const linked = flows.filter((flow) => flow.steps.some((s) => s.configId === id));
      linked.forEach(checkFlow);
      if (put) Object.assign(config, newConfig(state, body(), id));
      else {
        for (const flow of linked) for (const s of flow.steps) if (s.configId === id) delete s.configId;
        state.configs.splice(state.configs.indexOf(config), 1);
      }
      return noContent(reply);
    }
  }
  if (resource === 'flows') {
    if (!id) {
      if (get) return state.flows.map(representation);
      if (post) {
        const data = body();
        if (data.providerId && data.providerId !== 'basic-flow' && data.providerId !== 'client-flow')
          fail(400, 'Unsupported flow provider');
        const flow = flowModel(
          aliasFor(data.alias),
          typeof data.description === 'string' ? data.description : '',
        );
        if (data.providerId === 'client-flow') flow.providerId = 'client-flow';
        state.flows.push(flow);
        return createdAt('flows', flow.id);
      }
    } else if (!op) {
      const flow = found(
        flows.find((f) => f.id === id),
        'Flow',
      );
      if (get) return representation(flow);
      checkFlow(flow);
      if (del) {
        if (!flow.topLevel) fail(400, 'Remove the subflow execution');
        state.flows.splice(state.flows.indexOf(flow), 1);
        removeStepConfigs(state, flow);
        return noContent(reply);
      }
      if (put) {
        const data = body();
        flow.alias = aliasFor(data.alias ?? flow.alias, id);
        if (typeof data.description === 'string') flow.description = data.description;
        return noContent(reply);
      }
    } else {
      const flow = found(
        flows.find((f) => f.alias === id),
        'Flow',
      );
      if (op === 'copy' && post && flow.topLevel)
        return createdAt('flows', copyFlow(state, flow, aliasFor(body().newName)).id);
      if (op === 'executions') {
        if (get && !child) return listing(state, flow);
        checkFlow(flow);
        if (post && child === 'execution')
          return createdAt('executions', addExecution(flow, body(), federated).id);
        if (post && child === 'flow') {
          if (flow.providerId === 'client-flow') fail(400, 'Client flows accept client authenticators only');
          const data = body();
          if (data.type && data.type !== 'basic-flow') fail(400, 'Unsupported flow type');
          const sub = flowModel(
            aliasFor(data.alias),
            typeof data.description === 'string' ? data.description : '',
            false,
          );
          flow.steps.push({
            id: randomUUID(),
            flow: sub,
            requirement: 'DISABLED',
            priority: (flow.steps.at(-1)?.priority ?? -10) + 10,
          });
          return createdAt('flows', sub.id);
        }
        if (put && !child) {
          const data = body(),
            { step, parent } = found(
              steps(flow).find((e) => e.step.id === data.id),
              'Execution',
            );
          const choices = (parent.providerId === 'client-flow' ? clientAuthenticators : providers).get(
            step.providerId ?? '',
          )?.choices ?? ['REQUIRED', 'ALTERNATIVE', 'CONDITIONAL', 'DISABLED'];
          step.requirement = requirement(data.requirement ?? step.requirement, choices);
          step.priority = priority(data.priority, step.priority);
          parent.steps.sort((a, b) => a.priority - b.priority);
          return noContent(reply);
        }
      }
    }
  }
  if (resource === 'executions') {
    if (!id && post) {
      const data = body(),
        parent = found(
          flows.find((f) => f.id === data.parentFlow),
          'Parent flow',
        );
      return createdAt('executions', addExecution(parent, data, federated).id);
    }
    const { step, parent, index } = found(
      state.flows.flatMap((f) => steps(f)).find((e) => e.step.id === id),
      'Execution',
    );
    if (get && !op)
      return {
        ...details(step),
        id: step.id,
        parentFlow: parent.id,
        authenticatorConfig: step.configId,
        flowId: step.flow?.id,
      };
    if (op === 'config' && get && child && child === step.configId)
      return found(
        state.configs.find((c) => c.id === child),
        'Configuration',
      );
    checkFlow(parent);
    if (del && !op) {
      parent.steps.splice(index, 1);
      if (step.flow) removeStepConfigs(state, step.flow);
      if (step.configId) state.configs = state.configs.filter((c) => c.id !== step.configId);
      return noContent(reply);
    }
    if (post && (op === 'raise-priority' || op === 'lower-priority')) {
      move(parent.steps, step, op);
      return noContent(reply);
    }
    if (post && op === 'config' && !child) {
      if (step.configId) fail(409, 'Execution already configured');
      const config = newConfig(state, body());
      state.configs.push(config);
      step.configId = config.id;
      return createdAt('config', config.id);
    }
  }
  fail(404, 'Unknown authentication operation');
}
function removeStepConfigs(state: Authentication, flow: Flow) {
  const ids = new Set(steps(flow).map(({ step }) => step.configId));
  state.configs = state.configs.filter((c) => !ids.has(c.id));
}
export async function manageAuthentication(
  dir: Directory,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  base: string,
) {
  if (parts.length > 4) fail(404, 'Unknown authentication operation');
  const write = req.method !== 'GET';
  const state = await authentication(dir.db, dir.realm.id, write);
  const edited =
    parts[0] === 'flows' && parts.length === 2 && write
      ? state.flows.find((f) => f.id === parts[1])
      : undefined;
  const priorAlias = edited?.alias;
  const result = route(
    req,
    reply,
    state,
    parts,
    base + '/admin/realms/' + encodeURIComponent(dir.realm.realm) + '/authentication',
    federation(dir.db).federated,
  );
  if (write) {
    if (edited && edited.alias !== priorAlias) {
      for (const key of [
        'clientAuthenticationFlow',
        'firstBrokerLoginFlow',
        'dockerAuthenticationFlow',
      ] as const) {
        if (priorAlias !== dir.realm[key]) continue;
        dir.realm[key] = edited.alias;
        await dir
          .db('realms')
          .where({ id: dir.realm.id })
          .update({ settings: JSON.stringify(storedRealm(dir.realm)) });
      }
    }
    validateBindings(state, dir.realm);
    if (parts[0] === 'flows' || parts[0] === 'executions') {
      for (const row of await dir.table('client').forShare().select('data')) {
        const client: Client = JSON.parse(row.data);
        if (client.authenticationFlowBindingOverrides)
          validateOverrides(state, client.authenticationFlowBindingOverrides);
      }
    }
    if (edited && (edited.alias !== priorAlias || !state.flows.includes(edited))) {
      const rows = await dir
        .db('identity_providers')
        .where({ realm: dir.realm.id })
        .forUpdate()
        .select('id', 'data');
      for (const row of rows) {
        const provider: Provider = JSON.parse(row.data);
        let changed = false;
        for (const field of ['firstBrokerLoginFlowAlias', 'postBrokerLoginFlowAlias'] as const) {
          if (provider[field] !== priorAlias) continue;
          if (!state.flows.includes(edited))
            fail(400, 'Select another flow on the identity provider before deletion');
          provider[field] = edited.alias;
          changed = true;
        }
        if (changed)
          await dir
            .db('identity_providers')
            .where({ id: row.id })
            .update({ data: JSON.stringify(provider) });
      }
    }
    await dir
      .db('realm_authentication')
      .where({ realm: dir.realm.id })
      .update({ data: JSON.stringify(state) });
  }
  return result;
}
