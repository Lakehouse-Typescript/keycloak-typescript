import { dockerAlias, dockerAuthenticator } from '../integrations/docker-config.js';
import { clientProviders, clientFlowBinding } from '../clients/client-auth-flow.js';
import { resetPlan } from '../authentication/reset-flow.js';
import { passkeyPlan, passwordlessProvider, type PasskeyPlan } from '../authentication/passkey-flow.js';
import {
  conditionalOtp,
  otpPolicies,
  requiresOtp,
  validateOtpConfig,
  type OtpEvidence,
} from '../authentication/conditional-otp.js';
import type { FastifyRequest } from 'fastify';
import { browserCertificate, certificateGrant } from '../certificates/x509-config.js';
import { executors, selectedFlow, type BrowserPolicy } from '../clients/client-policies.js';
import {
  levelProvider,
  levelConfig,
  checkLevelPolicy,
  checkMapping,
  beginEvaluation,
  levelCondition,
  recordLevel,
  type Assurance,
} from '../authentication/assurance.js';
import { conditions, matchesBranch, activeSteps, FlowDenied, type LoginContext } from './flow-conditions.js';
import { sessionLimiter, sessionLimit, type SessionLimit } from '../sessions/session-count.js';
import { recoveryDefault, recoveryProvider, recoveryType } from '../authentication/recovery-config.js';
import { randomUUID } from 'node:crypto';
import type { DB } from '../database.js';
import type { Client, Directory, Realm, User } from '../model.js';
import { fail, found, object } from '../http.js';
import { brokerFlowAlias, reviewSetting } from './broker-flow-settings.js';
export { brokerFlowAlias, reviewSetting } from './broker-flow-settings.js';

export type Requirement = 'REQUIRED' | 'ALTERNATIVE' | 'CONDITIONAL' | 'DISABLED';
export interface Step {
  id: string;
  priority: number;
  requirement: Requirement;
  providerId?: string;
  flow?: Flow;
  configId?: string;
}
export interface Flow {
  id: string;
  alias: string;
  description: string;
  providerId: string;
  builtIn: boolean;
  topLevel: boolean;
  steps: Step[];
}
export interface Config {
  id: string;
  alias: string;
  config: Record<string, string>;
}
export interface Action {
  alias: string;
  providerId: string;
  name: string;
  priority: number;
  enabled: boolean;
  defaultAction: boolean;
  config: Record<string, string>;
}
export interface Authentication {
  flows: Flow[];
  configs: Config[];
  actions: Action[];
}
const common = ['REQUIRED', 'ALTERNATIVE', 'DISABLED'] as const;
const condition = ['REQUIRED', 'DISABLED'] as const;
function provider(
  displayName: string,
  description: string,
  choices: readonly Requirement[] = common,
  configurable = false,
) {
  return { displayName, description, choices, configurable };
}
export const usernameForm = 'auth-username-form',
  passwordForm = 'auth-password-form',
  combinedForm = 'auth-username-password-form';
export const isPasswordForm = (id?: string) => id === passwordForm || id === combinedForm;
export const providers = new Map(
  Object.entries({
    [dockerAuthenticator]: provider(
      'Docker Authenticator',
      'Uses HTTP Basic authentication to validate docker users, returning a docker error token on auth failure',
      ['REQUIRED'],
    ),
    'reset-credentials-choose-user': provider('Choose User', 'Choose a user to reset credentials for', [
      'REQUIRED',
    ]),
    'reset-credential-email': provider(
      'Send Reset Email',
      'Send email to user and wait for response.',
      ['REQUIRED'],
      true,
    ),
    'reset-password': provider('Reset Password', 'Reset the user password.'),
    'reset-otp': provider('Reset OTP', 'Configure a new OTP credential.', common, true),
    'registration-page-form': provider(
      'Registration Page',
      'Collects the new account profile and password.',
      condition,
    ),
    'registration-user-creation': provider(
      'Registration User Profile Creation',
      'Creates a user from the registration form.',
      condition,
    ),
    'registration-password-action': provider(
      'Password Validation',
      'Validates the new password and confirmation.',
      condition,
      true,
    ),
    'registration-terms-and-conditions': provider(
      'Terms and conditions',
      'Asks the user to accept terms and conditions before submitting its registration form.',
      condition,
    ),
    'idp-review-profile': provider(
      'Review Profile',
      'Validate the incoming profile on first sign-in.',
      common,
      true,
    ),
    'idp-create-user-if-unique': provider(
      'Create User If Unique',
      'Create a local user for a new identity.',
      common,
      true,
    ),
    'idp-confirm-link': provider('Confirm link existing account', 'Ask the user to confirm account linking.'),
    'idp-email-verification': provider(
      'Verify existing account by Email',
      'Verify the linked email address.',
    ),
    'idp-username-password-form': provider(
      'Username Password Form for identity provider reauthentication',
      'Verify the local sign-in before linking.',
      ['REQUIRED'],
    ),
    'auth-recovery-authn-code-form': provider('Recovery Authentication Code Form', 'Verify a recovery code.'),
    [sessionLimiter]: provider(
      'User session count limiter',
      'Configures how many concurrent sessions a single user is allowed to create for this realm and/or client',
      condition,
      true,
    ),
    'identity-provider-redirector': provider(
      'Identity Provider Redirector',
      'Redirects to default Identity Provider or Identity Provider specified with kc_idp_hint query parameter',
      common,
      true,
    ),
    // Preserve the disabled execution when importing a copy of Java's browser flow.
    'auth-spnego': provider('Kerberos', 'Kerberos authentication.', ['DISABLED']),
    'auth-cookie': provider('Cookie', 'Validates the SSO cookie set by the auth server.'),
    [usernameForm]: provider('Username Form', 'Selects a user from his username.', ['REQUIRED']),
    [passwordForm]: provider('Password Form', 'Validates a password from login form.'),
    [combinedForm]: provider('Username Password Form', 'Validates a username and password from login form.', [
      'REQUIRED',
    ]),
    [conditionalOtp]: provider(
      'Conditional OTP Form',
      'Validates a OTP on a separate OTP form. Only shown if required based on the configured conditions.',
      common,
      true,
    ),
    'auth-otp-form': provider('OTP Form', 'Validates a OTP on a separate OTP form.'),
    [passwordlessProvider]: provider(
      'WebAuthn Passwordless Authenticator',
      'Authenticator for Passwordless WebAuthn authentication',
    ),
    'webauthn-authenticator': provider('WebAuthn Authenticator', 'Verifies a registered security key.'),
    [levelProvider]: provider(
      'Condition - Level of Authentication',
      'Run a subflow for a requested authentication level and remember the level after successful completion.',
      condition,
      true,
    ),
    'conditional-sub-flow-executed': provider(
      'Condition - sub-flow executed',
      'Check whether a named subflow completed successfully during this sign-in.',
      condition,
      true,
    ),
    'conditional-client-scope': provider(
      'Condition - client scope',
      'Check whether the requested client scopes include a configured scope.',
      condition,
      true,
    ),
    'conditional-user-role': provider(
      'Condition - user role',
      'Check an effective realm or client role.',
      condition,
      true,
    ),
    'conditional-user-attribute': provider(
      'Condition - user attribute',
      'Check a user or group attribute.',
      condition,
      true,
    ),
    'allow-access-authenticator': provider('Allow access', 'Complete this step successfully.', condition),
    'deny-access-authenticator': provider('Deny access', 'Deny access when the flow runs.', condition, true),
    'conditional-user-configured': provider(
      'Condition - user configured',
      'Checks for configured credentials.',
      condition,
    ),
    'conditional-credential': provider(
      'Condition - credential',
      'Evaluates whether a credential type was used for authentication.',
      condition,
      true,
    ),
    organization: provider(
      'Organization Identity-First Login',
      'Resolves an organization membership.',
      common,
      true,
    ),
    [browserCertificate]: provider(
      'X509/Validate Username Form',
      'Sign in with a verified X.509 client certificate.',
      common,
      true,
    ),
    [certificateGrant]: provider(
      'X509/Validate Username',
      'Identify the user from a verified TLS client certificate.',
      ['REQUIRED'],
      true,
    ),
    'direct-grant-validate-username': provider(
      'Username Validation',
      'Looks up the user for a direct grant.',
      ['REQUIRED'],
    ),
    'direct-grant-validate-password': provider('Password', 'Verifies the password for a direct grant.'),
    'direct-grant-validate-otp': provider('OTP', 'Checks the one-time password for a direct grant.'),
  }),
);
export const profileActions = [
  ['UPDATE_PROFILE', 'Update Profile', 40],
  ['VERIFY_PROFILE', 'Verify Profile', 100],
] as const;
export const deleteAccountAction = 'delete_account';
export const deleteAccountDefault = [deleteAccountAction, 'Delete Account', 60] as const;
export const localeAction = 'update_user_locale';
export const localeDefault = [localeAction, 'Update User Locale', 1000] as const;
export const termsAction = 'TERMS_AND_CONDITIONS';
export const termsDefault = [termsAction, 'Terms and Conditions', 20] as const;
export const registrationTerms = 'registration-terms-and-conditions';
export const availableActions = [
  termsDefault,
  ...profileActions,
  recoveryDefault,
  ['VERIFY_EMAIL', 'Verify Email', 50],
  ['CONFIGURE_TOTP', 'Configure OTP', 54],
  ['UPDATE_PASSWORD', 'Update Password', 57],
  deleteAccountDefault,
  ['UPDATE_EMAIL', 'Update Email', 70],
  ['webauthn-register', 'Webauthn Register', 80],
  ['webauthn-register-passwordless', 'Webauthn Register Passwordless', 90],
  ['delete_credential', 'Delete Credential', 110],
  ['idp_link', 'Linking Identity Provider', 120],
  localeDefault,
] as const;
export function newAction(alias: string, name: string, priority: number): Action {
  return {
    alias,
    providerId: alias,
    name,
    priority,
    enabled: alias !== 'UPDATE_EMAIL' && alias !== termsAction && alias !== deleteAccountAction,
    defaultAction: false,
    config: {},
  };
}
export function flowModel(
  alias: string,
  description = '',
  topLevel = true,
  builtIn = false,
  steps: Step[] = [],
): Flow {
  return { id: randomUUID(), alias, description, topLevel, builtIn, steps, providerId: 'basic-flow' };
}
export function execution(providerId: string, requirement: Requirement, priority: number): Step {
  return { id: randomUUID(), providerId, requirement, priority };
}
export function resetFlow() {
  return flowModel(
    'reset credentials',
    'Reset credentials for a user if they forgot their password or something',
    true,
    true,
    [
      execution('reset-credentials-choose-user', 'REQUIRED', 10),
      execution('reset-credential-email', 'REQUIRED', 20),
      execution('reset-password', 'REQUIRED', 30),
      {
        id: randomUUID(),
        priority: 40,
        requirement: 'CONDITIONAL',
        flow: flowModel(
          'Reset - Conditional OTP',
          'Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.',
          false,
          true,
          [execution('conditional-user-configured', 'REQUIRED', 10), execution('reset-otp', 'REQUIRED', 20)],
        ),
      },
    ],
  );
}
export function registrationFlow() {
  const form = flowModel('registration form', 'Registration form', false, true, [
    execution('registration-user-creation', 'REQUIRED', 20),
    execution('registration-password-action', 'REQUIRED', 50),
    execution(registrationTerms, 'DISABLED', 70),
  ]);
  form.providerId = 'form-flow';
  return flowModel('registration', 'Registration flow', true, true, [
    { ...execution('registration-page-form', 'REQUIRED', 10), flow: form },
  ]);
}
export function addBrokerFlow(state: Authentication) {
  if (allFlows(state.flows).some((f) => f.alias === brokerFlowAlias)) return;
  const configured = (
    id: string,
    requirement: Requirement,
    priority: number,
    alias: string,
    config: Record<string, string>,
  ) => {
    const configId = randomUUID();
    state.configs.push({
      id: configId,
      alias: state.configs.some((c) => c.alias === alias) ? alias + ' ' + configId : alias,
      config,
    });
    return { ...execution(id, requirement, priority), configId };
  };
  const group = (alias: string, requirement: Requirement, priority: number, children: Step[]): Step => ({
    id: randomUUID(),
    priority,
    requirement,
    flow: flowModel(alias, '', false, true, children),
  });
  const factors = group('First broker login - Conditional 2FA', 'CONDITIONAL', 20, [
    execution('conditional-user-configured', 'REQUIRED', 10),
    configured('conditional-credential', 'REQUIRED', 20, 'first-broker-login-conditional-credential', {
      credentials: 'webauthn-passwordless',
    }),
    execution('auth-otp-form', 'ALTERNATIVE', 30),
    execution('webauthn-authenticator', 'DISABLED', 40),
    execution('auth-recovery-authn-code-form', 'DISABLED', 50),
  ]);
  const verify = group('Account verification options', 'REQUIRED', 20, [
    execution('idp-email-verification', 'ALTERNATIVE', 10),
    group('Verify Existing Account by Re-authentication', 'ALTERNATIVE', 20, [
      execution('idp-username-password-form', 'REQUIRED', 10),
      factors,
    ]),
  ]);
  const creation = group('User creation or linking', 'REQUIRED', 20, [
    configured('idp-create-user-if-unique', 'ALTERNATIVE', 10, 'create unique user config', {
      'require.password.update.after.registration': 'false',
    }),
    group('Handle Existing Account', 'ALTERNATIVE', 20, [
      execution('idp-confirm-link', 'REQUIRED', 10),
      verify,
    ]),
  ]);
  state.flows.push(
    flowModel(brokerFlowAlias, 'Actions after first broker login', true, true, [
      configured('idp-review-profile', 'REQUIRED', 10, 'review profile config', {
        [reviewSetting]: 'missing',
      }),
      creation,
    ]),
  );
}
export function brokerReview(state: Authentication, alias = brokerFlowAlias) {
  const flow = state.flows.find((f) => f.alias === alias);
  if (!flow) fail(400, 'First broker login flow is unavailable');
  const items = steps(flow);
  const config = (s: Step) => state.configs.find((c) => c.id === s.configId)?.config ?? {};
  const review = items[0]?.step;
  const mode =
    review?.requirement === 'DISABLED' ? 'off' : review && (config(review)[reviewSetting] ?? 'missing');
  if (
    !review ||
    review.providerId !== 'idp-review-profile' ||
    !['REQUIRED', 'DISABLED'].includes(review.requirement) ||
    !mode ||
    !['missing', 'on', 'off'].includes(mode)
  )
    fail(400, 'Unsupported first broker login flow');
  // A copy can change profile review without changing how an existing account is verified.
  if (brokerSteps(state, flow) !== brokerShape) fail(400, 'Unsupported first broker login execution');
  return mode;
}
function brokerSteps(state: Authentication, flow: Flow) {
  return JSON.stringify(
    steps(flow)
      .slice(1)
      .map(({ step, level }) => [
        level,
        step.providerId,
        step.requirement,
        state.configs.find((c) => c.id === step.configId)?.config ?? {},
      ]),
  );
}
const brokerDefaults: Authentication = { flows: [], configs: [], actions: [] };
addBrokerFlow(brokerDefaults);
const brokerShape = brokerSteps(brokerDefaults, brokerDefaults.flows[0]!);

export function dockerFlow() {
  return flowModel(dockerAlias, 'Used by Docker clients to authenticate against the IDP', true, true, [
    execution(dockerAuthenticator, 'REQUIRED', 10),
  ]);
}
export function registryFlow(state: Authentication, alias: string) {
  const flow = state.flows.find((f) => f.topLevel && f.alias === alias && f.providerId === 'basic-flow');
  const active = flow?.steps.filter((s) => s.requirement !== 'DISABLED');
  if (
    active?.length !== 1 ||
    active[0]?.providerId !== dockerAuthenticator ||
    active[0].requirement !== 'REQUIRED' ||
    active[0].flow
  )
    fail(400, 'Choose a flow with a required Docker authenticator');
  return flow!;
}
export function clientAuthFlow(federated: boolean) {
  const flow = flowModel(
    'clients',
    'Base authentication for clients',
    true,
    true,
    clientProviders(federated).map(({ id }, i) => execution(id, 'ALTERNATIVE', (i + 1) * 10)),
  );
  flow.providerId = 'client-flow';
  return flow;
}
function defaults(federated: boolean): Authentication {
  const config = {
    id: randomUUID(),
    alias: 'browser-conditional-credential',
    config: { credentials: 'webauthn-passwordless' },
  };
  const child = (
    alias: string,
    description: string,
    requirement: Requirement,
    priority: number,
    steps: Step[],
  ): Step => ({
    id: randomUUID(),
    requirement,
    priority,
    flow: flowModel(alias, description, false, true, steps),
  });
  const configured = () => execution('conditional-user-configured', 'REQUIRED', 10);
  const browser = flowModel('browser', 'Browser based authentication', true, true, [
    execution('auth-cookie', 'ALTERNATIVE', 10),
    execution('identity-provider-redirector', 'ALTERNATIVE', 25),
    child('Organization', '', 'ALTERNATIVE', 26, [
      child('Browser - Conditional Organization', 'Organization login', 'CONDITIONAL', 10, [
        configured(),
        execution('organization', 'ALTERNATIVE', 20),
      ]),
    ]),
    child('forms', 'Username, password, otp and other auth forms.', 'ALTERNATIVE', 30, [
      execution('auth-username-password-form', 'REQUIRED', 10),
      child(
        'Browser - Conditional 2FA',
        'Flow to determine if any 2FA is required for the authentication',
        'CONDITIONAL',
        20,
        [
          configured(),
          { ...execution('conditional-credential', 'REQUIRED', 20), configId: config.id },
          execution('auth-otp-form', 'ALTERNATIVE', 30),
          execution('webauthn-authenticator', 'DISABLED', 40),
          execution(recoveryProvider, 'DISABLED', 50),
        ],
      ),
    ]),
  ]);
  const direct = flowModel('direct grant', 'OpenID Connect direct grant authentication', true, true, [
    execution('direct-grant-validate-username', 'REQUIRED', 10),
    execution('direct-grant-validate-password', 'REQUIRED', 20),
    child('Direct Grant - Conditional OTP', 'Checks configured OTP credentials', 'CONDITIONAL', 30, [
      configured(),
      execution('direct-grant-validate-otp', 'REQUIRED', 20),
    ]),
  ]);
  const state: Authentication = {
    flows: [browser, direct, registrationFlow(), resetFlow(), clientAuthFlow(federated), dockerFlow()],
    configs: [config],
    actions: availableActions.map(([alias, name, priority]) => newAction(alias, name, priority)),
  };
  addBrokerFlow(state);
  return state;
}
export async function seedAuthentication(db: DB, realm: string, federated: boolean) {
  await db('realm_authentication').insert({ realm, data: JSON.stringify(defaults(federated)) });
}
export async function authentication(db: DB, realm: string, lock = false): Promise<Authentication> {
  const query = db('realm_authentication').where({ realm });
  if (lock) query.forUpdate();
  return JSON.parse(found(await query.first(), 'Authentication settings').data);
}
export function allFlows(flows: Flow[]): Flow[] {
  return flows.flatMap((f) => [f, ...allFlows(f.steps.flatMap((s) => (s.flow ? [s.flow] : [])))]);
}
export function steps(
  flow: Flow,
  enabledOnly = false,
  level = 0,
): { step: Step; parent: Flow; index: number; level: number }[] {
  return flow.steps.flatMap((step, index) => {
    if (enabledOnly && step.requirement === 'DISABLED') return [];
    return [
      { step, parent: flow, index, level },
      ...(step.flow ? steps(step.flow, enabledOnly, level + 1) : []),
    ];
  });
}
export function activeFlow(state: Authentication, alias: string) {
  return found(
    state.flows.find((f) => f.alias === alias),
    'Authentication flow',
  );
}
export function validateBindings(
  state: Authentication,
  realm: Pick<
    Realm,
    | 'browserFlow'
    | 'directGrantFlow'
    | 'registrationFlow'
    | 'resetCredentialsFlow'
    | 'clientAuthenticationFlow'
    | 'firstBrokerLoginFlow'
    | 'dockerAuthenticationFlow'
  >,
) {
  for (const config of state.configs) validateOtpConfig(config.config);
  if (!clientFlowBinding(state, realm.clientAuthenticationFlow))
    fail(400, 'Select a client authentication flow');
  if (realm.firstBrokerLoginFlow !== brokerFlowAlias) brokerReview(state, realm.firstBrokerLoginFlow);
  registryFlow(state, realm.dockerAuthenticationFlow);
  resetPlan(state, realm.resetCredentialsFlow);
  const signup = state.flows.find((f) => f.alias === realm.registrationFlow);
  const enabled = signup && steps(signup, true).map(({ step }) => step);
  if (
    !enabled ||
    !(
      enabled.length === 3 ||
      (enabled.length === 4 &&
        enabled[0]?.flow?.steps.some(
          (s) => s.providerId === registrationTerms && s.requirement === 'REQUIRED',
        ))
    ) ||
    enabled[0]?.providerId !== 'registration-page-form' ||
    !enabled[0].flow ||
    enabled.some((s) => s.requirement !== 'REQUIRED') ||
    !['registration-user-creation', 'registration-password-action'].every((p) =>
      enabled[0]?.flow?.steps.some((s) => s.providerId === p && s.requirement === 'REQUIRED'),
    )
  )
    fail(400, 'Registration requires the profile and password form');
  for (const [alias, browser] of [
    [realm.browserFlow, true],
    [realm.directGrantFlow, false],
  ] as const) {
    const flow = state.flows.find((f) => f.alias === alias);
    if (!flow) fail(400, 'Unknown authentication flow');
    validateLoginFlow(flow, browser);
  }
}
function validateLoginFlow(flow: Flow, browser: boolean) {
  if (flow.providerId !== 'basic-flow') fail(400, 'Select a basic login flow');
  const enabled = steps(flow, true)
    .map(({ step }) => step)
    .filter((step) => step.providerId);
  const has = (provider: string) => enabled.some((s) => s.providerId === provider);
  const primaryKey = browser && passkeyPlan(steps(flow, true));
  if (primaryKey && has(browserCertificate))
    fail(400, 'Choose one primary credential selector per browser flow.');
  if (browser && !primaryKey && (has(usernameForm) || has(passwordForm))) {
    const primary = steps(flow, true).filter(
      ({ step }) => step.providerId === usernameForm || isPasswordForm(step.providerId),
    );
    const [first, last] = primary;
    const pair =
      primary.length === 2 &&
      first?.step.providerId === usernameForm &&
      last?.step.providerId === passwordForm &&
      first.parent === last.parent;
    const certificatePassword =
      primary.length === 1 &&
      first?.step.providerId === passwordForm &&
      first.step.requirement === 'REQUIRED' &&
      first.parent === flow &&
      has(browserCertificate);
    if (!pair && !certificatePassword)
      fail(400, 'Place one Username Form before one Password Form in the same flow.');
  }
  if (browser && has(browserCertificate)) {
    const matches = enabled.filter((s) => s.providerId === browserCertificate);
    const step = matches[0]!;
    if (matches.length !== 1 || !flow.steps.includes(step) || step.flow)
      fail(400, 'Place one X.509 execution at the top level of the browser flow');
    if (
      flow.steps.some(
        (s) =>
          s.flow &&
          s.requirement !== 'DISABLED' &&
          s.requirement !== 'ALTERNATIVE' &&
          steps(s.flow, true).some(({ step }) => isPasswordForm(step.providerId)),
      )
    )
      fail(400, 'Place a required password at the top level after the certificate');
    const passwords = flow.steps.filter((s) => s.requirement === 'REQUIRED' && isPasswordForm(s.providerId));
    if (
      passwords.length &&
      (step.requirement !== 'REQUIRED' ||
        passwords.length !== 1 ||
        flow.steps.indexOf(passwords[0]!) < flow.steps.indexOf(step))
    )
      fail(400, 'Place a required certificate before the required password form');
  } else if (!browser && has(certificateGrant)) {
    // The certificate establishes the account before any password or OTP step.
    // A conditional branch must never be able to skip that identity check.
    const first = flow.steps.find((s) => s.requirement !== 'DISABLED');
    if (
      first?.providerId !== certificateGrant ||
      first.requirement !== 'REQUIRED' ||
      first.flow ||
      enabled.filter((s) => s.providerId === certificateGrant).length !== 1 ||
      has('direct-grant-validate-username') ||
      enabled.some(
        (s) =>
          s.providerId === 'direct-grant-validate-password' &&
          (s.requirement !== 'REQUIRED' || !flow.steps.includes(s)),
      ) ||
      enabled.filter((s) => s.providerId === 'direct-grant-validate-password').length > 1
    )
      fail(
        400,
        'Start with a required certificate and place any password check at the top level as required',
      );
  } else if (
    browser
      ? !has(combinedForm) && !has(passwordForm) && !primaryKey
      : !has('direct-grant-validate-password') || !has('direct-grant-validate-username')
  )
    fail(400, 'Authentication flow requires username and password validation');
  if (
    enabled.some(
      ({ providerId: p }) =>
        p &&
        (p.startsWith('idp-') ||
          (!browser && p === recoveryProvider) ||
          p.startsWith('registration-') ||
          p.startsWith('reset-') ||
          p === dockerAuthenticator ||
          (p !== sessionLimiter &&
            p !== 'allow-access-authenticator' &&
            p !== 'deny-access-authenticator' &&
            !conditions.has(p) &&
            p.startsWith('direct-grant-') === browser)),
    )
  )
    fail(400, 'Incompatible authentication execution');
}

export type FlowOverrides = Partial<Record<'browser' | 'direct_grant', string>>;

function assignedFlow(state: Authentication, id: string) {
  const flow = state.flows.find((f) => f.id === id && f.topLevel);
  if (!flow) fail(400, 'Select an existing top-level authentication flow');
  return flow;
}
export function validateOverrides(state: Authentication, overrides: FlowOverrides) {
  if (overrides.browser) validateLoginFlow(assignedFlow(state, overrides.browser), true);
  if (overrides.direct_grant) validateLoginFlow(assignedFlow(state, overrides.direct_grant), false);
}

export function updateOverrides(previous: FlowOverrides | undefined, input: unknown) {
  const result = { ...previous };
  for (const [binding, value] of Object.entries(object(input))) {
    if (binding !== 'browser' && binding !== 'direct_grant')
      fail(400, 'Unknown client authentication flow binding');
    if (value === null || (typeof value === 'string' && !value.trim())) delete result[binding];
    else if (typeof value === 'string') result[binding] = value;
    else fail(400, 'Expected an authentication flow ID');
  }
  return result;
}

export function boundFlow(state: Authentication, realm: Realm, client: Client, binding: keyof FlowOverrides) {
  const id = client.authenticationFlowBindingOverrides?.[binding];
  return id
    ? assignedFlow(state, id)
    : activeFlow(state, binding === 'browser' ? realm.browserFlow : realm.directGrantFlow);
}

export function browserBinding(
  state: Authentication,
  realm: Realm,
  client: Client,
  login: {
    browserFlowId?: string;
    browserPolicy?: BrowserPolicy;
    usernameFirst?: string;
    passkeyPlan?: PasskeyPlan;
  },
) {
  const policy = login.browserPolicy;
  const selection = policy?.selection;
  if (policy) {
    const current = selectedFlow(executors(realm, client, policy));
    if (current?.alias !== selection?.alias || current?.level !== selection?.level)
      fail(400, 'Authentication policy changed. Start sign-in again.');
  }
  const flow = selection
    ? state.flows.find((f) => f.topLevel && f.alias === selection.alias)
    : boundFlow(state, realm, client, 'browser');
  if (!flow) fail(400, 'Selected authentication flow is unavailable', 'invalid_request');
  if (selection) validateLoginFlow(flow, true);
  if (login.browserFlowId && login.browserFlowId !== flow.id)
    fail(400, 'Authentication flow changed. Start sign-in again.');
  const active = steps(flow, true);
  const keys = passkeyPlan(active);
  if (login.browserFlowId && JSON.stringify(login.passkeyPlan) !== JSON.stringify(keys))
    fail(400, 'Passwordless sign-in settings changed. Start sign-in again.');
  if (keys) login.passkeyPlan = keys;
  else delete login.passkeyPlan;
  const first = active.find(({ step }) => step.providerId === usernameForm);
  const second =
    first && active.find(({ step }) => step.providerId === (keys ? passwordlessProvider : passwordForm));
  if (first && !second) fail(400, 'Missing password form. Start sign-in again.');
  const pair = first && second ? first.step.id + ':' + second.step.id : undefined;
  if (login.browserFlowId && login.usernameFirst !== pair)
    fail(400, 'Sign-in forms changed. Start sign-in again.');
  if (pair) login.usernameFirst = pair;
  else delete login.usernameFirst;
  login.browserFlowId = flow.id;
  return flow;
}

export function actionEnabled(state: Authentication, alias: string) {
  return state.actions.some((a) => a.alias === alias && a.enabled);
}
export async function defaultActions(dir: Directory) {
  const state = await authentication(dir.db, dir.realm.id);
  return state.actions.filter((a) => a.enabled && a.defaultAction).map((a) => a.alias);
}
export type FactorType = 'otp' | 'webauthn' | 'webauthn-passwordless' | typeof recoveryType;
export interface FactorMethod {
  id: string;
  kind: FactorType;
}
export interface FactorChallenge {
  kind: FactorType;
  enroll: boolean;
  choices?: FactorMethod[];
  executionId?: string;
}
export function orderedMethods(
  configured: Set<string>,
  candidates: FactorMethod[],
  selectedOtp?: string,
): FactorMethod[] {
  const byType = new Map<string, FactorMethod>(candidates.map((method) => [method.kind, method]));
  const methods: FactorMethod[] = [];
  for (const type of configured) {
    const method = byType.get(type);
    if (method?.kind === 'otp' && method.id === selectedOtp) methods.unshift(method);
    else if (method) methods.push(method);
  }
  return methods;
}
const factorType = (id?: string): FactorType | undefined =>
  id === recoveryProvider
    ? recoveryType
    : id === 'webauthn-authenticator'
      ? 'webauthn'
      : id === conditionalOtp || id === 'auth-otp-form' || id === 'direct-grant-validate-otp'
        ? 'otp'
        : undefined;

function credentialType(id?: string) {
  if (isPasswordForm(id) || id === 'direct-grant-validate-password') return 'password';
  return id === passwordlessProvider ? 'webauthn-passwordless' : factorType(id);
}

export function enabledCredentialTypes(state: Authentication, realm: Realm) {
  const enabled = new Set<string>();
  for (const root of state.flows) {
    for (const {
      step: { providerId },
    } of steps(root, true)) {
      const type = credentialType(providerId);
      if (type) enabled.add(type);
      if (
        realm.webAuthnPolicyPasswordlessPasskeysEnabled &&
        (providerId === usernameForm || providerId === combinedForm)
      )
        enabled.add('webauthn-passwordless');
    }
  }
  return enabled;
}

// Nested flows inherit their parent's level. Sibling flows start at the parent's level again.
function credentialLevels(state: Authentication, flow: Flow, includeDisabled: boolean) {
  const byType = new Map<string, number>();
  function collect(group: Flow, level: number) {
    for (const step of group.steps) {
      if (!includeDisabled && step.requirement === 'DISABLED') continue;
      if (step.flow) collect(step.flow, level);
      else if (step.providerId === levelProvider)
        level = levelConfig(state.configs.find((c) => c.id === step.configId)?.config).level;
      else {
        const type = credentialType(step.providerId);
        if (type) byType.set(type, level);
      }
    }
  }
  collect(flow, 0);
  return byType;
}

// Keycloak's removal policy reads every configured level, including disabled branches.
export function removalLevel(state: Authentication, flow: Flow, target: string) {
  return credentialLevels(state, flow, true).get(target) ?? 0;
}

export function credentialLevel(state: Authentication, flow: Flow, target: string, configured: Set<string>) {
  const byType = credentialLevels(state, flow, false);
  let level = byType.get(target) ?? 0;
  // First-time setup uses the highest level the user can already satisfy.
  while (level > 0) {
    const available = [...byType].filter(([, n]) => n === level);
    if (!available.length || available.some(([kind]) => configured.has(kind))) break;
    level--;
  }
  return level;
}

export async function factors(
  context: LoginContext,
  state: Authentication,
  alias: string,
  configured: Set<string>,
  used: Set<string>,
  limits?: SessionLimit[],
  cookieLogin = false,
): Promise<FactorChallenge | undefined> {
  const root = activeFlow(state, alias);
  const plan = passkeyPlan(steps(root, true));
  const dedicated = !!plan && used.has('webauthn-passwordless');
  const successful = new Set<string>();
  const { assurance } = context;
  if (assurance) beginEvaluation(assurance);
  const config = (step: Step) => state.configs.find((c) => c.id === step.configId)?.config;
  const needsOtp = (step: Step) =>
    requiresOtp(
      context.dir,
      context.user,
      step.id,
      config(step),
      context.request,
      context.otpEvidence,
      configured.has('otp') ? undefined : otpPolicies(state.configs),
    );
  const available = (step: Step) =>
    step.providerId === sessionLimiter || configured.has(factorType(step.providerId) ?? '');
  async function visit(flow: Flow, branch?: string): Promise<FactorChallenge | undefined> {
    if (branch && !context.startedBranches.includes(branch)) {
      if (!(await matchesBranch(context, flow, config, used, available, successful))) return;
      // A later credential or membership change must not cancel a challenge already in progress.
      context.startedBranches.push(branch);
    }
    const enabled = activeSteps(flow);
    const methods: FactorMethod[] = [];
    let completed = false;
    for (const s of enabled) {
      if (s.flow) {
        if (plan && s.requirement === 'ALTERNATIVE' && (dedicated || used.has('password'))) {
          const nested = steps(s.flow, true);
          const key = nested.some((e) => e.step.providerId === passwordlessProvider);
          const password = nested.some((e) => isPasswordForm(e.step.providerId));
          if (key !== password && (key ? used.has('password') : dedicated)) continue;
        }
        // A successful top-level certificate replaces the alternative forms branch.
        // Required sibling factors and conditions still run.
        if (
          used.has('cert') &&
          s.requirement === 'ALTERNATIVE' &&
          steps(s.flow, true).some((e) => isPasswordForm(e.step.providerId))
        )
          continue;
        if (
          cookieLogin &&
          s.requirement === 'ALTERNATIVE' &&
          !steps(s.flow, true).some((e) => e.step.providerId === 'auth-cookie')
        )
          continue;
        const next = await visit(s.flow, s.requirement === 'CONDITIONAL' ? s.id : undefined);
        if (next) return next;
        if (successful.has(s.flow.alias)) completed = true;
        continue;
      }
      if (s.providerId === 'deny-access-authenticator')
        throw new FlowDenied(context.user.id, config(s)?.denyErrorMessage || 'Access denied');
      if (s.providerId === sessionLimiter) limits?.push(sessionLimit(config(s)));
      const kind =
        plan?.afterPassword && s.providerId === passwordlessProvider
          ? 'webauthn-passwordless'
          : factorType(s.providerId);
      if (kind) {
        if (s.requirement === 'REQUIRED' && !used.has(kind)) {
          if (kind === 'webauthn-passwordless' && !configured.has(kind))
            fail(400, 'A registered passkey is required.');
          if (s.providerId === conditionalOtp && !(await needsOtp(s))) {
            completed = true;
            continue;
          }
          return {
            kind,
            enroll: !configured.has(kind),
            ...(s.providerId === conditionalOtp ? { executionId: s.id } : {}),
          };
        }
        if (s.requirement === 'ALTERNATIVE') methods.push({ id: s.id, kind });
        if (used.has(kind)) completed = true;
      } else if (
        s.providerId === sessionLimiter ||
        s.providerId === 'allow-access-authenticator' ||
        (s.providerId === 'auth-cookie' && cookieLogin) ||
        (isPasswordForm(s.providerId) && used.has('password')) ||
        (s.providerId === passwordlessProvider && used.has('webauthn-passwordless')) ||
        (s.providerId === browserCertificate && used.has('cert')) ||
        s.providerId === certificateGrant ||
        s.providerId?.startsWith('direct-grant-validate-')
      )
        completed = true;
    }
    if (
      methods.length &&
      !methods.some((m) => used.has(m.kind)) &&
      !enabled.some((s) => s.requirement === 'REQUIRED' && factorType(s.providerId))
    ) {
      const choices = orderedMethods(configured, methods, context.otpEvidence?.selectedOtp);
      if (choices[0]) {
        const first = enabled.find((s) => s.id === choices[0]!.id)!;
        if (first.providerId === conditionalOtp && !(await needsOtp(first))) completed = true;
        else return { kind: choices[0].kind, enroll: false, choices };
      }
    }
    if (completed) {
      successful.add(flow.alias);
      const rule = branch && levelCondition(flow, config);
      if (rule && assurance) recordLevel(assurance, rule);
    }
  }
  return visit(root);
}

export async function configuredCredentials(tokens: Pick<Directory, 'db'>, userId: string) {
  const rows = await tokens
    .db('credentials')
    .where({ user_id: userId })
    .whereNot({ type: 'password-history' })
    .orderBy(['position', 'created', 'id'])
    .select('type');
  return new Set<string>(rows.map((row) => (row.type === 'ldap-password' ? 'password' : row.type)));
}
export async function browserLimits(
  dir: Directory,
  client: Client,
  user: User,
  scope: string,
  used?: string[],
  cookieLogin = false,
  startedBranches: string[] = [],
  assurance?: Assurance,
  login: {
    browserFlowId?: string;
    browserPolicy?: BrowserPolicy;
    passkeyPlan?: PasskeyPlan;
  } & OtpEvidence = {},
  request?: FastifyRequest,
) {
  const state = await authentication(dir.db, dir.realm.id);
  const flow = browserBinding(state, dir.realm, client, login);
  // Device approval and token collection are separate requests. Check the
  // recorded methods against the current binding before issuing the session.
  const plan = login.passkeyPlan;
  if (plan && !cookieLogin && used && (used.includes('password') || used.includes('webauthn-passwordless'))) {
    const password = used.includes('password');
    const key = used.includes('webauthn-passwordless');
    if (plan.afterPassword ? !password || !key : !key && !plan.password)
      fail(400, 'Authentication requirements changed. Start sign-in again.', 'access_denied');
  }
  const limits: SessionLimit[] = [];
  checkMapping(client, dir.realm, assurance);
  if (assurance) checkLevelPolicy(state, flow, assurance);
  if (
    steps(flow, true).some(({ step }) =>
      [
        sessionLimiter,
        conditionalOtp,
        'deny-access-authenticator',
        'conditional-user-role',
        'conditional-user-attribute',
        'conditional-client-scope',
        'conditional-sub-flow-executed',
        levelProvider,
      ].includes(step.providerId ?? ''),
    )
  ) {
    const pending = await factors(
      { dir, user, scope, startedBranches, assurance, request, otpEvidence: login },
      state,
      flow.alias,
      await configuredCredentials(dir, user.id),
      new Set(used),
      limits,
      cookieLogin,
    );
    if (pending) fail(400, 'Authentication requirements changed. Start sign-in again.', 'access_denied');
  }
  return limits;
}
