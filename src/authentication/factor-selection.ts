import { recoveryType } from './recovery-config.js';
import type { Login } from '../browser/browser.js';
import { escape } from '../browser/browser-page.js';
import type { FactorMethod, FactorType } from '../browser/flows.js';
import { fail } from '../http.js';

export interface MethodSelection {
  choices: FactorMethod[];
  selecting: boolean;
  otpTries: number;
  codeTries?: number;
}

export function setChallenge(
  flow: Login,
  kind: FactorType,
  userId: string,
  credential: string,
  executionId?: string,
) {
  delete flow.codeInput;
  delete flow.factor;
  delete flow.otp;
  delete flow.ceremony;
  if (kind === 'webauthn' || kind === 'webauthn-passwordless') flow.factor = { userId, credential, kind };
  else if (kind === recoveryType)
    flow.codeInput = { userId, credential, tries: flow.methods?.codeTries ?? 0 };
  else
    flow.otp = {
      ...(executionId ? { executionId } : {}),
      id: userId,
      credential,
      tries: flow.methods?.otpTries ?? 0,
    };
}

export function validateMethods(saved: MethodSelection, current?: FactorMethod[]) {
  if (
    !current ||
    current.length !== saved.choices.length ||
    !current.every((m) => saved.choices.some((old) => m.id === old.id && m.kind === old.kind))
  )
    fail(400, 'Sign-in methods changed. Start sign-in again.');
  saved.choices = current;
}

export function switchMethod(flow: Login, userId: string, credential: string, data: Record<string, string>) {
  const methods = flow.methods;
  if (!methods || methods.choices.length < 2) fail(400, 'Sign-in method unavailable');
  if (methods.selecting) {
    const selected = methods.choices.find((m) => m.id === data.authenticationExecution);
    if (!selected || data.tryAnotherWay !== undefined) fail(400, 'Choose an available sign-in method');
    methods.selecting = false;
    setChallenge(flow, selected.kind, userId, credential, selected.id);
  } else {
    if (data.tryAnotherWay !== 'on' || data.authenticationExecution !== undefined)
      fail(400, 'Choose a sign-in method first');
    if (flow.codeInput) methods.codeTries = flow.codeInput.tries;
    methods.otpTries = flow.otp?.tries ?? methods.otpTries;
    methods.selecting = true;
    delete flow.ceremony;
  }
}

export function finishMethod(flow: Login) {
  if (flow.methods && flow.brokerLogin && flow.identityLink) {
    const method = flow.methods.choices.find(
      (m) =>
        m.kind === (flow.otp ? 'otp' : flow.codeInput ? recoveryType : (flow.factor?.kind ?? 'webauthn')),
    );
    if (!method) fail(400, 'Sign-in method unavailable');
    (flow.brokerLogin.completedMethods ??= []).push(method.id);
  }
  delete flow.methods;
}

export function methodMenu(
  methods: { choices: { id: string; kind: FactorType | 'password' }[] },
  action: string,
  label: (key: string, fallback: string) => string,
) {
  const labels = {
    otp: ['Authenticator application', 'Enter a one-time code from your app.'],
    [recoveryType]: ['Recovery code', 'Enter the next code from your saved list.'],
    password: ['Password', 'Enter your password.'],
    'webauthn-passwordless': ['Passkey', 'Use your passkey.'],
    webauthn: ['Security key', 'Use your registered security key.'],
  } as const;
  const buttons = methods.choices
    .map(({ kind, id }) => {
      const [title, description] = labels[kind];
      const name = label(kind + '-display-name', title);
      const help = label(kind + '-help-text', description);
      return (
        '<button type="submit" name="authenticationExecution" value="' +
        escape(id) +
        '"><strong>' +
        name +
        '</strong><span>' +
        help +
        '</span></button>'
      );
    })
    .join('');
  return '<form id="kc-select-credential-form" method="post" action="' + action + '">' + buttons + '</form>';
}
