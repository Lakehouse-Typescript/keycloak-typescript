import type { Flow, Step } from '../browser/flows.js';
import { fail } from '../http.js';
import { methodMenu } from './factor-selection.js';

export const passwordlessProvider = 'webauthn-authenticator-passwordless';
export interface PasskeyPlan {
  key: string;
  password?: string;
  afterPassword: boolean;
  keyFirst: boolean;
  alternative: boolean;
}

type Entry = { step: Step; parent: Flow };
export function passkeyPlan(active: Entry[]): PasskeyPlan | undefined {
  const keys = active.filter(({ step }) => step.providerId === passwordlessProvider);
  const key = keys[0];
  if (!key) return;
  const users = active.filter(({ step }) => step.providerId === 'auth-username-form');
  const user = users[0];
  const passwords = active.filter(
    ({ step }) =>
      step.providerId === 'auth-password-form' || step.providerId === 'auth-username-password-form',
  );
  const password = passwords[0];
  const parent = (entry: Entry) => active.find((item) => item.step.flow === entry.parent);
  // A method may be an alternative inside a required group. Only the outer
  // branch determines whether the browser may select SSO instead of the group.
  const path = (entry: Entry) => {
    const chain: Entry[] = [];
    for (let current: Entry | undefined = entry; current; current = parent(current)) {
      if (current.step.requirement === 'CONDITIONAL')
        fail(400, 'Place the primary sign-in method outside conditional subflows.');
      chain.push(current);
    }
    return chain;
  };
  const alternative = (entry: Entry) => entry.step.requirement === 'ALTERNATIVE';
  if (keys.length !== 1 || users.length > 1 || passwords.length > 1)
    fail(400, 'Choose one passwordless execution and at most one password method.');
  const route = path(key);
  const branch = route.find(alternative);
  if (
    user &&
    (active.indexOf(user) > active.indexOf(key) ||
      (user.parent !== key.parent && user.parent !== parent(key)?.parent))
  )
    fail(400, 'Place Username Form before the passwordless execution or its methods subflow.');
  const afterPassword =
    !!password &&
    password.parent === key.parent &&
    password.step.requirement === 'REQUIRED' &&
    key.step.requirement === 'REQUIRED' &&
    active.indexOf(password) < active.indexOf(key);
  if (password) {
    const other = path(password).find(alternative);
    if (
      (!afterPassword && (!branch || !other || branch === other || branch.parent !== other.parent)) ||
      (user
        ? password.step.providerId !== 'auth-password-form' || active.indexOf(password) < active.indexOf(user)
        : password.step.providerId !== 'auth-username-password-form')
    )
      fail(400, 'Choose separate alternatives or place a required passkey after a required password.');
  }
  return {
    key: key.step.id,
    afterPassword,
    ...(password ? { password: password.step.id } : {}),
    keyFirst: !password || active.indexOf(key) < active.indexOf(password),
    alternative: alternative(route.at(-1)!),
  };
}

export interface PrimarySelection {
  offered: string[];
  selected: string;
  selecting?: boolean;
}
export function primarySelection(plan: PasskeyPlan, configured?: Set<string>): PrimarySelection {
  if (plan.afterPassword && plan.password) return { offered: [plan.password], selected: plan.password };
  const offered: string[] = [];
  if (configured) {
    for (const type of configured) {
      if (type === 'webauthn-passwordless') offered.push(plan.key);
      if (type === 'password' && plan.password) offered.push(plan.password);
    }
  } else {
    offered.push(plan.key);
    if (plan.password) {
      if (plan.keyFirst) offered.push(plan.password);
      else offered.unshift(plan.password);
    }
  }
  const selected = offered[0];
  if (!selected) fail(400, 'No configured sign-in method is available for this account.');
  return { offered, selected };
}

export function changePrimary(selection: PrimarySelection, data: Record<string, string>) {
  if (selection.offered.length < 2) fail(400, 'Sign-in method unavailable.');
  if (selection.selecting) {
    const id = data.authenticationExecution;
    if (!id || !selection.offered.includes(id) || data.tryAnotherWay !== undefined)
      fail(400, 'Choose an available sign-in method.');
    selection.selected = id;
    delete selection.selecting;
  } else {
    if (data.tryAnotherWay !== 'on' || data.authenticationExecution !== undefined)
      fail(400, 'Choose a sign-in method first.');
    selection.selecting = true;
  }
}

export function primaryMenu(
  plan: PasskeyPlan,
  selection: PrimarySelection,
  action: string,
  label: (key: string, fallback: string) => string,
) {
  return methodMenu(
    {
      choices: selection.offered.map((id) => ({
        id,
        kind: id === plan.key ? 'webauthn-passwordless' : 'password',
      })),
    },
    action,
    label,
  );
}
