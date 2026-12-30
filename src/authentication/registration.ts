import { profileForm, profileMessage, submittedProfile } from '../account/profile-form.js';
import { ProfileError } from '../account/user-profile.js';
import { joinOnRegistration, type InviteRegistration } from '../admin/invitations.js';
import { checkTerms, recordTerms } from '../account/terms.js';
import {
  activeFlow,
  steps,
  authentication,
  registrationTerms,
  actionEnabled,
  termsAction,
  type Authentication,
} from '../browser/flows.js';
import { validMailbox } from '../mail/mail.js';
import type { User } from '../model.js';
import { passwordProblem } from '../account/password-policy.js';
import { Directory, type Realm } from '../model.js';
import { duplicate } from '../database.js';
import { fail } from '../http.js';

export function registrationAvailable(realm: Realm) {
  return realm.registrationAllowed;
}
export function signupPolicy(dir: Directory, state: Authentication) {
  const verify =
    dir.realm.verifyEmail ||
    state.actions.some((a) => a.alias === 'VERIFY_EMAIL' && a.enabled && a.defaultAction);
  const enabled = steps(activeFlow(state, dir.realm.registrationFlow), true);
  const id = enabled.find((s) => s.step.providerId === 'registration-password-action')?.step.configId;
  return {
    deferred:
      verify &&
      state.configs.find((c) => c.id === id)?.config.always_set_password_on_register_form !== 'true',
    terms: enabled.some(({ step }) => step.providerId === registrationTerms),
  };
}
export function registrationFields(
  realm: Realm,
  deferred: boolean,
  label: (key: string, fallback: string) => string,
  scope: string,
  invitedEmail?: string,
) {
  const password = (id: string, text: string) =>
    '<label for="' +
    id +
    '">' +
    text +
    '</label><input name="' +
    id +
    '" id="' +
    id +
    '" type="password" autocomplete="new-password" maxlength="4096" required>';
  return (
    profileForm(realm, scope, label, undefined, invitedEmail) +
    (deferred
      ? ''
      : password('password', label('password', 'Password')) +
        password('password-confirm', label('passwordConfirm', 'Confirm password')))
  );
}
export async function registerUser(
  dir: Directory,
  data: Record<string, string>,
  attributes: Record<string, string[]>,
  scope: string,
  deferred: boolean,
  consent: { locale: string; version: string | undefined },
  onDeferred: (dir: Directory, user: User) => Promise<void>,
  invite?: { invitation: InviteRegistration; issuer: string; ip: string },
) {
  const { realm, db } = dir;
  if (!invite && !registrationAvailable(realm)) fail(403, 'Registration is disabled');
  const password = data.password;
  let profile;
  try {
    profile = submittedProfile(realm, scope, data, attributes);
  } catch (error) {
    if (error instanceof ProfileError) return profileMessage(error);
    throw error;
  }
  const email = typeof profile.email === 'string' ? profile.email.toLowerCase() : undefined;
  const username = typeof profile.username === 'string' ? profile.username.toLowerCase() : undefined;
  if (
    !username ||
    ((deferred || realm.verifyEmail) && !email) ||
    (email && !validMailbox(email)) ||
    (invite && invite.invitation.email !== email) ||
    (!deferred &&
      (!password?.trim() ||
        password.length > 4096 ||
        password.includes('\0') ||
        password !== data['password-confirm']))
  )
    return;
  const error = deferred
    ? undefined
    : await passwordProblem(db, password!, { username, ...(email ? { email } : {}) }, realm.passwordPolicy);
  if (error) return error;
  try {
    return await db.transaction(async (tx) => {
      const directory = new Directory(tx, realm);
      const state = await authentication(tx, realm.id);
      const policy = signupPolicy(directory, state);
      if (policy.deferred !== deferred || policy.terms !== (consent.version !== undefined))
        fail(400, 'Registration settings changed. Start again.');
      if (policy.terms) {
        const messages = await checkTerms(directory, consent.locale, consent.version, true);
        if (data.termsAccepted !== 'on')
          return messages.termsAcceptanceRequired ?? 'You must agree to our terms and conditions.';
      }
      if (
        email &&
        realm.loginWithEmailAllowed &&
        (await directory
          .table('user')
          .where((q) => q.where({ name: email }).orWhere({ email: username }))
          .first())
      )
        return;
      const user = await directory.user({
        ...profile,
        username,
        ...(email ? { email } : {}),
        enabled: true,
        ...(deferred
          ? { requiredActions: ['VERIFY_EMAIL', 'UPDATE_PASSWORD'] }
          : { credentials: [{ type: 'password', value: password }] }),
      });
      if (policy.terms && actionEnabled(state, termsAction)) await recordTerms(directory, user, true);
      if (invite) await joinOnRegistration(directory, invite.invitation, user, invite.issuer, invite.ip);
      if (deferred) await onDeferred(directory, user);
      return user;
    });
  } catch (error) {
    if (!duplicate(error)) throw error;
  }
}
