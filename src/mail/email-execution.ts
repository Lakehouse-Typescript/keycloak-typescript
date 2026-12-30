import type { FastifyReply, FastifyRequest } from 'fastify';
import { browserPage, escape } from '../browser/browser-page.js';
import { preparePassword, storePassword } from '../authentication/credentials.js';
import { duplicate } from '../database.js';
import { withEmailEnrollment } from '../authentication/enrollment-proof.js';
import { userEvent } from '../observability/events.js';
import { termsPage } from '../account/terms.js';
import { availableActions, termsAction } from '../browser/flows.js';
import { fail, form } from '../http.js';
import { selectLocale, translations } from '../browser/localization.js';
import { Directory, type Client, type User } from '../model.js';
import { enrollOtp, newAuthenticator, setupFields, otpDevices } from '../authentication/otp.js';
import { profileForm, profileMessage, profileSubmission, submittedProfile } from '../account/profile-form.js';
import { generateCodes, saveCodes, type CodeSetup } from '../authentication/recovery-codes.js';
import { recoveryAction, recoveryType } from '../authentication/recovery-config.js';
import { recoveryPage } from '../authentication/recovery-page.js';
import type { Tokens } from '../oidc/tokens.js';
import { ProfileError } from '../account/user-profile.js';
import { keyControls } from '../authentication/webauthn-browser.js';
import { registrationAction } from '../authentication/webauthn-policy.js';
import { registerKey, type Ceremony } from '../authentication/webauthn.js';

const supported = new Set([
  termsAction,
  'VERIFY_EMAIL',
  'UPDATE_EMAIL',
  'UPDATE_PASSWORD',
  'UPDATE_PROFILE',
  'VERIFY_PROFILE',
  'CONFIGURE_TOTP',
  recoveryAction,
]);
export const emailActions = new Map<string, string>(
  availableActions
    .filter(([id]) => supported.has(id) || registrationAction(id))
    .map(([id, name]) => [id, name]),
);
export interface EmailStep {
  action: string;
  binding: string;
  termsVersion?: string;
  termsLocale?: string;
  otp?: string;
  attempts?: number;
  setup?: CodeSetup;
  ceremony?: Ceremony;
}

export async function actionForm(
  tokens: Tokens,
  reply: FastifyReply,
  user: User,
  action: string,
  binding: string,
  previous?: EmailStep,
  error?: string,
  confirmation?: string,
) {
  const { realm, db } = tokens;
  const locale = selectLocale(
    realm,
    user.attributes.locale?.[0],
    reply.request.headers['accept-language'],
    reply.request.cookies.KEYCLOAK_LOCALE,
  );
  const messages = await translations(db, realm, locale, true);
  const label = (key: string, fallback: string) => escape(messages[key] ?? fallback);
  const name = escape(realm.displayName ?? realm.realm);
  const step: EmailStep = { action, binding };
  let id = 'kc-form-login',
    title = escape(emailActions.get(action) ?? 'Reset authenticator'),
    fields: string;
  const submit = '<button id="kc-submit" type="submit">' + label('doSubmit', 'Submit') + '</button>';
  const logout =
    '<label><input type="checkbox" style="width:auto" name="logout-sessions" checked> Sign out of other sessions</label>';
  if (action === termsAction) {
    const terms = termsPage(messages, locale);
    step.termsLocale = locale;
    step.termsVersion = terms.version;
    id = 'kc-terms-form';
    title = terms.title;
    fields = terms.fields;
  } else if (action === 'UPDATE_PROFILE' || action === 'VERIFY_PROFILE') {
    id = 'kc-update-profile-form';
    title = label('updateProfileTitle', 'Update account information');
    fields = profileForm(realm, '', label, user, undefined, true) + submit;
  } else if (action === 'UPDATE_PASSWORD') {
    id = 'kc-passwd-update-form';
    fields =
      '<label for="password-new">' +
      label('passwordNew', 'New password') +
      '</label><input id="password-new" name="password-new" type="password" maxlength="4096" autocomplete="new-password" required autofocus>' +
      '<label for="password-confirm">' +
      label('passwordConfirm', 'Confirm password') +
      '</label><input id="password-confirm" name="password-confirm" type="password" maxlength="4096" autocomplete="new-password" required>' +
      submit;
  } else if (action === 'UPDATE_EMAIL') {
    id = 'kc-update-email-form';
    fields =
      '<label for="email">' +
      label('email', 'Email') +
      '</label><input id="email" name="email" type="email" autocomplete="email" required autofocus value="' +
      escape(user.email ?? '') +
      '">' +
      logout +
      submit;
  } else if (action === 'reset-otp') {
    id = 'kc-otp-reset-form';
    title = 'Reset authenticator';
    fields =
      (await otpDevices(db, user.id, undefined, true)) +
      '<button id="kc-otp-reset-form-submit" type="submit">Continue</button>';
  } else if (action === 'CONFIGURE_TOTP') {
    step.otp = previous?.otp ?? newAuthenticator(realm, user);
    step.attempts = previous?.attempts ?? 0;
    fields =
      (await setupFields(step.otp)) +
      '<label for="otp">One-time code</label><input id="otp" name="otp" required inputmode="numeric" autocomplete="one-time-code" autofocus>' +
      logout +
      '<button id="saveTOTPBtn" type="submit">Save authenticator</button>';
  } else if (action === recoveryAction) {
    const { setup, codes } = await generateCodes(db, { userId: user.id, credential: '' }, false);
    step.setup = setup;
    return { step, render: (url: string) => recoveryPage(reply, locale, name, url, setup, codes, label) };
  } else if (registrationAction(action)) {
    const controls = await keyControls(tokens, reply, { userId: user.id, credential: '', action });
    step.ceremony = controls.ceremony;
    fields = controls.html;
  } else fail(400, 'Unsupported email action');
  return {
    step,
    render: (url: string) =>
      browserPage(
        reply,
        locale,
        name,
        title,
        (error ? '<p role="alert">' + escape(error) + '</p>' : '') +
          '<form id="' +
          id +
          '" action="' +
          url +
          '" method="post">' +
          (confirmation
            ? '<input type="hidden" name="confirmation" value="' + escape(confirmation) + '">'
            : '') +
          fields +
          '</form>',
      ),
  };
}

export async function submitAction(
  tokens: Tokens,
  req: FastifyRequest,
  client: Client,
  user: User,
  step: EmailStep,
  reset?: { remove: string[] },
): Promise<User | string> {
  const { db, realm, dir } = tokens;
  const { action } = step;
  const who = { userId: user.id, clientId: client.clientId };
  if (action === 'UPDATE_PROFILE' || action === 'VERIFY_PROFILE') {
    const { data, attributes } = profileSubmission(req, realm, '', true);
    if ('cancel-aia' in data || (data.email !== undefined && data.email !== user.email))
      fail(400, 'Complete the requested profile action');
    try {
      const changes = submittedProfile(realm, '', { ...data, email: user.email! }, attributes, user);
      // A failed uniqueness check must roll back to a savepoint before retrying on PostgreSQL.
      const updated = await db.transaction(async (tx) => {
        return new Directory(tx, realm, dir.logoutBatch).user(
          {
            ...changes,
            requiredActions: user.requiredActions.filter(
              (a) => a !== 'UPDATE_PROFILE' && a !== 'VERIFY_PROFILE',
            ),
          },
          user,
        );
      });
      await userEvent(dir, req.ip, action, who);
      return updated;
    } catch (e) {
      if (!(e instanceof ProfileError) && !duplicate(e)) throw e;
      await userEvent(dir, req.ip, action + '_ERROR', { ...who, error: 'invalid_user_profile' });
      return e instanceof ProfileError ? profileMessage(e) : 'Account details unavailable.';
    }
  }
  const data = form(req);
  if ('cancel-aia' in data) fail(400, 'Complete the requested account action');
  if (action === 'UPDATE_PASSWORD') {
    const password = data['password-new'];
    if (
      !password?.trim() ||
      password !== data['password-confirm'] ||
      password.length > 4096 ||
      password.includes('\0')
    )
      return 'Enter the same password in both fields.';
    const replacement = await preparePassword(db, user, password, realm.passwordPolicy);
    if (typeof replacement === 'string') return replacement;
    await storePassword(db, user.id, replacement);
    await dir.logout(user.id);
    await db('login_failures').where({ user_id: user.id }).del();
    user.requiredActions = user.requiredActions.filter((a) => a !== action);
    await dir.update('user', user, user.username);
    await userEvent(dir, req.ip, reset ? 'RESET_PASSWORD' : 'UPDATE_PASSWORD', who);
    return user;
  }
  return withEmailEnrollment(user.id, action, async (credential) => {
    let account: User, kind: string;
    if (action === 'CONFIGURE_TOTP' && step.otp) {
      const result = await enrollOtp(dir, user, {
        credential,
        uri: step.otp,
        replace: reset?.remove,
        code: data.otp ?? data.totp ?? '',
        label: data.userLabel ?? '',
        logout: data['logout-sessions'] === 'on',
        identityLink: undefined,
      });
      if (typeof result === 'string') return result;
      if (!result) {
        step.attempts = (step.attempts ?? 0) + 1;
        return 'Enter a valid code from your authenticator app.';
      }
      account = result;
      kind = 'otp';
      if (reset?.remove.length)
        await userEvent(dir, req.ip, 'REMOVE_CREDENTIAL', { ...who, details: { credential_type: 'otp' } });
      await userEvent(dir, req.ip, 'UPDATE_TOTP', who);
    } else if (action === recoveryAction && step.setup) {
      account = (await saveCodes(dir, { ...step.setup, credential }, data)).user;
      kind = recoveryType;
    } else if (registrationAction(action) && step.ceremony) {
      account = await registerKey(
        tokens,
        step.ceremony,
        { action, userId: user.id, credential },
        data.keyResponse,
        data.userLabel,
      );
      kind = step.ceremony.kind;
    } else fail(400, 'Invalid account action');
    await userEvent(dir, req.ip, 'UPDATE_CREDENTIAL', { ...who, details: { credential_type: kind } });
    return account;
  });
}
