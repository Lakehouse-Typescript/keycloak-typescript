import { resetPlan } from '../authentication/reset-flow.js';
import { newAuthenticator } from '../authentication/otp.js';
import { actionForm, emailActions, submitAction, type EmailStep } from './email-execution.js';
import { directoryFields, validatedUser } from '../ldap/ldap-validation.js';
import { needsProfile, profileFields } from '../account/user-profile.js';
import { enrollmentProof, withEmailEnrollment } from '../authentication/enrollment-proof.js';
import { disabledFlow } from '../oidc/response-types.js';
import type { ActionProof } from '../authentication/action-age.js';
import { consumerUrls } from '../saml/saml-request.js';
import { verifyJoined } from '../admin/invitations.js';
import { deviceEnabled } from '../oidc/device.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { allowed, browserPage, cookieOptions, escape } from '../browser/browser-page.js';
import type { Login } from '../browser/browser.js';
import {
  endOtherSessions,
  preparePassword,
  storePassword,
  type PasswordReplacement,
} from '../authentication/credentials.js';
import { userEvent } from '../observability/events.js';
import { decideTerms } from '../account/terms.js';
import { selectLocale } from '../browser/localization.js';
import { authentication, actionEnabled, termsAction } from '../browser/flows.js';
import { HttpError, digest, equal, fail, form, now, params, random, strings } from '../http.js';
import { deliver, validMailbox } from './mail.js';
import { Directory, type Client, type User } from '../model.js';
import { passwordProblem } from '../account/password-policy.js';
import { Tokens } from '../oidc/tokens.js';

type Purpose = 'verify' | 'register' | 'reset' | 'execute' | 'change';
interface FollowUp {
  actions: string[];
  expires: number;
  redirect?: string | undefined;
}
interface Change {
  followUp?: FollowUp | undefined;
  address: string;
  logout: boolean;
}
export interface AddressForm {
  userId: string;
  credential: ActionProof;
  email: string;
  abandon: boolean;
}
interface Recovery {
  policy: string;
  force: boolean;
  remove: string[];
  enrolled?: boolean;
}
interface MailAction {
  reset?: Recovery;
  step?: EmailStep;
  purpose: Purpose;
  change?: Change | undefined;
  userId: string;
  email: string;
  clientId: string;
  credentials: string;
  actions: string[];
  redirect?: string | undefined;
  login?: Login | undefined;
  resendHash?: string;
}
type Resume = (user: User, client: Client, login: Login) => Promise<unknown>;
function page(tokens: Tokens, reply: FastifyReply, title: string, body: string) {
  return browserPage(reply, 'en', escape(tokens.realm.displayName ?? tokens.realm.realm), title, body);
}
export function inboxPage(tokens: Tokens, reply: FastifyReply, reset = false, resend?: string, wait = 0) {
  const controls = resend
    ? `<form id="kc-resend-form" method="post" action="${escape(tokens.issuer)}/login-actions/email-verification"><input type="hidden" name="session_code" value="${escape(resend)}"><button type="submit" id="kc-resend">Resend email</button></form>`
    : '';
  const cooldown = wait > 0 ? '<p role="alert">Try again in ' + wait + ' seconds.</p>' : '';

  return page(
    tokens,
    reply,
    'Check your email',
    reset
      ? '<p role="status">If the account exists, you will receive an email with instructions to reset your password.</p>'
      : '<p role="status">Follow the link in your email to verify your address and continue.</p>' +
          cooldown +
          controls,
  );
}
async function stamp(dir: Directory, userId: string) {
  const rows = await dir.db('credentials').where({ user_id: userId }).orderBy('id').select('id');
  return digest(JSON.stringify(rows.map((row) => row.id)));
}
function validateClient(tokens: Tokens, client: Client | undefined, redirect?: string) {
  if (!client?.enabled) fail(400, 'Unknown or disabled client');
  if (
    redirect !== undefined &&
    !allowed(redirect, client.protocol === 'saml' ? consumerUrls(client) : client.redirectUris, tokens.issuer)
  )
    fail(400, 'Invalid redirect URI');
  return client;
}
async function validateActions(dir: Directory, actions: string[], purpose: Purpose) {
  const state = await authentication(dir.db, dir.realm.id);
  const allowed = (action: string) =>
    purpose === 'execute'
      ? emailActions.has(action)
      : purpose === 'reset'
        ? ['CONFIGURE_TOTP', 'UPDATE_PASSWORD'].includes(action)
        : purpose === 'change'
          ? action === 'UPDATE_EMAIL'
          : ['VERIFY_EMAIL', 'UPDATE_PASSWORD'].includes(action);
  if (!actions.length || actions.some((a) => !allowed(a) || !actionEnabled(state, a)))
    fail(400, 'Invalid or disabled email action');
}
export async function issueEmail(
  tokens: Tokens,
  user: User,
  client: Client,
  purpose: Purpose,
  actions: string[],
  ip: string,
  options: {
    login?: Login;
    redirect?: string | undefined;
    ttl?: number;
    change?: Change;
    recovery?: ReturnType<typeof resetPlan>;
  } = {},
) {
  const { realm, db, dir, issuer } = tokens;
  const { login, redirect, ttl = realm.actionTokenGeneratedByUserLifespan, change, recovery } = options;
  if ((purpose === 'reset') !== !!recovery) fail(400, 'Recovery flow required');
  const recipient = change?.address ?? user.email;
  if (!user.enabled || user.serviceAccountClientId || !recipient || !validMailbox(recipient))
    fail(400, 'An active user with an email address is required');
  if (!Number.isSafeInteger(ttl) || ttl < 1 || ttl > 31536000) fail(400, 'Invalid link lifespan');
  const key = random();
  const link = issuer + '/login-actions/action-token?key=' + key;
  const payload: MailAction = {
    purpose,
    userId: user.id,
    email: user.email ?? '',
    change,
    clientId: client.id,
    actions,
    login,
    redirect,
    credentials: await stamp(dir, user.id),
  };
  if (recovery) {
    const devices = await db('credentials').where({ user_id: user.id, type: 'otp' }).select('id');
    const enroll = recovery.otp && (!recovery.conditional || devices.length > 0);
    const choose = enroll && recovery.mode === 'Remove one' && devices.length > 0;
    payload.actions = recovery.settings
      .filter((a) => a.alias === 'UPDATE_PASSWORD' || enroll)
      .map((a) => a.alias);
    payload.reset = {
      policy: recovery.policy,
      force: recovery.force === 'true' || (recovery.force === 'only-federated' && !!user.federationLink),
      remove: enroll && recovery.mode === 'Remove all' ? devices.map((d) => d.id) : [],
    };
    const action = choose ? 'reset-otp' : payload.actions[0]!;
    payload.step = {
      action,
      binding: '',
      ...(action === 'CONFIGURE_TOTP' ? { otp: newAuthenticator(realm, user) } : {}),
    };
  }
  await validateActions(dir, payload.actions, purpose);
  const identity = { realm: realm.id, hash: digest(key), kind: 'email' };
  const resend = login && (purpose === 'verify' || purpose === 'register') ? random() : undefined;
  if (resend) payload.resendHash = digest(resend);
  await db('tickets').insert({
    ...identity,
    user_id: user.id,
    payload: JSON.stringify(payload),
    expires: now() + ttl,
  });
  const title =
    purpose === 'execute'
      ? 'Update your account'
      : purpose === 'register'
        ? 'Complete your registration'
        : purpose === 'reset'
          ? 'Reset your password'
          : actions.includes('UPDATE_PASSWORD')
            ? 'Update your password'
            : 'Verify your email';
  const introduction =
    title +
    ' for ' +
    (realm.displayName || realm.realm) +
    '.' +
    (purpose === 'execute'
      ? ' Requested actions include ' + actions.map((a) => emailActions.get(a)).join(', ') + '.'
      : '');
  const note =
    'This link expires in ' +
    (ttl < 60 ? ttl + ' seconds' : Math.ceil(ttl / 60) + ' minutes') +
    '. If you did not request this email, you can ignore it.';
  const event =
    purpose === 'reset'
      ? 'SEND_RESET_PASSWORD'
      : purpose === 'execute'
        ? 'SEND_EXECUTE_ACTIONS'
        : 'SEND_VERIFY_EMAIL';
  const who = { clientId: client.clientId, userId: user.id };
  try {
    await deliver(
      realm,
      recipient,
      title,
      introduction + '\n\n' + link + '\n\n' + note,
      '<p>' +
        escape(introduction) +
        '</p><p><a href="' +
        escape(link) +
        '">' +
        title +
        '</a></p><p>' +
        note +
        '</p>',
      tokens.mailDelivery,
    );
  } catch (error) {
    await db('tickets').where(identity).del();
    await userEvent(dir, ip, event + '_ERROR', { ...who, error: 'email_send_failed' });
    throw error;
  }
  await userEvent(dir, ip, event, who);
  if (resend) {
    await db('tickets').insert({
      realm: realm.id,
      hash: digest(resend),
      kind: 'email-resend',
      user_id: user.id,
      expires: now() + 300,
      payload: JSON.stringify({ action: payload, mail: identity.hash, ready: now() + 60 }),
    });
  }
  return resend;
}
export async function adminEmail(tokens: Tokens, req: FastifyRequest, user: User, operation: string) {
  const q = params(req.query);
  if (q.redirect_uri !== undefined && !q.client_id) fail(400, 'Client id missing');
  const client = validateClient(
    tokens,
    await tokens.dir.byName('client', q.client_id ?? 'account'),
    q.redirect_uri,
  );
  if (client.protocol !== 'openid-connect') fail(400, 'Unsupported email client');
  const verify = operation === 'send-verify-email';
  const actions =
    operation === 'execute-actions-email'
      ? [...new Set(strings(req.body))]
      : [verify ? 'VERIFY_EMAIL' : 'UPDATE_PASSWORD'];
  await issueEmail(tokens, user, client, verify ? 'verify' : 'execute', actions, req.ip, {
    redirect: q.redirect_uri,
    ttl: q.lifespan === undefined ? tokens.realm.actionTokenGeneratedByAdminLifespan : Number(q.lifespan),
  });
}
export async function requestReset(
  tokens: Tokens,
  reply: FastifyReply,
  login: Login,
  client: Client,
  name: string,
) {
  const { dir, db, realm } = tokens;
  if (!realm.resetPasswordAllowed) fail(403, 'Password recovery is disabled');
  const query = name.trim().toLowerCase();
  const plan = resetPlan(await authentication(db, realm.id), realm.resetCredentialsFlow);
  const row =
    (await dir.table('user').where({ name: query }).first()) ??
    (realm.loginWithEmailAllowed && query
      ? await dir.table('user').where({ email: query }).first()
      : undefined);
  const user: User | undefined = row && JSON.parse(row.data);
  if (user?.enabled && user.email && !user.serviceAccountClientId) {
    const throttle = {
      hash: digest('recovery:' + realm.id + ':' + user.id),
      realm: realm.id,
      kind: 'recovery-delay',
    };
    const marker = random();
    if (plan.cooldown) {
      await db('tickets').where(throttle).where('expires', '<=', now()).del();
      await db('tickets')
        .insert({ ...throttle, user_id: user.id, expires: now() + plan.cooldown, payload: marker })
        .onConflict('hash')
        .ignore();
    }
    if (
      !plan.cooldown ||
      (await db('tickets')
        .where({ ...throttle, payload: marker })
        .first())
    ) {
      try {
        await issueEmail(tokens, user, client, 'reset', ['UPDATE_PASSWORD'], reply.request.ip, {
          login,
          recovery: plan,
        });
      } catch (error) {
        await db('tickets')
          .where({ ...throttle, payload: marker })
          .del();
        if (!(error instanceof HttpError)) throw error;
      }
    }
  }
  return inboxPage(tokens, reply, true);
}
function confirmation(tokens: Tokens, reply: FastifyReply, payload: MailAction, key: string, error?: string) {
  const binding = random();
  reply.setCookie('KC_EMAIL_SESSION', binding, cookieOptions(tokens, 600));
  const execute = payload.purpose === 'execute';
  const change = !execute && payload.actions.includes('UPDATE_PASSWORD');
  const title = execute ? 'Continue to account updates' : change ? 'Update password' : 'Verify email';
  const fields = execute
    ? '<ul>' + payload.actions.map((a) => '<li>' + escape(emailActions.get(a)!) + '</li>').join('') + '</ul>'
    : change
      ? `<label for="password-new">New password</label><input id="password-new" name="password-new" type="password" maxlength="4096" autocomplete="new-password" required autofocus>
    <label for="password-confirm">Confirm password</label><input id="password-confirm" name="password-confirm" type="password" maxlength="4096" autocomplete="new-password" required>`
      : '';
  const action = escape(tokens.issuer + '/login-actions/action-token?key=' + key);
  return page(
    tokens,
    reply,
    title,
    `<p>${escape(payload.change?.address ?? payload.email)}</p>
    ${error ? '<p role="alert">' + escape(error) + '</p>' : ''}
    <form id="${change ? 'kc-passwd-update-form' : 'kc-verify-email-form'}" action="${action}" method="post">
    <input type="hidden" name="confirmation" value="${digest(binding + key)}">${fields}
    <button id="kc-submit" type="submit">${title}</button></form>`,
  );
}
export async function completeEmail(
  tokens: Tokens,
  req: FastifyRequest,
  reply: FastifyReply,
  resume: Resume,
) {
  const { realm, db, dir } = tokens;
  const key = params(req.query).key ?? '';
  const identity = { realm: realm.id, hash: digest(key), kind: 'email' };
  const row = await db('tickets').where(identity).where('expires', '>', now()).first();
  if (!row) fail(400, 'This email link is no longer valid');
  const payload: MailAction = JSON.parse(row.payload);
  const { purpose, actions, userId, login } = payload;
  if (purpose === 'reset' && !realm.resetPasswordAllowed) fail(400, 'Password recovery is disabled');
  if (purpose === 'register') {
    if (login?.joined) await verifyJoined(dir, login.joined, userId);
    else if (!realm.registrationAllowed) fail(400, 'Registration is disabled');
  }
  const client = validateClient(
    tokens,
    await dir.get('client', payload.clientId),
    login?.device ? undefined : (login?.redirect ?? payload.redirect),
  );
  await validateActions(dir, actions, purpose);
  const check = async (current: Directory, user: User) => {
    if (
      payload.reset &&
      resetPlan(await authentication(current.db, realm.id), realm.resetCredentialsFlow).policy !==
        payload.reset.policy
    )
      fail(400, 'Recovery settings changed. Request a new link.');
    if (
      !user.enabled ||
      (user.email ?? '') !== payload.email ||
      (payload.change && user.attributes['kc.email.pending']?.[0] !== payload.change.address) ||
      user.serviceAccountClientId ||
      (await stamp(current, userId)) !== payload.credentials
    )
      fail(400, 'Account details changed. Request a new link.');
  };
  const user = await dir.get('user', userId);
  await check(dir, user);
  if (req.method === 'GET') {
    if (payload.reset && payload.step && !payload.step.binding) {
      const binding = random();
      const initial = await actionForm(
        tokens,
        reply,
        user,
        payload.step.action,
        '',
        payload.step,
        undefined,
        digest(binding + key),
      );
      reply.setCookie('KC_EMAIL_SESSION', binding, cookieOptions(tokens, 600));
      return initial.render(escape(tokens.issuer + '/login-actions/action-token?key=' + key));
    }
    if (payload.step) fail(400, 'Submit the current account form');
    return confirmation(tokens, reply, payload, key);
  }
  const binding = req.cookies.KC_EMAIL_SESSION;
  if (
    !binding ||
    !(payload.step?.binding
      ? equal(payload.step.binding, digest(binding))
      : equal(form(req).confirmation ?? '', digest(binding + key)))
  )
    fail(400, 'Confirm the email link in the same browser');
  if (purpose === 'execute' || payload.reset || payload.change?.followUp) {
    const render = await db.transaction(async (tx) => {
      const current = new Directory(tx, realm, dir.logoutBatch);
      const locked = await current.table('user').where({ id: userId }).forUpdate().first();
      if (!locked) fail(400, 'Account unavailable');
      const account: User = JSON.parse(locked.data);
      await check(current, account);
      if (!(await tx('tickets').where(identity).where('expires', '>', now()).del()))
        fail(400, 'This link has expired');
      const context = new Tokens(current, tokens.issuer, tokens.mailDelivery);
      const app = validateClient(
        context,
        await current.get('client', payload.clientId),
        login?.device ? undefined : (login?.redirect ?? payload.redirect),
      );
      return advance(context, req, reply, account, app, payload, Number(row.expires), resume);
    });
    return render();
  }
  const data = form(req);
  const password = data['password-new'];
  let replacement: PasswordReplacement | undefined;
  if (actions.includes('UPDATE_PASSWORD')) {
    if (
      !password?.trim() ||
      password !== data['password-confirm'] ||
      password.length > 4096 ||
      password.includes('\0')
    )
      return confirmation(tokens, reply, payload, key, 'Enter the same password in both fields.');
    const next = await preparePassword(db, user, password, realm.passwordPolicy);
    if (typeof next === 'string') return confirmation(tokens, reply, payload, key, next);
    replacement = next;
  }
  const updated = await db.transaction(async (tx) => {
    const current = new Directory(tx, realm, tokens.dir.logoutBatch);
    const locked = await current.table('user').where({ id: userId }).forUpdate().first();
    if (!locked) fail(400, 'Account unavailable');
    const account: User = JSON.parse(locked.data);
    await check(current, account);
    if (!(await tx('tickets').where(identity).where('expires', '>', now()).del()))
      fail(400, 'This link has expired');
    if (payload.resendHash)
      await tx('tickets').where({ hash: payload.resendHash, realm: realm.id, kind: 'email-resend' }).del();
    const who = { userId, clientId: client.clientId };
    if (replacement && password) {
      if (await passwordProblem(tx, password, account, realm.passwordPolicy))
        fail(400, 'Account details changed');
      await storePassword(tx, userId, replacement);
      await current.logout(userId);
      await tx('login_failures').where({ user_id: userId }).del();
      await userEvent(current, req.ip, purpose === 'reset' ? 'RESET_PASSWORD' : 'UPDATE_PASSWORD', who);
    }
    if (payload.change) {
      await applyAddress(current, account, payload.change, req.ip, client.clientId);
      account.emailVerified = true;
    }
    if (!account.emailVerified) await userEvent(current, req.ip, 'VERIFY_EMAIL', who);
    account.emailVerified = true;
    account.requiredActions = account.requiredActions.filter(
      (a) => a !== 'VERIFY_EMAIL' && !(replacement && a === 'UPDATE_PASSWORD'),
    );
    await current.update('user', account, account.username);
    return account;
  });
  reply.clearCookie('KC_EMAIL_SESSION', cookieOptions(tokens, 0));
  if (login && req.cookies.AUTH_SESSION_ID && equal(login.binding, digest(req.cookies.AUTH_SESSION_ID))) {
    if (login.device ? !deviceEnabled(client) : client.bearerOnly || disabledFlow(client, login))
      fail(400, 'Login is unavailable');
    if (replacement) {
      login.passwordDone = true;
      login.used = ['password'];
      delete login.proof;
    }
    if (login.action === 'VERIFY_EMAIL') login.emailDone = true;
    return resume(updated, client, login);
  }
  return page(
    tokens,
    reply,
    payload.change ? 'Email updated' : replacement ? 'Password updated' : 'Email verified',
    '<p>Your account has been updated. You can sign in now.</p>' +
      (payload.redirect
        ? '<p><a id="backToApplication" href="' + escape(payload.redirect) + '">Back to application</a></p>'
        : ''),
  );
}

function editableAddress(dir: Directory, user: User) {
  const directory = directoryFields(user);
  return (
    profileFields(dir.realm, 'user').some((f) => f.name === 'email' && !f.readOnly) &&
    !(directory?.readOnly && directory.mapped.has('email'))
  );
}

// The current ticket is consumed under the account lock. Persist its successor
// in the same transaction and send the form only after the commit succeeds.
async function advance(
  tokens: Tokens,
  req: FastifyRequest,
  reply: FastifyReply,
  account: User,
  client: Client,
  payload: MailAction,
  expires: number,
  resume: Resume,
) {
  const { dir, db, realm } = tokens;
  let user = await validatedUser(dir, account);
  if (!user?.enabled || user.email !== payload.email)
    fail(400, 'Account details changed. Request a new link.');
  const who = { userId: user.id, clientId: client.clientId };
  const { step, change, redirect } = payload;
  const pending = new Set(change?.followUp?.actions ?? payload.actions);
  const state = await authentication(db, realm.id);
  for (const action of pending)
    if (!emailActions.has(action) || !actionEnabled(state, action))
      fail(400, 'Invalid or disabled email action');
  let error: string | undefined;
  if (change) {
    if (!editableAddress(dir, user) || !actionEnabled(state, 'UPDATE_EMAIL')) fail(400, 'Email is read only');
    await applyAddress(dir, user, change, req.ip, client.clientId);
    user.emailVerified = true;
    user.requiredActions = user.requiredActions.filter((a) => a !== 'VERIFY_EMAIL');
    await dir.update('user', user, user.username);
  } else if (payload.reset && step?.action === 'reset-otp') {
    const id = form(req).selectedCredentialId;
    if (!id) error = 'Choose a registered authenticator.';
    else if (!(await db('credentials').where({ id, user_id: user.id, type: 'otp' }).first('id')))
      fail(400, 'Choose a registered authenticator');
    else payload.reset.remove = [id];
  } else if (!step) {
    if (pending.delete('VERIFY_EMAIL')) {
      if (!user.emailVerified) await userEvent(dir, req.ip, 'VERIFY_EMAIL', who);
      user.emailVerified = true;
      user.requiredActions = user.requiredActions.filter((a) => a !== 'VERIFY_EMAIL');
      await dir.update('user', user, user.username);
    }
  } else {
    if (!pending.has(step.action)) fail(400, 'Invalid account action');
    if (step.action === termsAction) {
      const accepted = await decideTerms(
        dir,
        user,
        form(req),
        step.termsLocale ?? selectLocale(realm),
        step.termsVersion,
        req.ip,
        client.clientId,
      );
      if (!accepted)
        return () => {
          reply.clearCookie('KC_EMAIL_SESSION', cookieOptions(tokens, 0));
          return page(
            tokens,
            reply.code(400),
            'Terms declined',
            '<p>The requested account update has stopped.</p>',
          );
        };
    } else if (step.action === 'UPDATE_EMAIL') {
      if (!editableAddress(dir, user)) fail(400, 'Email is read only');
      const data = form(req);
      if ('cancel-aia' in data) fail(400, 'Complete the email update');
      const result = await withEmailEnrollment(account.id, step.action, (credential) =>
        updateAddress(
          tokens,
          client,
          { userId: account.id, credential, email: payload.email, abandon: false },
          data,
          req.ip,
          { actions: [...pending].filter((a) => a !== step.action), expires, redirect },
        ),
      );
      if (result.waiting)
        return () => {
          reply.clearCookie('KC_EMAIL_SESSION', cookieOptions(tokens, 0));
          return inboxPage(tokens, reply);
        };
      if (result.user) user = result.user;
      else error = result.error ?? 'Enter an available email address.';
    } else {
      const result = await submitAction(tokens, req, client, user, step, payload.reset);
      if (typeof result === 'string') error = result;
      else user = result;
      if ((step.attempts ?? 0) >= 3) return () => fail(400, 'Request a new email to restart setup');
    }
    if (!error) {
      if (payload.reset && step.action === 'CONFIGURE_TOTP') payload.reset.enrolled = true;
      pending.delete(step.action);
      if (step.action === 'UPDATE_PROFILE' || step.action === 'VERIFY_PROFILE') {
        pending.delete('UPDATE_PROFILE');
        pending.delete('VERIFY_PROFILE');
      }
    }
  }
  if (!error) {
    const skip = new Set<string>();
    if (pending.has('VERIFY_PROFILE') && !needsProfile(realm, user, '')) skip.add('VERIFY_PROFILE');
    if (pending.has('UPDATE_EMAIL') && !editableAddress(dir, user)) skip.add('UPDATE_EMAIL');
    for (const action of skip) pending.delete(action);
    if (user.requiredActions.some((a) => skip.has(a))) {
      user.requiredActions = user.requiredActions.filter((a) => !skip.has(a));
      await dir.update('user', user, user.username);
    }
  }
  const action = error
    ? step?.action
    : state.actions.filter((a) => pending.has(a.alias)).sort((a, b) => a.priority - b.priority)[0]?.alias;
  if (!action) {
    if (pending.size) fail(400, 'Required action unavailable');
    if (payload.reset) {
      if (!user.emailVerified) await userEvent(dir, req.ip, 'VERIFY_EMAIL', who);
      user.emailVerified = true;
      user.requiredActions = user.requiredActions.filter((a) => a !== 'VERIFY_EMAIL');
      await dir.update('user', user, user.username);
      const { login, reset } = payload;
      return () => {
        reply.clearCookie('KC_EMAIL_SESSION', cookieOptions(tokens, 0));
        if (
          !reset.force &&
          login &&
          !login.reauthUser &&
          req.cookies.AUTH_SESSION_ID &&
          equal(login.binding, digest(req.cookies.AUTH_SESSION_ID))
        ) {
          if (client.bearerOnly || disabledFlow(client, login)) fail(400, 'Login is unavailable');
          login.passwordDone = true;
          login.used = ['password'];
          if (reset.enrolled) {
            login.enrolled = true;
            login.used.push('otp');
          }
          delete login.proof;
          return resume(user, client, login);
        }
        return page(
          tokens,
          reply,
          'Password updated',
          '<p id="kc-info-message">Your account has been updated. You can sign in now.</p>',
        );
      };
    }
    await userEvent(dir, req.ip, 'EXECUTE_ACTIONS', who);
    return () => {
      reply.clearCookie('KC_EMAIL_SESSION', cookieOptions(tokens, 0));
      return page(
        tokens,
        reply,
        'Account updated',
        '<p>Your account has been updated. You can sign in now.</p>' +
          (redirect
            ? '<p><a id="backToApplication" href="' + escape(redirect) + '">Back to application</a></p>'
            : ''),
      );
    };
  }
  const key = random(),
    binding = random();
  const next = await actionForm(
    tokens,
    reply,
    user,
    action,
    digest(binding),
    error ? step : undefined,
    error,
  );
  const following: MailAction = {
    purpose: payload.reset ? 'reset' : 'execute',
    ...(payload.reset ? { reset: payload.reset, login: payload.login } : {}),
    clientId: client.id,
    userId: user.id,
    email: user.email!,
    redirect,
    actions: [...pending],
    step: next.step,
    credentials: await stamp(dir, user.id),
  };
  const until = Math.min(expires, now() + 600);
  if (until <= now()) fail(400, 'This link has expired');
  await db('tickets').insert({
    realm: realm.id,
    kind: 'email',
    user_id: user.id,
    hash: digest(key),
    payload: JSON.stringify(following),
    expires: until,
  });
  return () => {
    reply.setCookie('KC_EMAIL_SESSION', binding, cookieOptions(tokens, until - now()));
    return next.render(escape(tokens.issuer + '/login-actions/action-token?key=' + key));
  };
}

async function applyAddress(
  dir: Directory,
  user: User,
  change: Change,
  ip: string,
  clientId: string,
  proof?: ActionProof,
) {
  const { address, logout } = change;
  if (user.email !== address) user.emailVerified = false;
  user.email = address;
  if (dir.realm.registrationEmailAsUsername) user.username = address;
  delete user.attributes['kc.email.pending'];
  user.requiredActions = user.requiredActions.filter((a) => a !== 'UPDATE_EMAIL');
  if (logout) await endOtherSessions(dir.db, dir, user.id, proof);
  await userEvent(dir, ip, 'UPDATE_EMAIL', { clientId, userId: user.id });
}

export async function updateAddress(
  tokens: Tokens,
  client: Client,
  step: AddressForm,
  data: Record<string, string>,
  ip: string,
  followUp?: FollowUp,
) {
  const { db, realm } = tokens;
  return db.transaction(async (tx) => {
    const dir = new Directory(tx, realm, tokens.dir.logoutBatch);
    const row = await dir.table('user').where({ id: step.userId }).forUpdate().first();
    const setting = (await authentication(tx, realm.id)).actions.find((a) => a.alias === 'UPDATE_EMAIL');
    if (
      !row ||
      !setting?.enabled ||
      !(await enrollmentProof(tx, step.userId, step.credential, undefined, 'UPDATE_EMAIL'))
    )
      fail(400, 'Sign in again to change your email');
    const user: User = JSON.parse(row.data);
    if (!user.enabled) fail(400, 'Account unavailable');
    if (data['cancel-aia'] && step.abandon) return { user, cancelled: true };
    const address = data.email?.trim().toLowerCase();
    if (
      !address ||
      address.length > 254 ||
      !validMailbox(address) ||
      !address.includes('.') ||
      (await dir
        .table('user')
        .whereNot({ id: user.id })
        .where((q) => q.where({ email: address }).orWhere({ name: address }))
        .first())
    )
      return { error: 'Enter an available email address.' };
    const change = { address, logout: data['logout-sessions'] === 'on', followUp };
    if (
      (realm.verifyEmail || setting.config.verifyEmail === 'true') &&
      !(address === user.email && user.emailVerified)
    ) {
      user.attributes['kc.email.pending'] = [address];
      await dir.update('user', user, user.username);
      await issueEmail(
        new Tokens(dir, tokens.issuer, tokens.mailDelivery),
        user,
        client,
        'change',
        ['UPDATE_EMAIL'],
        ip,
        {
          redirect: followUp?.redirect,
          ttl: followUp
            ? Math.min(realm.actionTokenGeneratedByUserLifespan, followUp.expires - now())
            : realm.actionTokenGeneratedByUserLifespan,
          change,
        },
      );
      return { waiting: true };
    }
    await applyAddress(dir, user, change, ip, client.clientId, step.credential);
    await dir.update('user', user, user.username);
    return { user, cancelled: false };
  });
}

export async function resendVerification(tokens: Tokens, req: FastifyRequest, reply: FastifyReply) {
  const { realm, db } = tokens;
  const code = form(req).session_code ?? '';
  const identity = { realm: realm.id, kind: 'email-resend', hash: digest(code) };
  const result = await db.transaction(async (tx) => {
    const row = await tx('tickets').where(identity).where('expires', '>', now()).first();
    if (!row) fail(400, 'Start a new verification request');
    const { action, mail, ready }: { action: MailAction; mail: string; ready: number } = JSON.parse(
      row.payload,
    );
    const { login, purpose } = action;
    if (!login || !req.cookies.AUTH_SESSION_ID || !equal(login.binding, digest(req.cookies.AUTH_SESSION_ID)))
      fail(400, 'Invalid browser session');
    if (purpose === 'register' && !login.joined && !realm.registrationAllowed)
      fail(400, 'Registration is disabled');
    if (ready > now()) return { code, wait: ready - now() };
    const dir = new Directory(tx, realm);
    if (login.joined) await verifyJoined(dir, login.joined, action.userId);
    const rowUser = await dir.table('user').where({ id: action.userId }).forUpdate().first();
    if (!rowUser) fail(400, 'Account unavailable');
    const user: User = JSON.parse(rowUser.data);
    if (user.email !== action.email || (await stamp(dir, user.id)) !== action.credentials)
      fail(400, 'Account details changed');
    const client = validateClient(
      tokens,
      await dir.get('client', action.clientId),
      login.device ? undefined : login.redirect,
    );
    await tx('tickets').where({ realm: realm.id, kind: 'email', hash: mail }).del();
    if (!(await tx('tickets').where(identity).where('expires', '>', now()).del()))
      fail(400, 'Start a new verification request');
    const next = await issueEmail(
      new Tokens(dir, tokens.issuer, tokens.mailDelivery),
      user,
      client,
      purpose,
      action.actions,
      req.ip,
      { login },
    );
    return { code: next, wait: 0 };
  });
  return inboxPage(tokens, reply, false, result.code, result.wait);
}
