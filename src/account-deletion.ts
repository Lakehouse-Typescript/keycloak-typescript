import { localeCookie } from './login-locale.js';
import type { FastifyReply } from 'fastify';
import { browserPage, cookieOptions, escape } from './browser-page.js';
import { clearLoginCookies } from './browser-session.js';
import { factorProof } from './credentials.js';
import { userEvent } from './events.js';
import { actionEnabled, authentication, deleteAccountAction } from './flows.js';
import { fail } from './http.js';
import { translations } from './localization.js';
import { Directory, type Client, type User } from './model.js';
import type { Tokens } from './tokens.js';

export interface Deletion {
  userId: string;
  username: string;
  credential: string;
  optional: boolean;
  directoryId: string | null;
}

export async function accountDeletionRole(dir: Directory, userId: string, consoleView = false) {
  const account = await dir.byName('client', 'account');
  if (!account) return false;
  return (await dir.roles(userId)).some(
    (role) =>
      role.containerId === account.id &&
      role.clientRole &&
      (role.name === 'delete-account' || (consoleView && role.name === 'manage-account')),
  );
}

export function deletionForm(
  reply: FastifyReply,
  locale: string,
  realmName: string,
  step: Deletion,
  action: string,
  label: (key: string, fallback: string) => string,
  menu: string,
) {
  const cancel = step.optional
    ? '<button id="kc-cancel" type="submit" name="cancel-aia" value="true">' +
      label('doCancel', 'Cancel') +
      '</button>'
    : '';
  return browserPage(
    reply,
    locale,
    realmName,
    label('deleteAccountConfirm', 'Delete account confirmation'),
    menu +
      '<form id="kc-deleteaccount-form" method="post" action="' +
      action +
      '">' +
      '<p class="delete-warning" role="alert">' +
      label('irreversibleAction', 'This action is irreversible') +
      '</p>' +
      '<p><strong>' +
      escape(step.username) +
      '</strong></p><p>' +
      label('deletingImplies', 'Deleting this account will') +
      '</p><ul>' +
      '<li>' +
      label('loggingOutImmediately', 'Sign you out immediately') +
      '</li>' +
      '<li>' +
      label('errasingData', 'Erase your account data') +
      '</li></ul>' +
      (step.directoryId
        ? '<p id="kc-directory-notice">' +
          label(
            'deleteAccountDirectoryNotice',
            'Your directory entry will remain. Signing in again can create a new local account.',
          ) +
          '</p>'
        : '') +
      '<p class="delete-account-text">' +
      label('finalDeletionConfirmation', 'Once you delete this account, you cannot restore it.') +
      '</p>' +
      '<button id="kc-submit" type="submit" name="confirm" value="true">' +
      label('doConfirmDelete', 'Confirm deletion') +
      '</button>' +
      cancel +
      '</form>',
  );
}

export async function deletionResult(tokens: Tokens, reply: FastifyReply, locale: string, deleted: boolean) {
  reply.clearCookie('AUTH_SESSION_ID', cookieOptions(tokens, 0));
  const messages = await translations(tokens.db, tokens.realm, locale, true);
  if (deleted) {
    clearLoginCookies(reply, tokens);
    reply.clearCookie('KC_EMAIL_SESSION', cookieOptions(tokens, 0));
    localeCookie(tokens, reply);
  }
  const title = deleted
    ? (messages.userDeletedSuccessfully ?? 'User deleted successfully')
    : (messages.accessDenied ?? 'Access denied');
  const message = deleted
    ? ''
    : '<p id="kc-error-message" role="alert">' +
      escape(
        messages.deletingAccountForbidden ??
          'You do not have enough permissions to delete your own account. Contact your administrator.',
      ) +
      '</p>';
  return browserPage(
    reply.code(deleted ? 200 : 403),
    locale,
    escape(tokens.realm.displayName ?? tokens.realm.realm),
    escape(title),
    message,
  );
}

// A ticket records who authenticated. Recheck the live identity and permission
// under the same lock that protects session revocation and account removal.
export async function confirmDeletion(
  tokens: Tokens,
  client: Client,
  step: Deletion,
  identityLink: string | undefined,
  data: Record<string, string>,
  ip: string,
) {
  const cancel = 'cancel-aia' in data;
  if (cancel ? !step.optional || 'confirm' in data : data.confirm !== 'true')
    fail(400, 'Choose whether to delete your account.');
  const { dir, realm } = tokens;
  return tokens.db.transaction(async (tx) => {
    const current = new Directory(tx, realm, dir.logoutBatch, dir.sectorOrigins, dir.updater, dir.ldap);
    const table = () => current.table('user').where({ id: step.userId });
    if (tx.client.config.client === 'better-sqlite3') await table().update({ name: tx.ref('name') });
    const row = await table().forUpdate().first('data');
    if (!row) fail(400, 'Account unavailable');
    const user: User = JSON.parse(row.data);
    const assigned = user.requiredActions.includes(deleteAccountAction);
    if (
      !user.enabled ||
      user.serviceAccountClientId ||
      user.username !== step.username ||
      (user.federationLink ?? null) !== step.directoryId ||
      assigned === step.optional ||
      !actionEnabled(await authentication(tx, realm.id, true), deleteAccountAction) ||
      !(await factorProof(tx, user.id, step.credential, identityLink, true))
    )
      fail(400, 'Sign in again to continue.');
    if (cancel) return { status: 'cancelled', user } as const;
    const who = { userId: user.id, clientId: client.clientId };
    if (!(await accountDeletionRole(current, user.id))) {
      await userEvent(current, ip, 'DELETE_ACCOUNT_ERROR', {
        ...who,
        error: 'user_delete_error',
        details: { reason: 'Missing delete-account role' },
      });
      return { status: 'forbidden' } as const;
    }
    await current.logout(user.id, true);
    await current.deleteUsers([user.id]);
    await userEvent(current, ip, 'DELETE_ACCOUNT', { ...who, details: { username: user.username } });
    return { status: 'deleted' } as const;
  });
}
