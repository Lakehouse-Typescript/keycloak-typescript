import sanitizeHtml from 'sanitize-html';
import { escape } from '../browser/browser-page.js';
import { userEvent } from '../observability/events.js';
import { termsAction } from '../browser/flows.js';
import { digest, fail, now } from '../http.js';
import { translations } from '../browser/localization.js';
import type { Directory, User } from '../model.js';

export function termsPage(messages: Record<string, string>, locale: string, registration = false) {
  const label = (key: string, fallback: string) => escape(messages[key] ?? fallback);
  const title = label('termsTitle', 'Terms and Conditions');
  const text = sanitizeHtml(messages.termsText ?? '<p>Terms and conditions to be defined</p>', {
    allowedTags: [
      'p',
      'br',
      'em',
      'strong',
      'b',
      'i',
      'u',
      'ol',
      'ul',
      'li',
      'h2',
      'h3',
      'h4',
      'blockquote',
      'a',
      'code',
      'pre',
    ],
    allowedAttributes: { a: ['href', 'title'] },
    allowedSchemes: ['http', 'https', 'mailto'],
    allowProtocolRelative: false,
  });
  const fields = registration
    ? '<h2>' +
      title +
      '</h2><div id="kc-registration-terms-text">' +
      text +
      '</div>' +
      '<input type="checkbox" id="termsAccepted" name="termsAccepted" required><label for="termsAccepted">' +
      label('acceptTerms', 'I agree to the terms and conditions') +
      '</label>'
    : '<div id="kc-terms-text">' +
      text +
      '</div>' +
      '<button type="submit" id="kc-accept" name="accept" value="true">' +
      label('doAccept', 'Accept') +
      '</button>' +
      '<button type="submit" id="kc-decline" name="cancel" value="true">' +
      label('doDecline', 'Decline') +
      '</button>';
  return { title, fields, version: digest(JSON.stringify([locale, title, fields])) };
}

export async function checkTerms(
  dir: Directory,
  locale: string,
  version: string | undefined,
  registration = false,
) {
  const messages = await translations(dir.db, dir.realm, locale, true);
  if (termsPage(messages, locale, registration).version !== version)
    fail(400, 'The terms have changed. Start again to review them.');
  return messages;
}

// The caller holds the user row lock or just inserted this user.
export async function recordTerms(dir: Directory, user: User, accepted: boolean) {
  // Older Keycloak installations used the uppercase action ID as the attribute name.
  delete user.attributes[termsAction];
  if (accepted) {
    user.attributes.terms_and_conditions = [String(now())];
    user.requiredActions = user.requiredActions.filter((a) => a !== termsAction);
  } else delete user.attributes.terms_and_conditions;
  await dir.update('user', user, user.username);
}

export async function decideTerms(
  dir: Directory,
  user: User,
  data: Record<string, string>,
  locale: string,
  version: string | undefined,
  ip: string,
  clientId: string,
) {
  await checkTerms(dir, locale, version);
  const accepted = 'accept' in data;
  const declined = 'cancel' in data;
  if (accepted === declined) fail(400, 'Choose whether to accept the terms.');
  await recordTerms(dir, user, accepted);
  await userEvent(dir, ip, accepted ? 'CUSTOM_REQUIRED_ACTION' : 'CUSTOM_REQUIRED_ACTION_ERROR', {
    userId: user.id,
    clientId,
    details: { custom_required_action: termsAction },
    ...(!accepted ? { error: 'rejected_by_user' } : {}),
  });
  return accepted;
}
