import type { FastifyReply } from 'fastify';
import { cookieOptions, escape } from './browser-page.js';
import type { Login } from './browser.js';
import { userEvent } from '../observability/events.js';
import { actionEnabled, authentication, localeAction, type Authentication } from './flows.js';
import { fail, random } from '../http.js';
import { directoryFields } from '../ldap/ldap-validation.js';
import { selectLocale, supportedLocale } from './localization.js';
import { Directory, type Realm, type User } from '../model.js';
import type { Tokens } from '../oidc/tokens.js';

export function validChoice(realm: Realm, value?: string): value is string {
  return !!value && realm.internationalizationEnabled && realm.supportedLocales.includes(value);
}
export function localeCookie(tokens: Tokens, reply: FastifyReply, value?: string) {
  const options = cookieOptions(tokens);
  const hostname = new URL(tokens.issuer).hostname;
  if (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]') options.secure = true;
  const attrs = { ...options, sameSite: options.secure ? ('none' as const) : ('lax' as const) };
  if (value) reply.setCookie('KEYCLOAK_LOCALE', value, attrs);
  else if (reply.request.cookies.KEYCLOAK_LOCALE) reply.clearCookie('KEYCLOAK_LOCALE', attrs);
}

export function loginLocale(tokens: Tokens, reply: FastifyReply, hints?: string) {
  const request = reply.request;
  return selectLocale(
    tokens.realm,
    hints,
    request.headers['accept-language'],
    request.cookies.KEYCLOAK_LOCALE,
  );
}

export function chooseLocale(tokens: Tokens, reply: FastifyReply, flow: Login, choice: string) {
  if (!validChoice(tokens.realm, choice)) fail(400, 'Select a supported language.');
  flow.locale = choice;
  flow.localeChoice = choice;
  localeCookie(tokens, reply, choice);
}

export function resolveUserLocale(realm: Realm, user: User, flow: Login) {
  if (!realm.internationalizationEnabled) return 'en';
  if (validChoice(realm, flow.localeChoice)) return flow.localeChoice;
  return supportedLocale(realm, user.attributes.locale?.[0]) ?? selectLocale(realm, flow.locale);
}

// Only a selection made on a realm form can change the user's preference.
// Application hints and automatic browser negotiation stay local to this login.
export async function applyUserLocale(
  tokens: Tokens,
  reply: FastifyReply,
  flow: Login,
  user: User,
  clientId: string,
  state: Authentication,
) {
  const { realm, db } = tokens;
  const assigned = user.requiredActions.includes(localeAction);
  if (!realm.internationalizationEnabled && !assigned) return user;
  flow.locale = resolveUserLocale(realm, user, flow);
  if (!actionEnabled(state, localeAction)) return user;
  const choice = validChoice(realm, flow.localeChoice) ? flow.localeChoice : undefined;
  const readOnly = directoryFields(user)?.readOnly;
  const stored = user.attributes.locale?.[0];
  if (!choice && realm.internationalizationEnabled) {
    const preferred = supportedLocale(realm, stored);
    if (preferred || !readOnly) localeCookie(tokens, reply, preferred);
  }
  if (!assigned && (!choice || readOnly || stored === choice)) return user;
  const result = await db.transaction(async (tx) => {
    const dir = new Directory(tx, realm);
    const row = await dir.table('user').where({ id: user.id }).forUpdate().first('data');
    if (!row) fail(400, 'Account unavailable');
    const current: User = JSON.parse(row.data);
    if (!current.enabled || current.federationLink !== user.federationLink)
      fail(400, 'Sign in again to continue');
    if (!actionEnabled(await authentication(tx, realm.id), localeAction)) return current;
    const previous = current.attributes.locale?.[0];
    if (choice && !readOnly && previous !== choice) {
      current.attributes.locale = [choice];
      await userEvent(dir, reply.request.ip, 'UPDATE_PROFILE', {
        userId: user.id,
        clientId,
        details: { ...(previous ? { previous_locale: previous } : {}), updated_locale: choice },
      });
    }
    current.requiredActions = current.requiredActions.filter((a) => a !== localeAction);
    await dir.update('user', current, current.username);
    return current;
  });
  return user.federationLink
    ? {
        ...user,
        requiredActions: result.requiredActions,
        attributes: {
          ...user.attributes,
          ...(result.attributes.locale && !readOnly ? { locale: result.attributes.locale } : {}),
        },
      }
    : result;
}

function displayLanguage(tag: string) {
  try {
    const code = tag.replaceAll('_', '-');
    return new Intl.DisplayNames([code], { type: 'language' }).of(code) ?? tag;
  } catch {
    return tag;
  }
}

export function localeSelector(
  realm: Realm,
  reply: FastifyReply,
  locale: string,
  base: string,
  messages: Record<string, string>,
  existingNonce?: string,
) {
  if (!realm.internationalizationEnabled || realm.supportedLocales.length < 2) return '';
  const nonce = existingNonce ?? random();
  if (!existingNonce)
    reply.header(
      'Content-Security-Policy',
      "default-src 'none'; script-src 'nonce-" +
        nonce +
        "'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
    );
  const choices = realm.supportedLocales
    .map((tag) => ({
      tag,
      url: base + '&amp;kc_locale=' + encodeURIComponent(tag),
      name: escape(messages['locale_' + tag.replaceAll('-', '_')] ?? displayLanguage(tag)),
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
  const label = escape(messages.languages ?? 'Languages');
  const options = choices
    .map(
      ({ tag, name, url }) =>
        '<option value="' +
        url +
        '" lang="' +
        escape(tag) +
        '"' +
        (tag === locale ? ' selected' : '') +
        '>' +
        name +
        '</option>',
    )
    .join('');
  const links = choices
    .map(({ tag, name, url }) => '<a lang="' + escape(tag) + '" href="' + url + '">' + name + '</a>')
    .join(' · ');
  return (
    '<div id="kc-locale"><select hidden aria-label="' +
    label +
    '" id="login-select-toggle">' +
    options +
    '</select><noscript>' +
    links +
    '</noscript><script nonce="' +
    nonce +
    '">(()=>{const menu=document.getElementById("login-select-toggle");menu.hidden=false;menu.addEventListener("change",()=>location.assign(menu.value))})()</script></div>'
  );
}
