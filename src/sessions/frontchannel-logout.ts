import type { FastifyReply } from 'fastify';
import { browserPage, escape } from '../browser/browser-page.js';
import { checkLogoutPolicies } from '../clients/client-policies.js';
import { random } from '../http.js';
import { translations } from '../browser/localization.js';
import type { Client } from '../model.js';
import type { Tokens } from '../oidc/tokens.js';

export interface LogoutFrame {
  name: string;
  url: URL;
}

export function logoutFrame(
  tokens: Tokens,
  client: Client,
  method: string,
  sid: string,
): LogoutFrame | undefined {
  if (!client.frontchannelLogout || client.protocol !== 'openid-connect') return;
  checkLogoutPolicies(tokens.realm, client, method);
  const value = client.attributes['frontchannel.logout.url'];
  if (!value || /[#\\\s]/.test(value)) return;
  const url = URL.parse(value);
  // Only use a normalized HTTP(S) origin as a frame-src expression.
  if (
    !url ||
    !['https:', 'http:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    !/^(?:[a-z0-9._-]+|\[[a-f0-9:]+\])$/i.test(url.hostname)
  )
    return;
  if ((client.attributes['frontchannel.logout.session.required'] ?? 'true').toLowerCase() === 'true') {
    url.searchParams.set('sid', sid);
    url.searchParams.set('iss', tokens.issuer);
  }
  return { name: client.name || client.clientId, url };
}

export async function frontchannelPage(
  reply: FastifyReply,
  tokens: Tokens,
  locale: string,
  frames: LogoutFrame[],
  redirect?: string,
) {
  const { realm } = tokens;
  const labels = await translations(tokens.db, realm, locale, true);
  const label = (key: string, fallback: string) => escape(labels[key] ?? fallback);
  const nonce = random();
  const origins = [...new Set(frames.map((frame) => frame.url.origin))].join(' ');
  reply.header(
    'Content-Security-Policy',
    `default-src 'none'; frame-src ${origins}; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`,
  );
  const list = frames
    .map(
      ({ name, url }) =>
        `<li>${escape(name)}<iframe hidden title="${escape(name)}" referrerpolicy="no-referrer" sandbox="allow-scripts allow-same-origin allow-forms" src="${escape(url.href)}"></iframe></li>`,
    )
    .join('');
  // Keep the return URL in the link so the inline script contains no request data.
  const next = redirect
    ? `<a id="continue" href="${escape(redirect)}">${label('doContinue', 'Continue')}</a>
<script nonce="${nonce}">window.addEventListener('load',()=>location.replace(document.getElementById('continue').href),{once:true});</script>`
    : '';
  return browserPage(
    reply,
    locale,
    escape(realm.displayName ?? realm.realm),
    label('frontchannel-logout.title', 'Logging out'),
    `<p>${label('frontchannel-logout.message', 'You are logging out from following apps')}</p><ul>${list}</ul>${next}`,
  );
}
