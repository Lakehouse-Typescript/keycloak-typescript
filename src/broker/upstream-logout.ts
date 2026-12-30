import { sealBinding, openBinding } from '../sessions/logout-binding.js';
import { digest } from '../http.js';
import { providerByAlias, type Provider } from '../providers/providers.js';
import { validProviderUrl } from '../providers/provider-url.js';
import type { Session, Tokens } from '../oidc/tokens.js';

interface SealedLogout {
  alias: string;
  version: string;
  subject: string;
  hint?: string | undefined;
}

function destination(tokens: Tokens, p: Provider) {
  const { issuer, logoutUrl, clientId } = p.config;
  if (!p.enabled || !issuer || !clientId || !logoutUrl || issuer === tokens.issuer) return;
  const base = URL.parse(issuer),
    url = URL.parse(logoutUrl);
  if (!base || !url || !validProviderUrl(base) || !validProviderUrl(url) || base.origin !== url.origin)
    return;
  if (base.origin === new URL(tokens.issuer).origin) {
    if (!/^\/realms\/[^/]+$/.test(base.pathname) || url.href !== issuer + '/protocol/openid-connect/logout')
      return;
  } else if (!tokens.identityProviderOrigins.has(base.origin)) return;
  const version = digest(JSON.stringify([tokens.issuer, p.internalId, p.alias, issuer, clientId, url.href]));
  return { url, version };
}
const type = 'broker-logout+jwe';
const sendHint = (p: Provider) => (p.config.sendIdTokenOnLogout ?? 'true').toLowerCase() === 'true';

// Seal before any profile review, consent or second-factor ticket can contain the broker binding.
export async function sealLogout(tokens: Tokens, p: Provider, subject: string, idToken: string | undefined) {
  const target = destination(tokens, p);
  if (!target) return null;
  const data: SealedLogout = {
    alias: p.alias,
    version: target.version,
    subject,
    hint: sendHint(p) ? idToken : undefined,
  };
  return sealBinding(tokens.realm, type, data);
}

export async function currentDestination(tokens: Tokens, alias: string, version: string) {
  const provider = await providerByAlias(tokens.dir, alias);
  if (!provider || !['oidc', 'keycloak-oidc'].includes(provider.providerId)) return;
  const target = destination(tokens, provider);
  if (target?.version === version) return { provider, url: target.url };
}

export type ProviderSession = Pick<Session, 'broker_logout' | 'broker_sub'>;
export async function upstreamLogout(tokens: Tokens, session: ProviderSession) {
  if (!session.broker_logout || !session.broker_sub) return;
  const data = await openBinding<SealedLogout>(tokens.realm, type, session.broker_logout);
  if (!data || data.subject !== session.broker_sub) return;
  const { alias, version } = data;
  const target = await currentDestination(tokens, alias, version);
  if (!target) return;
  const { provider, url } = target;
  if (sendHint(provider) && data.hint) url.searchParams.set('id_token_hint', data.hint);
  if (provider.config.sendClientIdOnLogout?.toLowerCase() === 'true')
    url.searchParams.set('client_id', provider.config.clientId!);
  return { alias, version, url, backchannel: provider.config.backchannelSupported?.toLowerCase() === 'true' };
}

// Offline sessions can outlive the browser. Only retain a hint that the provider can use server-side.
export async function offlineLogoutBinding(tokens: Tokens, session: ProviderSession) {
  const target = await upstreamLogout(tokens, session);
  return target?.backchannel && target.url.searchParams.has('id_token_hint') ? session.broker_logout : null;
}

export async function notifyUpstream(url: URL, sid: string, deadline?: AbortSignal) {
  url.searchParams.set('state', sid);
  try {
    const timeout = AbortSignal.timeout(5000);
    const response = await fetch(url, {
      redirect: 'manual',
      signal: deadline ? AbortSignal.any([deadline, timeout]) : timeout,
    });
    await response.body?.cancel();
    return response.status >= 200 && response.status < 400;
  } catch {
    return false;
  }
}
