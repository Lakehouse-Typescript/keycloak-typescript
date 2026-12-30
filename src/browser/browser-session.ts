import { createHash } from 'node:crypto';
import type { FastifyReply } from 'fastify';
import { cookieOptions } from './browser-page.js';
import type { Session, Tokens } from '../oidc/tokens.js';

function loginOptions(tokens: Tokens, maxAge?: number) {
  const options = cookieOptions(tokens, maxAge);
  return { ...options, sameSite: options.secure ? ('none' as const) : options.sameSite };
}

const hintCookie = 'KEYCLOAK_REMEMBER_ME';

export function rememberedUsername(reply: FastifyReply) {
  const value = reply.request.cookies[hintCookie];
  if (!value) return;
  const hint = value.startsWith('"') && value.endsWith('"') ? value.slice(1, -1) : value;
  if (hint.startsWith('username:')) return hint.slice('username:'.length);
}

export function sessionFingerprint(session: Session) {
  return createHash('sha384')
    .update(session.sign_in ?? session.id)
    .digest('base64url');
}

export function loginCookies(
  reply: FastifyReply,
  tokens: Tokens,
  session: Session,
  identity: string,
  username: string,
) {
  const { realm } = tokens;
  const lifespan =
    (session.remember_me && realm.ssoSessionMaxLifespanRememberMe) || realm.ssoSessionMaxLifespan;
  reply.setCookie(
    'KEYCLOAK_IDENTITY',
    identity,
    loginOptions(tokens, session.remember_me ? lifespan : undefined),
  );
  // The status iframe only needs a public fingerprint of the sign-in.
  const fingerprint = sessionFingerprint(session);
  reply.setCookie('KEYCLOAK_SESSION', fingerprint, { ...loginOptions(tokens, lifespan), httpOnly: false });
  if (session.remember_me)
    reply.setCookie(hintCookie, username, {
      ...loginOptions(tokens, 31536000),
      encode: (value) => 'username:' + encodeURIComponent(value),
    });
  else if (reply.request.cookies[hintCookie]) reply.clearCookie(hintCookie, loginOptions(tokens, 0));
}

export function clearLoginCookies(reply: FastifyReply, tokens: Tokens, clearHint = true) {
  reply.clearCookie('KEYCLOAK_IDENTITY', loginOptions(tokens, 0));
  reply.clearCookie('KEYCLOAK_SESSION', { ...loginOptions(tokens, 0), httpOnly: false });
  if (clearHint) reply.clearCookie(hintCookie, loginOptions(tokens, 0));
}
