import type { FastifyReply } from 'fastify';
import type { Login } from '../browser/browser.js';
import { allowed, escape } from '../browser/browser-page.js';
import { responseEncryptor } from '../clients/client-keys.js';
import { fail, now, random } from '../http.js';
import type { Client, Directory } from '../model.js';
import { ticket } from '../sessions/tickets.js';
import { claimSigner } from '../realm/realm-keys.js';
import type { Tokens, Session } from './tokens.js';

const signedModes = ['query.jwt', 'fragment.jwt', 'form_post.jwt', 'jwt'];
export const responseModes = ['query', 'fragment', 'form_post', ...signedModes];
export type SendResponse = (reply: FastifyReply) => FastifyReply;
type Fields = Record<string, string>;
type Callback = Pick<
  Login,
  'redirect' | 'mode' | 'state' | 'authorizationClient' | 'frontChannel' | 'noCode' | 'requestedScope'
>;

// Resolve realm and remote client keys before locking the session. Produce the
// entire response inside the transaction and send it only after commit.
export async function prepareResponse(tokens: Tokens, client: Client, flow: Callback) {
  if (
    flow.authorizationClient &&
    (client.clientId !== flow.authorizationClient ||
      !client.enabled ||
      client.protocol !== 'openid-connect' ||
      !allowed(flow.redirect, client.redirectUris, tokens.issuer))
  )
    fail(400, 'Invalid authorization client or redirect URI', 'invalid_request');
  const url = new URL(flow.redirect);
  const signed = signedModes.includes(flow.mode);
  const form = flow.mode === 'form_post' || flow.mode === 'form_post.jwt';
  const fragment = flow.mode === 'fragment' || flow.mode === 'fragment.jwt';
  if (form && !/^(?:[a-z0-9._-]+|\[[a-f0-9:]+\])$/i.test(url.hostname))
    fail(400, 'Invalid redirect_uri', 'invalid_request');
  const a = client.attributes;
  const sign = signed
    ? await claimSigner(
        tokens.db,
        tokens.realm,
        a['authorization.signed.response.alg'] || tokens.realm.defaultSignatureAlgorithm,
      )
    : undefined;
  const encrypt = signed ? await responseEncryptor(tokens, client, 'authorization', true) : undefined;
  return async (fields: Fields): Promise<SendResponse> => {
    const values = { ...fields };
    if (flow.state !== undefined) values.state = flow.state;
    if (a['exclude.session.state.from.auth.response']?.toLowerCase() === 'true') delete values.session_state;
    let out: URLSearchParams;
    if (sign && encrypt) {
      const jwt = await sign({
        ...values,
        ...(flow.noCode && flow.frontChannel?.access && !flow.frontChannel.identity && values.access_token
          ? { scope: flow.requestedScope }
          : {}),
        iss: tokens.issuer,
        aud: client.clientId,
        exp: now() + tokens.realm.accessCodeLifespan,
      });
      out = new URLSearchParams({ response: await encrypt(jwt) });
    } else {
      if (a['exclude.issuer.from.auth.response']?.toLowerCase() !== 'true') values.iss = tokens.issuer;
      out = new URLSearchParams(values);
    }
    if (form) return formPost(url, flow.redirect, out);
    if (fragment) url.hash = out.toString();
    else for (const [k, v] of out) url.searchParams.set(k, v);
    return (reply) => reply.redirect(url.href, 302);
  };
}
export async function successFields(dir: Directory, session: Session, flow: Login) {
  const fields: Fields = { session_state: session.sign_in ?? session.id };
  if (!flow.noCode)
    fields.code = await ticket(
      dir,
      'code',
      { ...flow, session: session.id },
      dir.realm.accessCodeLifespan,
      session.user_id,
    );
  if (flow.action) {
    fields.kc_action_status = flow.cancelled ? 'cancelled' : 'success';
    fields.kc_action = flow.action;
  }
  return fields;
}

function formPost(url: URL, redirect: string, out: URLSearchParams): SendResponse {
  const nonce = random();
  const inputs = [...out]
    .map(([key, value]) => '<input type="hidden" name="' + escape(key) + '" value="' + escape(value) + '">')
    .join('');
  const policy =
    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-" +
    nonce +
    "'; form-action " +
    url.origin;
  const body =
    '<!doctype html><html><head><meta charset="utf-8"><title>Continue to your application</title></head><body><form method="post" action="' +
    escape(redirect) +
    '">' +
    inputs +
    '<button type="submit">Continue</button></form><script nonce="' +
    nonce +
    '">document.forms[0].submit()</script></body></html>';
  return (reply) =>
    reply.header('Content-Security-Policy', policy).type('text/html; charset=utf-8').send(body);
}
