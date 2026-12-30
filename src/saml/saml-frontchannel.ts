import { samlVerifier } from './saml-key-source.js';
import type { ResolvedSaml } from './saml-incoming.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { cookieOptions } from '../browser/browser-page.js';
import { digest, equal, fail, now, random } from '../http.js';
import { logoutRequestXml, openSamlStep, type SamlStep } from './saml-backchannel.js';
import { decodeSaml, delivery, settings } from './saml-request.js';
import { continueSamlPost, keyExtension, prepareArtifact, submitSaml } from './saml.js';
import { assertion, child, ds, parse, protocol, realmCertificate, samlRedirect, sign } from './saml-xml.js';
import { ticket } from '../sessions/tickets.js';
import type { Tokens } from '../oidc/tokens.js';

interface Pending<T> {
  binding: string;
  application?: { id: string; entity: string; version: string };
  remaining: SamlStep[];
  finish: T;
}
const kind = 'saml-logout-return';
const cookie = (state: string) => 'KC_SAML_LOGOUT_' + state.slice(0, 16);
function invalid(): never {
  return fail(400, 'Invalid SAML logout response');
}

async function save<T>(reply: FastifyReply, tokens: Tokens, pending: Omit<Pending<T>, 'binding'>) {
  const binding = random();
  const ttl = tokens.realm.accessCodeLifespanUserAction;
  const state = await ticket(tokens, kind, { ...pending, binding: digest(binding) }, ttl);
  reply.setCookie(cookie(state), binding, cookieOptions(tokens, ttl));
  return state;
}

export async function afterFrames<T>(reply: FastifyReply, tokens: Tokens, finish: T) {
  const state = await save(reply, tokens, { remaining: [], finish });
  return tokens.issuer + '/protocol/saml?kc_logout=' + state;
}

export async function sendSamlStep<T>(reply: FastifyReply, tokens: Tokens, steps: SamlStep[], finish: T) {
  for (const [index, step] of steps.entries()) {
    const client = await tokens.dir.byName('client', step.entity);
    if (!client) continue;
    const data = await openSamlStep(tokens, client, step);
    if (!data) continue;
    const target = delivery(client, data.url, data.redirect, data.artifact);
    const signed = client.attributes['saml.server.signature'] !== 'false';
    const cert = signed ? await realmCertificate(tokens) : '';
    const state = await save(reply, tokens, {
      application: { id: client.id, entity: client.clientId, version: settings(client, tokens) },
      remaining: steps.slice(index + 1),
      finish,
    });
    const xml = logoutRequestXml(
      tokens,
      'ID_' + state,
      data,
      signed ? keyExtension(tokens, target, cert) : '',
    );
    if (target.artifact) {
      const send = await prepareArtifact(tokens, client, target, xml);
      send(reply);
    } else if (target.redirect) {
      reply.redirect(
        samlRedirect(tokens, data.url, 'SAMLRequest', xml, undefined, signed ? target.algorithm : undefined),
        302,
      );
    } else {
      const message = signed ? sign(tokens, xml, cert, target.algorithm, target.nameMode) : xml;
      submitSaml(reply, target, message, 'SAMLRequest', client.webOrigins);
    }
    return true;
  }
  return false;
}

export async function receiveSamlStep<T>(
  req: FastifyRequest,
  reply: FastifyReply,
  tokens: Tokens,
  fields: Record<string, string>,
  resolved?: ResolvedSaml,
) {
  const post = req.method === 'POST';
  const frames = fields.kc_logout !== undefined;
  if (frames && (post || Object.keys(fields).length !== 1)) invalid();
  if (
    !frames &&
    (fields.SAMLRequest !== undefined ||
      (fields.SAMLart !== undefined && !resolved) ||
      (post &&
        (fields.SigAlg !== undefined ||
          fields.Signature !== undefined ||
          Object.keys(req.query as object).length)))
  )
    invalid();
  const xml = frames || resolved ? '' : decodeSaml(fields.SAMLResponse, post);
  const root = frames ? undefined : (resolved?.message ?? parse(xml));
  const id = root?.getAttribute('InResponseTo');
  const state = frames ? fields.kc_logout : id?.startsWith('ID_') ? id.slice(3) : undefined;
  if (!state || !/^[\w-]{43}$/.test(state) || (fields.RelayState && fields.RelayState !== state)) invalid();
  const where = { realm: tokens.realm.id, kind, hash: digest(state) };
  const active = () => tokens.db('tickets').where(where).where('expires', '>', now());
  const row = await active().first('payload');
  if (!row) invalid();
  const pending: Pending<T> = JSON.parse(row.payload);
  if (frames !== (pending.application === undefined)) invalid();
  // A cross-site POST needs a first-party navigation to carry the browser's Lax cookie.
  if (!resolved && post && req.headers.accept?.includes('text/html') && fields.kc_continue === undefined) {
    continueSamlPost(reply, fields, state);
    return;
  }
  const binding = req.cookies[cookie(state)];
  if (!binding || !equal(digest(binding), pending.binding) || req.cookies.KEYCLOAK_IDENTITY) invalid();
  if (root && pending.application) {
    // Correlate and authenticate the reply even when the application reports a failed sign-out.
    // The remaining applications must still be able to close their own sessions.
    const expected = pending.application;
    const client = await tokens.dir.byName('client', expected.entity);
    if (
      !client?.enabled ||
      !client.frontchannelLogout ||
      client.protocol !== 'saml' ||
      client.id !== expected.id ||
      (resolved && settings(resolved.client, tokens) !== expected.version) ||
      settings(client, tokens) !== expected.version
    )
      invalid();
    const required = client.attributes['saml.client.signature'] !== 'false';
    const embedded = !!child(root, ds, 'Signature');
    let response = root;
    if (!resolved && post && (required || embedded))
      response = await samlVerifier(tokens, client).post(xml, root);
    if (!resolved && !post) {
      if (embedded) invalid();
      if (required || fields.Signature !== undefined || fields.SigAlg !== undefined)
        await samlVerifier(tokens, client).redirect(req.raw.url ?? '', fields, 'SAMLResponse');
    }
    const instant = Date.parse(response.getAttribute('IssueInstant') ?? '');
    const status = child(response, protocol, 'Status');
    const code = status && child(status, protocol, 'StatusCode')?.getAttribute('Value');
    if (
      response.namespaceURI !== protocol ||
      response.localName !== 'LogoutResponse' ||
      response.getAttribute('Version') !== '2.0' ||
      !response.getAttribute('ID') ||
      response.getAttribute('Destination') !== tokens.issuer + '/protocol/saml' ||
      response.getAttribute('InResponseTo') !== 'ID_' + state ||
      child(response, assertion, 'Issuer')?.textContent !== expected.entity ||
      !Number.isFinite(instant) ||
      instant < Date.now() - 300000 ||
      instant > Date.now() + 60000 ||
      !code ||
      !/^urn:oasis:names:tc:SAML:2\.0:status:(Success|Responder|Requester|VersionMismatch)$/.test(code)
    )
      invalid();
  }
  if (!(await active().del())) invalid();
  reply.clearCookie(cookie(state), cookieOptions(tokens, 0));
  return pending;
}
