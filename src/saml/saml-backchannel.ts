import { samlVerifier } from './saml-key-source.js';
import { randomUUID } from 'node:crypto';
import { escape as x } from '../browser/browser-page.js';
import { openBinding, sealBinding } from '../sessions/logout-binding.js';
import { logoutDestination, type SamlDelivery } from './saml-request.js';
import type { Client } from '../model.js';
import { remoteDocument } from '../providers/remote-document.js';
import { envelope, soapMessage } from './saml-soap.js';
import { assertion, child, ds, protocol, realmCertificate, sign } from './saml-xml.js';
import type { Tokens } from '../oidc/tokens.js';

const type = 'saml-logout+jwe';
interface Binding {
  issuer: string;
  entity: string;
  client: string;
  session: string;
  format: string;
  name: string;
  url: string;
  soap: boolean;
  front?: { redirect: boolean; artifact: boolean };
}
export function samlLogoutTarget(client: Client) {
  if (client.protocol !== 'saml' || !client.enabled || client.frontchannelLogout) return;
  const soap = client.attributes.saml_single_logout_service_url_soap;
  const value = soap || client.attributes.saml_single_logout_service_url_post || client.adminUrl;
  if (!value || /[#*\\\s]/.test(value)) return;
  const url = URL.parse(value) ?? (client.rootUrl ? URL.parse(value, client.rootUrl) : null);
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password) return;
  return { url, soap: !!soap };
}

function frontTarget(client: Client, issuer: string, login: Pick<SamlDelivery, 'redirect' | 'artifact'>) {
  const a = client.attributes;
  const post = !!a.saml_single_logout_service_url_post;
  const force = a['saml.force.post.binding'] === 'true';
  let artifact = false;
  let redirect = false;
  // Forced POST wins when its service is registered. Otherwise prefer the sign-in binding.
  if (!(force && post)) {
    if (
      a.saml_single_logout_service_url_artifact &&
      (a['saml.artifact.binding'] === 'true' || login.artifact)
    ) {
      artifact = true;
      redirect = login.redirect;
    } else if (login.redirect || !post) {
      redirect = !!a.saml_single_logout_service_url_redirect || !(post || force);
    }
  }
  const url = logoutDestination(client, issuer, redirect, artifact);
  if (!url) return;
  return { url, redirect, artifact };
}

export type SamlStep = { id: string; entity: string; session: string; binding: string };

export async function openSamlStep(tokens: Tokens, client: Client, step: SamlStep) {
  if (!client.frontchannelLogout || client.protocol !== 'saml' || !client.enabled || client.id !== step.id)
    return;
  const data = await openBinding<Binding>(tokens.realm, type, step.binding);
  if (
    !data?.front ||
    data.issuer !== tokens.issuer ||
    data.entity !== client.clientId ||
    data.client !== client.id ||
    data.session !== step.session ||
    data.url !== logoutDestination(client, tokens.issuer, data.front.redirect, data.front.artifact)
  )
    return;
  return { ...data, ...data.front };
}

export function logoutRequestXml(
  tokens: Tokens,
  id: string,
  data: Pick<Binding, 'url' | 'format' | 'name' | 'session'>,
  extension = '',
) {
  return `<samlp:LogoutRequest xmlns:samlp="${protocol}" xmlns:saml="${assertion}" ID="${id}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${x(data.url)}"><saml:Issuer>${x(tokens.issuer)}</saml:Issuer>${extension}<saml:NameID Format="${x(data.format)}">${x(data.name)}</saml:NameID><samlp:SessionIndex>${x(data.session)}</samlp:SessionIndex></samlp:LogoutRequest>`;
}

export async function sealSamlLogout(
  tokens: Tokens,
  client: Client,
  session: string,
  format: string,
  name: string,
  login: SamlDelivery,
) {
  const front = client.frontchannelLogout && frontTarget(client, tokens.issuer, login);
  const back = samlLogoutTarget(client);
  const url = front ? front.url : back?.url.href;
  if (!url) return null;
  const binding: Binding = {
    issuer: tokens.issuer,
    entity: client.clientId,
    client: client.id,
    session,
    format,
    name,
    url,
    soap: back?.soap ?? false,
    ...(front ? { front: { redirect: front.redirect, artifact: front.artifact } } : {}),
  };
  return sealBinding(tokens.realm, type, binding);
}

export interface SamlNotification {
  client: Client;
  session: string;
  binding: string;
}

export async function notifySaml(
  tokens: Tokens,
  message: SamlNotification,
  origins: ReadonlySet<string>,
  deadline: AbortSignal,
) {
  const client = await tokens.dir.get('client', message.client.id);
  const target = samlLogoutTarget(client);
  if (!target || !origins.has(target.url.origin)) return;
  const { url, soap } = target;
  const data = await openBinding<Binding>(tokens.realm, type, message.binding);
  if (
    !data ||
    data.front ||
    data.session !== message.session ||
    data.client !== client.id ||
    data.entity !== client.clientId ||
    data.issuer !== tokens.issuer ||
    data.url !== url.href ||
    data.soap !== soap
  )
    return;
  const id = 'ID_' + randomUUID();
  const a = client.attributes;
  let xml = logoutRequestXml(tokens, id, data);
  if (a['saml.server.signature'] !== 'false')
    xml = sign(
      tokens,
      xml,
      await realmCertificate(tokens),
      a['saml.signature.algorithm'],
      a['saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer'],
    );
  if (!soap) {
    const result = await fetch(url, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.any([deadline, AbortSignal.timeout(3000)]),
      body: new URLSearchParams({
        SAMLRequest: Buffer.from(xml).toString('base64'),
        BACK_CHANNEL_LOGOUT: 'BACK_CHANNEL_LOGOUT',
      }),
    });
    await result.body?.cancel();
    if (!result.ok) throw Error('SAML logout delivery failed');
    return;
  }
  const result = await remoteDocument(
    url,
    origins,
    'text/xml, application/soap+xml',
    envelope(xml),
    deadline,
  );
  const root = soapMessage(result, 'LogoutResponse');
  const response =
    a['saml.client.signature'] !== 'false' || child(root, ds, 'Signature')
      ? await samlVerifier(tokens, client, deadline).post(root.toString(), root)
      : root;
  const status = child(response, protocol, 'Status');
  if (
    response.getAttribute('Version') !== '2.0' ||
    !response.getAttribute('ID') ||
    response.getAttribute('InResponseTo') !== id ||
    child(response, assertion, 'Issuer')?.textContent !== client.clientId ||
    !status ||
    child(status, protocol, 'StatusCode')?.getAttribute('Value') !==
      'urn:oasis:names:tc:SAML:2.0:status:Success'
  )
    throw Error('Invalid SAML logout response');
}
