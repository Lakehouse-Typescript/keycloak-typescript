import { samlVerifier } from './saml-key-source.js';
import type { ResolvedSaml } from './saml-incoming.js';
import { signatureMethod } from './saml-signatures.js';
import { prepareEncryption } from './saml-encryption.js';
import { requestedContext } from './saml-context.js';
import { inflateRawSync } from 'node:zlib';
import type { FastifyRequest } from 'fastify';
import type { Client } from '../model.js';
import type { Tokens } from '../oidc/tokens.js';
import { allowed } from '../browser/browser-page.js';
import { digest, fail, form, now, params } from '../http.js';
import { duplicate } from '../database.js';
import {
  parse,
  child,
  ds,
  protocol,
  assertion,
  formats,
  artifactBinding,
  postBinding,
  redirectBinding,
  redirectUrl,
} from './saml-xml.js';

export interface SamlDelivery {
  destination: string;
  relay?: string;
  redirect: boolean;
  artifact: boolean;
  algorithm: string;
  nameMode: string;
  extension: boolean;
}
export function delivery(client: Client, destination: string, redirect: boolean, artifact = false) {
  const a = client.attributes;
  const algorithm = a['saml.signature.algorithm'] ?? 'RSA_SHA256';
  signatureMethod(algorithm);
  if (redirect) redirectUrl(destination);
  return {
    destination,
    redirect,
    artifact,
    algorithm,
    nameMode: a['saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer'] ?? 'KEY_ID',
    extension: a['saml.server.signature.keyinfo.ext'] === 'true',
  };
}
export interface SamlLogout extends SamlDelivery {
  requestId: string;
  sessionIndex: string;
  subject: string;
}
export function logoutDestination(client: Client, issuer: string, redirect = false, artifact = false) {
  const url =
    (artifact
      ? client.attributes.saml_single_logout_service_url_artifact
      : redirect
        ? client.attributes.saml_single_logout_service_url_redirect
        : client.attributes.saml_single_logout_service_url_post) || client.adminUrl;
  if (url && !url.includes('*') && allowed(url, [url], issuer)) return url;
}
export interface SamlRequest extends SamlDelivery {
  requiredLevel?: number | null;
  contextUri?: string;
  requestId?: string;
  format: string;
  clientSettings: string;
  force: boolean;
  passive: boolean;
}
export function consumerUrls(client: Client) {
  return [
    client.attributes.saml_assertion_consumer_url_post,
    client.attributes.saml_assertion_consumer_url_redirect,
    client.attributes.saml_artifact_binding_url,
    client.adminUrl,
    ...client.redirectUris,
  ].filter((s): s is string => !!s && !s.includes('*'));
}
export function consumer(
  client: Client,
  issuer: string,
  redirect: boolean,
  requested?: string | null,
  artifact = false,
) {
  const urls = consumerUrls(client),
    url =
      requested ||
      (artifact
        ? client.attributes.saml_artifact_binding_url
        : redirect
          ? client.attributes.saml_assertion_consumer_url_redirect
          : client.attributes.saml_assertion_consumer_url_post) ||
      client.adminUrl;
  if (!url || !urls.includes(url) || !allowed(url, urls, issuer))
    fail(400, 'Invalid SAML assertion consumer URL');
  return url;
}
export function settings(c: Client, tokens: Tokens) {
  const attributes = tokens.realm.attributes;
  // The source ID is derived from clientId. Keep the fingerprint stable across its index migration.
  const clientAttributes = { ...c.attributes };
  delete clientAttributes['saml.artifact.binding.identifier'];
  return digest(
    JSON.stringify([
      c.id,
      c.clientId,
      clientAttributes,
      c.redirectUris,
      c.webOrigins,
      c.adminUrl,
      attributes?.['acr.loa.map'],
      attributes?.['acr.uri.map'],
    ]),
  );
}
export async function validateSaml(tokens: Tokens, client: Client, request: SamlRequest) {
  if (
    client.protocol !== 'saml' ||
    !client.enabled ||
    !client.standardFlowEnabled ||
    request.clientSettings !== settings(client, tokens)
  )
    fail(400, 'SAML client changed. Start sign-in again.');
  consumer(client, tokens.issuer, request.redirect, request.destination);
  const a = client.attributes;
  if (
    (a['saml.artifact.binding'] === 'true' && !request.artifact) ||
    (request.redirect && a['saml.force.post.binding'] === 'true') ||
    (a['saml.server.signature'] === 'false' && a['saml.assertion.signature'] !== 'true')
  )
    fail(400, 'Unsupported SAML protection settings');
  if (request.relay !== undefined && Buffer.byteLength(request.relay) > 80)
    fail(400, 'RelayState is too long');
  return prepareEncryption(tokens, client);
}
export function nameFormat(client: Client, requested?: string | null) {
  const key = client.attributes.saml_name_id_format ?? 'username';
  const configured = Object.hasOwn(formats, key) ? formats[key as keyof typeof formats] : formats.username;
  const selected =
    !requested || requested === formats.username || client.attributes.saml_force_name_id_format === 'true'
      ? configured
      : requested;
  if (!Object.values(formats).includes(selected)) fail(400, 'Unsupported NameID format');
  return selected;
}
export function decodeSaml(encoded: string | undefined, post: boolean) {
  if (!encoded || encoded.length > 180000 || !/^[a-zA-Z0-9+/]+=*$/.test(encoded))
    fail(400, 'Invalid SAML request');
  try {
    const bytes = Buffer.from(encoded, 'base64');
    return new TextDecoder('utf-8', { fatal: true }).decode(
      post ? bytes : inflateRawSync(bytes, { maxOutputLength: 131072 }),
    );
  } catch {
    return fail(400, 'Invalid SAML encoding');
  }
}
function flag(value: string | null) {
  if (value === null || value === '0' || value === 'false') return false;
  if (value === 'true' || value === '1') return true;
  return fail(400, 'Invalid SAML boolean');
}
export async function samlRequest(
  tokens: Tokens,
  req: FastifyRequest,
  alias?: string,
  resolved?: ResolvedSaml,
) {
  const post = req.method === 'POST',
    fields = post ? form(req) : params(req.query);
  if (
    fields.SAMLResponse !== undefined ||
    (fields.SAMLart !== undefined && !resolved) ||
    (post && (fields.SigAlg !== undefined || fields.Signature !== undefined))
  )
    fail(400, 'Unexpected SAML binding parameters');
  const relay = fields.RelayState === undefined ? {} : { relay: fields.RelayState };
  if (alias) {
    const matches = (await tokens.dir.list('client')).filter(
      (c) => c.protocol === 'saml' && c.attributes['saml_idp_initiated_sso_url_name'] === alias,
    );
    if (matches.length !== 1) fail(404, 'Unknown service provider');
    const client = matches[0]!;
    const a = client.attributes;
    const artifact = a['saml.artifact.binding'] === 'true';
    const destination =
      (artifact && a.saml_artifact_binding_url) ||
      a.saml_assertion_consumer_url_post ||
      client.adminUrl ||
      a.saml_assertion_consumer_url_redirect;
    const redirect =
      !a.saml_assertion_consumer_url_post && !client.adminUrl && a['saml.force.post.binding'] !== 'true';
    const request: SamlRequest = {
      ...(client.attributes.saml_idp_initiated_sso_relay_state
        ? { relay: client.attributes.saml_idp_initiated_sso_relay_state }
        : {}),
      ...relay,
      format: nameFormat(client),
      ...delivery(
        client,
        consumer(client, tokens.issuer, redirect, destination, artifact),
        redirect,
        artifact,
      ),
      clientSettings: settings(client, tokens),
      force: false,
      passive: false,
    };
    await validateSaml(tokens, client, request);
    return { client, request };
  }
  const xml = resolved ? '' : decodeSaml(fields.SAMLRequest, post);
  let root = resolved?.message ?? parse(xml);
  const issuer = child(root, assertion, 'Issuer')?.textContent;
  if (!issuer || issuer.length > 255) fail(400, 'Missing SAML issuer');
  const client = resolved?.client ?? (await tokens.dir.byName('client', issuer));
  if (!client?.enabled || client.protocol !== 'saml' || client.clientId !== issuer)
    fail(400, 'Invalid SAML issuer');
  const signed = root.localName === 'LogoutRequest' || client.attributes['saml.client.signature'] !== 'false';
  if (!resolved && !post && child(root, ds, 'Signature')) fail(400, 'Expected a Redirect binding signature');
  if (!resolved && post) {
    if (signed || child(root, ds, 'Signature')) root = await samlVerifier(tokens, client).post(xml, root);
  } else if (!resolved && (signed || fields.Signature !== undefined || fields.SigAlg !== undefined)) {
    await samlVerifier(tokens, client).redirect(req.raw.url ?? '', fields);
  }
  const id = root.getAttribute('ID'),
    instant = Date.parse(root.getAttribute('IssueInstant') ?? '') / 1000;
  if (
    root.namespaceURI !== protocol ||
    (root.localName !== 'AuthnRequest' && root.localName !== 'LogoutRequest') ||
    root.getAttribute('Version') !== '2.0' ||
    child(root, assertion, 'Issuer')?.textContent !== issuer ||
    !id ||
    !/^[a-zA-Z_][\w.\-]{0,254}$/.test(id) ||
    !Number.isFinite(instant) ||
    instant < now() - 300 ||
    instant > now() + 60
  )
    fail(400, 'Invalid SAML authentication request');
  const destination = root.getAttribute('Destination');
  if ((signed || destination !== null) && destination !== tokens.issuer + '/protocol/saml')
    fail(400, 'Invalid SAML destination');
  if (root.localName === 'LogoutRequest') {
    const sessionIndex = child(root, protocol, 'SessionIndex')?.textContent;
    const name = child(root, assertion, 'NameID');
    const format = name?.getAttribute('Format') ?? formats.username;
    const expiry = root.getAttribute('NotOnOrAfter');
    const redirect =
      !post &&
      !(client.attributes['saml.force.post.binding'] === 'true' && logoutDestination(client, tokens.issuer));
    const artifact =
      client.attributes['saml.artifact.binding'] === 'true' &&
      !!client.attributes.saml_single_logout_service_url_artifact;
    const url = logoutDestination(client, tokens.issuer, redirect, artifact);
    if (
      !signed ||
      !url ||
      !sessionIndex ||
      sessionIndex.length > 64 ||
      !name?.textContent ||
      (expiry !== null && !(Date.parse(expiry) > Date.now())) ||
      Buffer.byteLength(fields.RelayState ?? '') > 80
    )
      fail(400, 'Invalid SAML logout request');
    await remember(tokens, client, id);
    const logout: SamlLogout = {
      ...relay,
      sessionIndex,
      subject: digest(JSON.stringify([format, name.textContent])),
      requestId: id,
      ...delivery(client, url, redirect, artifact),
    };
    return { client, logout };
  }
  const binding = root.getAttribute('ProtocolBinding');
  if (
    (binding !== null &&
      binding !== postBinding &&
      binding !== redirectBinding &&
      binding !== artifactBinding) ||
    root.hasAttribute('AssertionConsumerServiceIndex') ||
    child(root, assertion, 'Conditions') ||
    child(root, assertion, 'Subject') ||
    child(root, protocol, 'Scoping')
  )
    fail(400, 'Unsupported SAML request options');
  const artifact = binding === artifactBinding || client.attributes['saml.artifact.binding'] === 'true';
  const redirect =
    client.attributes['saml.force.post.binding'] !== 'true' &&
    (binding && binding !== artifactBinding ? binding === redirectBinding : !post);
  const context = child(root, protocol, 'RequestedAuthnContext');
  const request: SamlRequest = {
    ...requestedContext(client, tokens.realm, context ?? undefined),
    ...relay,
    requestId: id,
    clientSettings: settings(client, tokens),
    ...delivery(
      client,
      consumer(client, tokens.issuer, redirect, root.getAttribute('AssertionConsumerServiceURL'), artifact),
      redirect,
      artifact,
    ),
    format: nameFormat(client, child(root, protocol, 'NameIDPolicy')?.getAttribute('Format')),
    force: flag(root.getAttribute('ForceAuthn')),
    passive: flag(root.getAttribute('IsPassive')),
  };
  await validateSaml(tokens, client, request);
  await remember(tokens, client, id);
  return { client, request };
}

async function remember(tokens: Tokens, client: Client, id: string) {
  try {
    await tokens.db('tickets').insert({
      realm: tokens.realm.id,
      kind: 'saml-request',
      hash: digest(JSON.stringify(['saml', tokens.realm.id, client.id, id])),
      expires: now() + 365,
      payload: '{}',
    });
  } catch (error) {
    if (duplicate(error)) fail(400, 'SAML request already received');
    throw error;
  }
}
