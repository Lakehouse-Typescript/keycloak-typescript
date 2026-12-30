import { cacheDuration } from './saml-descriptor-settings.js';
import { sealSamlLogout } from './saml-backchannel.js';
import { storeArtifact } from './saml-artifact.js';
import { encryptAssertion, encryptionSettings } from './saml-encryption.js';
import { assertionMappings } from './saml-mappers.js';
import { publicKeys } from '../realm/realm-keys.js';
import { randomUUID } from 'node:crypto';
import type { FastifyReply } from 'fastify';
import { escape as x } from '../browser/browser-page.js';
import { digest, fail, now, random } from '../http.js';
import type { Client, User } from '../model.js';
import type { Session, Tokens } from '../oidc/tokens.js';
import {
  consumer,
  nameFormat,
  type SamlDelivery,
  type SamlRequest,
  logoutDestination,
  type SamlLogout,
} from './saml-request.js';
import {
  artifactBinding,
  soapBinding,
  assertion,
  ds,
  formats,
  keyInfo,
  metadata,
  postBinding,
  protocol,
  realmCertificate,
  redirectBinding,
  sign,
  signingName,
  samlRedirect,
  signingCertificate,
} from './saml-xml.js';

const timestamp = (time: number) => new Date(time * 1000).toISOString();
const id = () => 'ID_' + randomUUID();
const namespaces = 'xmlns:samlp="' + protocol + '" xmlns:saml="' + assertion + '"';
const entity = (issuer: string, body: string, attributes = '') =>
  `<md:EntityDescriptor xmlns:md="${metadata}" xmlns:ds="${ds}" entityID="${x(issuer)}"${attributes}>${body}</md:EntityDescriptor>`;
const nameID = (format: string) => '<md:NameIDFormat>' + x(format) + '</md:NameIDFormat>';
export async function signingDescriptors(tokens: Tokens) {
  await realmCertificate(tokens);
  return publicKeys(tokens.realm)
    .filter((k) => k.alg === 'RS256' && k.x5c)
    .map(
      (k) =>
        `<md:KeyDescriptor use="signing"><ds:KeyInfo>${keyInfo(k.kid!, k.x5c![0]!)}</ds:KeyInfo></md:KeyDescriptor>`,
    )
    .join('');
}
export async function samlMetadata(tokens: Tokens) {
  const descriptors = await signingDescriptors(tokens);
  const endpoint = x(tokens.issuer + '/protocol/saml');
  const attributes = tokens.realm.attributes;
  const algorithm = attributes?.['saml.signature.algorithm'];
  const xml = entity(
    tokens.issuer,
    `<md:IDPSSODescriptor protocolSupportEnumeration="${protocol}" WantAuthnRequestsSigned="true">
 ${descriptors}
 <md:ArtifactResolutionService Binding="${soapBinding}" Location="${endpoint}/resolve" index="0"/>
 ${[redirectBinding, postBinding, artifactBinding].map((binding) => `<md:SingleLogoutService Binding="${binding}" Location="${endpoint}"/>`).join('')}
 ${Object.values(formats).map(nameID).join('')}
 ${[redirectBinding, postBinding, artifactBinding].map((binding) => `<md:SingleSignOnService Binding="${binding}" Location="${endpoint}"/>`).join('')}
 </md:IDPSSODescriptor>`,
    (algorithm ? ' ID="' + id() + '"' : '') + cacheDuration(attributes?.['saml.descriptor.cache.seconds']),
  );
  return algorithm
    ? sign(tokens, xml, await realmCertificate(tokens), algorithm, 'KEY_ID', 'descriptor')
    : xml;
}
export function spMetadata(tokens: Tokens, client: Client) {
  const a = client.attributes,
    cert = a['saml.signing.certificate'];
  const redirect = a['saml.force.post.binding'] !== 'true';
  const artifact = a['saml.artifact.binding'] === 'true';
  const binding = artifact ? artifactBinding : redirect ? redirectBinding : postBinding;
  const logoutArtifact = artifact && !!a.saml_single_logout_service_url_artifact;
  const logout = logoutDestination(client, tokens.issuer, redirect, logoutArtifact);
  const descriptor = (use: string, value: Buffer) =>
    `<md:KeyDescriptor use="${use}"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${value.toString('base64')}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`;
  const encryption =
    a['saml.useMetadataDescriptorUrl'] === 'true' && !a['saml.encryption.certificate']
      ? undefined
      : encryptionSettings(client);
  const key =
    (cert ? descriptor('signing', signingCertificate(cert).raw) : '') +
    (encryption ? descriptor('encryption', encryption.cert.raw) : '');
  return entity(
    client.clientId,
    `<md:SPSSODescriptor protocolSupportEnumeration="${protocol}" AuthnRequestsSigned="${a['saml.client.signature'] !== 'false'}" WantAssertionsSigned="${a['saml.assertion.signature'] === 'true'}">
 ${key}${logout ? `<md:SingleLogoutService Binding="${logoutArtifact ? artifactBinding : redirect ? redirectBinding : postBinding}" Location="${x(logout)}"/>` : ''}${nameID(nameFormat(client))}
 <md:AssertionConsumerService Binding="${binding}" Location="${x(consumer(client, tokens.issuer, redirect, undefined, artifact))}" isDefault="true" index="1"/>
 </md:SPSSODescriptor>`,
  );
}
export class MissingNameId extends Error {}
function subjectName(user: User, client: Client, format: string) {
  if (format === formats.email) return user.email;
  if (format === formats.transient) return 'G-' + randomUUID();
  if (format === formats.persistent) return 'G-' + digest(JSON.stringify([client.id, user.id]));
  return user.username;
}
export function keyExtension(tokens: Tokens, request: SamlDelivery, certificate: string) {
  if (request.artifact || !request.redirect || !request.extension) return '';
  const kid = signingName(tokens, certificate, request.nameMode);
  const attribute = kid ? ' MessageSigningKeyId="' + x(kid) + '"' : '';
  return (
    '<samlp:Extensions><kckey:KeyInfo xmlns:kckey="urn:keycloak:ext:key:1.0"' +
    attribute +
    '/></samlp:Extensions>'
  );
}
function response(tokens: Tokens, body: string, request?: SamlRequest, error?: string, extension = '') {
  const destination = request ? ' Destination="' + x(request.destination) + '"' : '';
  const correlation = request?.requestId ? ' InResponseTo="' + x(request.requestId) + '"' : '';
  const status = 'urn:oasis:names:tc:SAML:2.0:status:';
  const code = error
    ? `<samlp:StatusCode Value="${status}Responder"><samlp:StatusCode Value="${status}${x(error)}"/></samlp:StatusCode>`
    : `<samlp:StatusCode Value="${status}Success"/>`;
  return `<samlp:Response ${namespaces} ID="${id()}" Version="2.0" IssueInstant="${timestamp(now())}"${destination}${correlation}><saml:Issuer>${x(tokens.issuer)}</saml:Issuer>${extension}<samlp:Status>${code}</samlp:Status>${body}</samlp:Response>`;
}
async function buildAssertion(
  tokens: Tokens,
  client: Client,
  user: User,
  session?: Session,
  request?: SamlRequest,
  level = -1,
) {
  const format = request?.format ?? nameFormat(client);
  const mapped = await assertionMappings(
    tokens.dir,
    client,
    user,
    format,
    session,
    level,
    request?.contextUri,
  );
  const name = mapped.nameId === null ? subjectName(user, client, format) : mapped.nameId;
  if (!name) {
    if (!session) fail(404, 'Missing SAML subject identifier');
    throw new MissingNameId();
  }
  if (session && request)
    await tokens.db('saml_sessions').insert({
      session_id: session.id,
      subject: digest(JSON.stringify([format, name])),
      logout_binding: await sealSamlLogout(tokens, client, session.id, format, name, request),
    });
  const issued = now(),
    lifespan = Number(client.attributes['saml.assertion.lifespan']);
  const expires = timestamp(
    Math.min(
      session?.expires ?? Infinity,
      issued + (Number.isSafeInteger(lifespan) && lifespan > 0 ? lifespan : tokens.realm.accessTokenLifespan),
    ),
  );
  const recipient = request ? ' Recipient="' + x(request.destination) + '"' : '';
  const correlation = request?.requestId ? ' InResponseTo="' + x(request.requestId) + '"' : '';
  const authn =
    client.attributes['saml.authnstatement'] === 'false'
      ? ''
      : `<saml:AuthnStatement AuthnInstant="${timestamp(session?.auth_time ?? session?.started ?? issued)}" SessionIndex="${session?.id ?? id()}" SessionNotOnOrAfter="${session ? timestamp(session.expires) : expires}"><saml:AuthnContext><saml:AuthnContextClassRef>${x(mapped.authnContext)}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>`;
  return `<saml:Assertion xmlns:saml="${assertion}" ID="${id()}" IssueInstant="${timestamp(issued)}" Version="2.0">
 <saml:Issuer>${x(tokens.issuer)}</saml:Issuer>
 <saml:Subject><saml:NameID Format="${format}">${x(name)}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${expires}"${recipient}${correlation}/></saml:SubjectConfirmation></saml:Subject>
 <saml:Conditions NotBefore="${timestamp(issued - 5)}" NotOnOrAfter="${expires}"><saml:AudienceRestriction>${mapped.audiences}</saml:AudienceRestriction></saml:Conditions>
 ${authn}${mapped.statement}</saml:Assertion>`;
}
export async function previewSaml(tokens: Tokens, client: Client, user: User) {
  return response(tokens, await buildAssertion(tokens, client, user));
}
export function continueSamlPost(reply: FastifyReply, fields: Record<string, string>, state?: string) {
  const field = fields.SAMLart === undefined ? 'SAMLResponse' : 'SAMLart';
  const encoded = fields[field];
  if (
    !encoded ||
    encoded.length > 180000 ||
    !/^[a-zA-Z0-9+/]+=*$/.test(encoded) ||
    (state === undefined ? field !== 'SAMLart' : !/^[a-zA-Z0-9_-]{43}$/.test(state)) ||
    Object.keys(fields).some((k) => !['RelayState', field].includes(k))
  )
    fail(400, 'Invalid SAML POST');
  const relay = state ?? fields.RelayState;
  const nonce = random();
  reply.header(
    'Content-Security-Policy',
    `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-${nonce}'`,
  );
  reply
    .type('text/html; charset=utf-8')
    .send(
      `<!doctype html><html><head><meta charset="utf-8"><title>Continue</title></head><body><form method="post"><input type="hidden" name="kc_continue" value="1">${relay === undefined ? '' : '<input type="hidden" name="RelayState" value="' + x(relay) + '">'}<input type="hidden" name="${field}" value="${encoded}"><button type="submit">Continue</button></form><script nonce="${nonce}">document.forms[0].submit()</script></body></html>`,
    );
}

export function submitSaml(
  reply: FastifyReply,
  request: { destination: string; relay?: string },
  xml: string,
  field: 'SAMLRequest' | 'SAMLResponse' | 'SAMLart' = 'SAMLResponse',
  webOrigins: string[] = [],
) {
  const nonce = random();
  const relay =
    request.relay === undefined
      ? ''
      : '<input type="hidden" name="RelayState" value="' + x(request.relay) + '">';
  const encoded = field === 'SAMLart' ? x(xml) : Buffer.from(xml).toString('base64');
  // Browsers also apply form-action to the application's final redirect after a broker POST.
  const origins = new Set([new URL(request.destination).origin]);
  for (const origin of webOrigins) {
    const url = URL.parse(origin);
    if (
      url &&
      (url.protocol === 'https:' || url.protocol === 'http:') &&
      url.origin === origin &&
      !/[^a-zA-Z0-9.:/\[\]-]/.test(origin)
    )
      origins.add(origin);
  }
  reply.header(
    'Content-Security-Policy',
    `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-${nonce}'; form-action ${[...origins].join(' ')}`,
  );
  return reply
    .type('text/html; charset=utf-8')
    .send(
      `<!doctype html><html><head><meta charset="utf-8"><title>Continue to your application</title></head><body><form method="post" action="${x(request.destination)}"><input type="hidden" name="${field}" value="${encoded}">${relay}<button type="submit">Continue</button></form><script nonce="${nonce}">document.forms[0].submit()</script></body></html>`,
    );
}
export async function prepareArtifact(
  tokens: Tokens,
  client: Client,
  request: SamlDelivery,
  xml: string,
  session?: Session,
) {
  const value = await storeArtifact(tokens, client, xml, session);
  if (!request.redirect)
    return (reply: FastifyReply) => submitSaml(reply, request, value, 'SAMLart', client.webOrigins);
  const target = new URL(request.destination);
  target.search = '';
  target.searchParams.set('SAMLart', value);
  if (request.relay !== undefined) target.searchParams.set('RelayState', request.relay);
  return (reply: FastifyReply) => reply.redirect(target.href, 302);
}
function prepareSaml(
  tokens: Tokens,
  request: SamlDelivery,
  xml: string,
  certificate: string,
  signed = true,
  webOrigins: string[] = [],
) {
  if (request.redirect) {
    const location = samlRedirect(
      tokens,
      request.destination,
      'SAMLResponse',
      xml,
      request.relay,
      signed ? request.algorithm : undefined,
    );
    return (reply: FastifyReply) => reply.redirect(location, 302);
  }
  const message = signed ? sign(tokens, xml, certificate, request.algorithm, request.nameMode) : xml;
  return (reply: FastifyReply) => submitSaml(reply, request, message, 'SAMLResponse', webOrigins);
}
export async function samlError(tokens: Tokens, reply: FastifyReply, request: SamlRequest, error: string) {
  const send = prepareSaml(
    tokens,
    request,
    response(tokens, '', request, error),
    await realmCertificate(tokens),
  );
  return send(reply);
}
export async function samlSuccess(
  tokens: Tokens,
  request: SamlRequest,
  client: Client,
  user: User,
  session: Session,
  encryption: ReturnType<typeof encryptionSettings>,
  level: number,
) {
  const certificate = await realmCertificate(tokens);
  let body = await buildAssertion(tokens, client, user, session, request, level);
  if (client.attributes['saml.assertion.signature'] === 'true')
    body = sign(tokens, body, certificate, request.algorithm, request.nameMode);
  const signed = client.attributes['saml.server.signature'] !== 'false';
  const xml = response(
    tokens,
    encryptAssertion(encryption, body),
    request,
    undefined,
    signed ? keyExtension(tokens, request, certificate) : '',
  );
  if (request.artifact) return prepareArtifact(tokens, client, request, xml, session);
  return prepareSaml(tokens, request, xml, certificate, signed, client.webOrigins);
}

export async function finishSamlLogout(
  tokens: Tokens,
  reply: FastifyReply,
  client: Client,
  logout: SamlLogout,
) {
  const certificate = await realmCertificate(tokens);
  const xml = `<samlp:LogoutResponse ${namespaces} ID="${id()}" Version="2.0" IssueInstant="${timestamp(now())}" Destination="${x(logout.destination)}" InResponseTo="${x(logout.requestId)}"><saml:Issuer>${x(tokens.issuer)}</saml:Issuer>${keyExtension(tokens, logout, certificate)}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>`;
  const send = logout.artifact
    ? await prepareArtifact(tokens, client, logout, xml)
    : prepareSaml(tokens, logout, xml, certificate);
  return send(reply);
}
