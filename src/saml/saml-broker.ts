import { samlVerifier } from './saml-key-source.js';
import { attributeServiceIndex } from './saml-descriptor-settings.js';
import { fetchArtifact } from './saml-artifact.js';
import { signatureMethod } from './saml-signatures.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Element } from '@xmldom/xmldom';
import { validProviderUrl } from '../providers/provider-url.js';
import { escape as x } from '../browser/browser-page.js';
import { fail, string } from '../http.js';
import type { Provider } from '../providers/providers.js';
import { submitSaml } from './saml.js';
import { decryptAssertion } from './saml-encryption.js';
import { decodeSaml } from './saml-request.js';
import {
  artifactBinding,
  assertion,
  child,
  ds,
  formats,
  parse,
  postBinding,
  protocol,
  realmCertificate,
  redirectBinding,
  sign,
  samlRedirect,
} from './saml-xml.js';
import type { Tokens } from '../oidc/tokens.js';

export function samlProvider(tokens: Tokens, p: Provider) {
  const c = p.config;
  const issuer = string(c.idpEntityId, 'SAML identity provider', 8192);
  const entity = string(c.entityId || tokens.issuer, 'SAML entity', 8192);
  const endpoint = string(c.singleSignOnServiceUrl, 'SAML login service', 8192);
  if (!URL.canParse(endpoint) || issuer === tokens.issuer || issuer === entity)
    fail(400, 'Invalid SAML provider');
  const url = new URL(endpoint);
  const local = url.origin === new URL(tokens.issuer).origin;
  if (
    !validProviderUrl(url) ||
    (local
      ? !/^\/realms\/[^/]+\/protocol\/saml$/.test(url.pathname) || endpoint !== issuer + '/protocol/saml'
      : !tokens.identityProviderOrigins.has(url.origin))
  )
    fail(400, 'Invalid SAML provider origin');
  const principal = c.principalType || 'SUBJECT';
  if (
    !['SUBJECT', 'ATTRIBUTE', 'FRIENDLY_ATTRIBUTE'].includes(principal) ||
    (principal !== 'SUBJECT' && !c.principalAttribute) ||
    (principal === 'SUBJECT' && c.nameIDPolicyFormat === formats.transient) ||
    (c.wantAssertionsEncrypted !== undefined && !['true', 'false'].includes(c.wantAssertionsEncrypted)) ||
    (c.artifactBindingResponse !== undefined && !['false', 'true'].includes(c.artifactBindingResponse))
  )
    fail(400, 'Unsupported SAML provider settings');
  let resolver: URL | undefined;
  if (c.artifactBindingResponse === 'true') {
    const address = string(c.artifactResolutionServiceUrl, 'SAML artifact resolution service', 8192);
    resolver = URL.parse(address) ?? undefined;
    if (
      !resolver ||
      !validProviderUrl(resolver) ||
      (resolver.origin === new URL(tokens.issuer).origin
        ? !local || address !== issuer + '/protocol/saml/resolve'
        : !tokens.identityProviderOrigins.has(resolver.origin))
    )
      fail(400, 'Invalid SAML artifact resolution service');
  }
  signatureMethod(c.signatureAlgorithm);
  const verifier = samlVerifier(tokens, p);
  return {
    issuer,
    resolver,
    entity,
    endpoint,
    principal,
    verifier,
    callback: tokens.issuer + '/broker/' + encodeURIComponent(p.alias) + '/endpoint',
  };
}

export async function requestSaml(
  tokens: Tokens,
  reply: FastifyReply,
  p: Provider,
  relay: string,
  id: string,
) {
  const { endpoint, entity, callback } = samlProvider(tokens, p);
  const c = p.config;
  const binding =
    c.artifactBindingResponse === 'true'
      ? artifactBinding
      : c.postBindingResponse === 'false'
        ? redirectBinding
        : postBinding;
  const policy = c.nameIDPolicyFormat
    ? `<samlp:NameIDPolicy Format="${x(c.nameIDPolicyFormat)}" AllowCreate="${c.allowCreate !== 'false'}"/>`
    : '';
  const index = attributeServiceIndex(c.attributeConsumingServiceIndex);
  const service = index === undefined ? '' : ' AttributeConsumingServiceIndex="' + index + '"';
  const xml = `<samlp:AuthnRequest xmlns:samlp="${protocol}" xmlns:saml="${assertion}" ID="${x(id)}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${x(endpoint)}" AssertionConsumerServiceURL="${x(callback)}" ProtocolBinding="${binding}"${service} ForceAuthn="${c.forceAuthn === 'true'}"><saml:Issuer>${x(entity)}</saml:Issuer>${policy}</samlp:AuthnRequest>`;
  const signed = c.wantAuthnRequestsSigned === 'true';
  if (c.postBindingAuthnRequest === 'true') {
    return submitSaml(
      reply,
      { destination: endpoint, relay },
      signed
        ? sign(
            tokens,
            xml,
            await realmCertificate(tokens),
            c.signatureAlgorithm,
            c.xmlSigKeyInfoKeyNameTransformer,
          )
        : xml,
      'SAMLRequest',
    );
  }
  if (signed) await realmCertificate(tokens);
  return reply.redirect(
    samlRedirect(
      tokens,
      endpoint,
      'SAMLRequest',
      xml,
      relay,
      signed ? (c.signatureAlgorithm ?? 'RSA_SHA256') : undefined,
    ),
    302,
  );
}

function children(root: Element, name: string) {
  return Array.from(root.childNodes).filter(
    (node): node is Element =>
      node.nodeType === 1 && node.namespaceURI === assertion && node.localName === name,
  );
}
function required(root: Element, name: string, namespace = assertion) {
  return child(root, namespace, name) ?? fail(400, 'Missing SAML ' + name);
}
function simple(root: Element) {
  if (Array.from(root.childNodes).some((node) => node.nodeType !== 3 && node.nodeType !== 4))
    fail(400, 'Expected simple SAML text');
  return root.textContent || '';
}
function instant(node: Element, key: string) {
  const value = node.getAttribute(key) || '';
  const time = Date.parse(value);
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(value) || !Number.isFinite(time))
    fail(400, 'Invalid SAML timestamp');
  return time;
}
function checkMessage(node: Element, name: string, namespace: string, issuer: string, now: number) {
  const issued = instant(node, 'IssueInstant');
  if (
    node.localName !== name ||
    node.namespaceURI !== namespace ||
    node.getAttribute('Version') !== '2.0' ||
    !/^[a-zA-Z_][\w.\-]{0,254}$/.test(node.getAttribute('ID') || '') ||
    simple(required(node, 'Issuer')) !== issuer ||
    issued > now + 60000 ||
    issued < now - 300000
  )
    fail(400, 'Invalid SAML message');
}
function checkConditions(node: Element, now: number) {
  if (
    instant(node, 'NotOnOrAfter') <= now ||
    (node.hasAttribute('NotBefore') && instant(node, 'NotBefore') > now)
  )
    fail(400, 'SAML assertion is outside its validity period');
}

export async function samlIdentity(
  tokens: Tokens,
  p: Provider,
  req: FastifyRequest,
  fields: Record<string, string>,
  id: string,
) {
  const { verifier, issuer, entity, callback, principal, resolver } = samlProvider(tokens, p);
  const artifact = fields.SAMLart;
  const post = req.method === 'POST';
  const detached = fields.Signature !== undefined || fields.SigAlg !== undefined;
  if (
    (artifact !== undefined && (!resolver || detached || fields.SAMLResponse !== undefined)) ||
    (artifact === undefined && !resolver && post !== (p.config.postBindingResponse !== 'false')) ||
    (post && detached) ||
    fields.SAMLRequest !== undefined
  )
    fail(400, 'Unexpected SAML binding');
  if (detached) await verifier.redirect(req.raw.url || '', fields, 'SAMLResponse');
  let xml: string;
  if (artifact !== undefined && resolver) {
    const resolved = await fetchArtifact(tokens, resolver, issuer, entity, artifact, p.config);
    const message = await verifier.element(resolved.message.toString(), resolved.message);
    checkMessage(message, 'ArtifactResponse', protocol, issuer, Date.now());
    const status = required(required(message, 'Status', protocol), 'StatusCode', protocol);
    if (
      message.getAttribute('InResponseTo') !== resolved.id ||
      status.getAttribute('Value') !== 'urn:oasis:names:tc:SAML:2.0:status:Success' ||
      message.getElementsByTagNameNS(protocol, 'Response').length !== 1
    )
      fail(400, 'Unexpected SAML artifact response');
    xml = required(message, 'Response', protocol).toString();
  } else xml = decodeSaml(fields.SAMLResponse, post);
  const original = parse(xml);
  const embedded = !!child(original, ds, 'Signature');
  const response = embedded ? await verifier.element(xml, original) : original;
  const now = Date.now();
  checkMessage(response, 'Response', protocol, issuer, now);
  if (
    response.getAttribute('InResponseTo') !== id ||
    response.getAttribute('Destination') !== callback ||
    response.getElementsByTagNameNS(assertion, 'Assertion').length +
      response.getElementsByTagNameNS(assertion, 'EncryptedAssertion').length >
      1
  )
    fail(400, 'Unexpected SAML response');
  const status = required(required(response, 'Status', protocol), 'StatusCode', protocol);
  if (status.getAttribute('Value') !== 'urn:oasis:names:tc:SAML:2.0:status:Success') {
    if (embedded || detached) return null;
    fail(400, 'Unsigned SAML response');
  }
  if (resolver && artifact === undefined) fail(400, 'SAML artifact required');
  const wrapper = child(response, assertion, 'EncryptedAssertion');
  if (!wrapper && p.config.wantAssertionsEncrypted === 'true') fail(400, 'Encrypted assertion required');
  const decrypted = wrapper && decryptAssertion(tokens.realm, wrapper);
  let item = decrypted?.item ?? required(response, 'Assertion');
  if (child(item, ds, 'Signature')) {
    // Verify against the original namespace context. Consume only authenticated references.
    const signed = await verifier.element(
      decrypted?.xml ?? xml,
      decrypted?.item ?? required(original, 'Assertion'),
    );
    if (signed.getAttribute('ID') !== item.getAttribute('ID')) fail(400, 'Unexpected signed assertion');
    item = signed;
  } else if ((!embedded && !detached && artifact === undefined) || p.config.wantAssertionsSigned === 'true')
    fail(400, 'Signed assertion required');
  checkMessage(item, 'Assertion', assertion, issuer, now);
  const subject = required(item, 'Subject'),
    confirmation = required(subject, 'SubjectConfirmation');
  const data = required(confirmation, 'SubjectConfirmationData');
  if (
    confirmation.getAttribute('Method') !== 'urn:oasis:names:tc:SAML:2.0:cm:bearer' ||
    data.getAttribute('InResponseTo') !== id ||
    data.getAttribute('Recipient') !== callback
  )
    fail(400, 'Invalid SAML subject confirmation');
  checkConditions(data, now);
  const conditions = required(item, 'Conditions');
  checkConditions(conditions, now);
  const restrictions = children(conditions, 'AudienceRestriction');
  if (
    !restrictions.length ||
    !restrictions.every((r) => children(r, 'Audience').some((a) => simple(a) === entity)) ||
    Array.from(conditions.childNodes).some(
      (n) =>
        n.nodeType === 1 &&
        (n.namespaceURI !== assertion ||
          !['AudienceRestriction', 'OneTimeUse', 'ProxyRestriction'].includes(n.localName || '')),
    )
  )
    fail(400, 'Invalid SAML conditions');
  const auth = required(item, 'AuthnStatement');
  if (
    instant(auth, 'AuthnInstant') > now + 60000 ||
    (auth.hasAttribute('SessionNotOnOrAfter') && instant(auth, 'SessionNotOnOrAfter') <= now)
  )
    fail(400, 'Invalid SAML authentication time');
  const name = child(subject, assertion, 'NameID');
  const format = name?.getAttribute('Format');
  const attributes = children(item, 'AttributeStatement')
    .flatMap((statement) => children(statement, 'Attribute'))
    .map((node) => ({
      name: node.getAttribute('Name'),
      friendly: node.getAttribute('FriendlyName'),
      values: children(node, 'AttributeValue').map(simple),
    }));
  const principalKey = principal === 'ATTRIBUTE' ? 'name' : 'friendly';
  if (principal === 'SUBJECT' && format === formats.transient) fail(400, 'Stable SAML principal required');
  const sub = string(
    principal === 'SUBJECT'
      ? name && simple(name)
      : attributes.find((a) => a[principalKey] === p.config.principalAttribute)?.values[0],
    'SAML principal',
  );
  const email =
    attributes.find((a) => a.name === 'urn:oid:0.9.2342.19200300.100.1.3')?.values[0] ||
    (name && format === formats.email ? simple(name) : '');
  return {
    sub,
    preferred_username: sub,
    email,
    samlNameID: name && simple(name),
    samlAttributes: attributes,
  };
}
