import { samlVerifier } from './saml-key-source.js';
import type { Element } from '@xmldom/xmldom';
import type { Client } from '../model.js';
import type { Tokens } from '../oidc/tokens.js';
import { fail, now } from '../http.js';
import { remoteDocument } from '../providers/remote-document.js';
import { artifactResolve } from './saml-artifact.js';
import { settings } from './saml-request.js';
import { envelope, soapMessage } from './saml-soap.js';
import { samlSource } from './saml-source.js';
import { assertion, child, ds, protocol, realmCertificate, sign } from './saml-xml.js';
import { reserveProof } from '../sessions/tickets.js';

export interface ResolvedSaml {
  client: Client;
  message: Element;
}

function invalid(): never {
  fail(400, 'Invalid service provider artifact');
}
export function artifactSource(value: string) {
  if (!/^[A-Za-z0-9+/]{59}=$/.test(value)) invalid();
  const bytes = Buffer.from(value, 'base64');
  if (bytes.toString('base64') !== value || bytes.readUInt16BE(0) !== 4) invalid();
  // Keycloak has one registered resolver per service provider, independent of the endpoint index.
  return bytes.subarray(4, 24).toString('hex');
}

async function payload(tokens: Tokens, xml: string, id: string, client: Client) {
  const original = soapMessage(xml, 'ArtifactResponse');
  let verifier: ReturnType<typeof samlVerifier> | undefined;
  const keys = () => (verifier ??= samlVerifier(tokens, client));
  const signed = child(original, ds, 'Signature');
  const root = signed ? await keys().element(original.toString(), original) : original;
  const instant = Date.parse(root.getAttribute('IssueInstant') ?? '');
  const status = child(root, protocol, 'Status');
  if (
    !root.getAttribute('ID') ||
    root.getAttribute('InResponseTo') !== id ||
    root.getAttribute('Version') !== '2.0' ||
    (root.hasAttribute('Destination') &&
      root.getAttribute('Destination') !== tokens.issuer + '/protocol/saml') ||
    !Number.isFinite(instant) ||
    instant < Date.now() - 300000 ||
    instant > Date.now() + 60000 ||
    child(root, assertion, 'Issuer')?.textContent !== client.clientId ||
    !status ||
    child(status, protocol, 'StatusCode')?.getAttribute('Value') !==
      'urn:oasis:names:tc:SAML:2.0:status:Success'
  )
    invalid();

  const messages = Array.from(root.childNodes).filter(
    (n): n is Element =>
      n.nodeType === 1 && n.namespaceURI === protocol && n !== status && n.localName !== 'Extensions',
  );
  let message = messages[0];
  if (
    messages.length !== 1 ||
    !message ||
    !['AuthnRequest', 'LogoutRequest', 'LogoutResponse'].includes(message.localName ?? '')
  )
    invalid();
  if (child(message, ds, 'Signature')) message = await keys().post(message.toString(), message);
  else if (message.localName === 'LogoutRequest' || client.attributes['saml.client.signature'] !== 'false')
    invalid();
  if (child(message, assertion, 'Issuer')?.textContent !== client.clientId) invalid();
  return message;
}

export async function resolveClientArtifact(
  tokens: Tokens,
  value: string,
  source: string,
): Promise<ResolvedSaml> {
  const row = await tokens.db('saml_sources').where({ realm: tokens.realm.id, source }).first('client_id');
  if (!row) invalid();
  const client = await tokens.dir.get('client', row.client_id);
  if (
    !client.enabled ||
    !client.standardFlowEnabled ||
    client.protocol !== 'saml' ||
    samlSource(client.clientId).toString('hex') !== source
  )
    invalid();
  const a = client.attributes;
  const resolver = URL.parse(a.saml_artifact_resolution_service_url ?? '');
  if (!resolver || !tokens.clientRequestOrigins.has(resolver.origin)) invalid();
  if (
    !(await reserveProof(
      tokens,
      'saml-incoming',
      [value],
      now() + Math.max(365, tokens.realm.accessCodeLifespan),
    ))
  )
    invalid();

  // Match the Keycloak IdP's ArtifactResolve issuer for an application-hosted resolver.
  const { id, xml } = artifactResolve(client.clientId, undefined, value);
  const request =
    a['saml.server.signature'] === 'false'
      ? xml
      : sign(
          tokens,
          xml,
          await realmCertificate(tokens),
          a['saml.signature.algorithm'],
          a['saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer'],
        );
  let result: string;
  try {
    result = await remoteDocument(
      resolver,
      tokens.clientRequestOrigins,
      'text/xml, application/soap+xml',
      envelope(request),
    );
  } catch {
    return invalid();
  }
  const current = await tokens.dir.byName('client', client.clientId);
  if (
    !current?.enabled ||
    !current.standardFlowEnabled ||
    settings(current, tokens) !== settings(client, tokens)
  )
    invalid();
  return { client: current, message: await payload(tokens, result, id, current) };
}
