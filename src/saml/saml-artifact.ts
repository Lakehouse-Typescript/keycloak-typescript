import { validatedUser } from '../ldap/ldap-validation.js';
import { samlVerifier } from './saml-key-source.js';
import { samlSource } from './saml-source.js';
import { randomBytes, randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Element } from '@xmldom/xmldom';
import { escape as x } from '../browser/browser-page.js';
import { digest, fail, HttpError, now } from '../http.js';
import { remoteDocument } from '../providers/remote-document.js';
import { Directory, realmByName, type Client } from '../model.js';
import { Tokens, type Session } from '../oidc/tokens.js';
import { settings } from './saml-request.js';
import { assertion, child, ds, protocol, realmCertificate, sign } from './saml-xml.js';

import { envelope, soapMessage } from './saml-soap.js';
const kind = 'saml-artifact';
const status = 'urn:oasis:names:tc:SAML:2.0:status:';
const namespaces = `xmlns:samlp="${protocol}" xmlns:saml="${assertion}"`;
function prefix(issuer: string) {
  // The SAML type 0x0004 source identifier is SHA-1 of the entity ID. The endpoint index is zero.
  return Buffer.concat([Buffer.from([0, 4, 0, 0]), samlSource(issuer)]);
}
function checkArtifact(value: string, issuer: string) {
  if (!/^[A-Za-z0-9+/]{59}=$/.test(value)) fail(400, 'Invalid SAML artifact');
  const data = Buffer.from(value, 'base64');
  if (data.toString('base64') !== value || !data.subarray(0, 24).equals(prefix(issuer)))
    fail(400, 'Invalid SAML artifact');
}
interface Pending {
  clientId: string;
  version: string;
  sessionId?: string;
  xml: string;
}
export async function storeArtifact(tokens: Tokens, client: Client, xml: string, session?: Session) {
  const value = Buffer.concat([prefix(tokens.issuer), randomBytes(20)]).toString('base64');
  const payload: Pending = {
    clientId: client.id,
    version: settings(client, tokens),
    xml,
    ...(session ? { sessionId: session.id } : {}),
  };
  await tokens.db('tickets').insert({
    realm: tokens.realm.id,
    kind,
    user_id: session?.user_id ?? null,
    hash: digest(value),
    expires: now() + tokens.realm.accessCodeLifespan,
    payload: JSON.stringify(payload),
  });
  return value;
}

function text(root: Element, ns: string, name: string) {
  const node = child(root, ns, name);
  if (!node?.textContent || Array.from(node.childNodes).some((n) => n.nodeType !== 3 && n.nodeType !== 4))
    fail(400, 'Invalid SAML ' + name);
  return node.textContent;
}
export function artifactResolve(entity: string, destination: string | undefined, artifact: string) {
  const id = 'ID_' + randomUUID();
  const xml = `<samlp:ArtifactResolve ${namespaces} ID="${id}" Version="2.0" IssueInstant="${new Date().toISOString()}"${destination ? ' Destination="' + x(destination) + '"' : ''}><saml:Issuer>${x(entity)}</saml:Issuer><samlp:Artifact>${artifact}</samlp:Artifact></samlp:ArtifactResolve>`;
  return { id, xml };
}
function artifactResponse(issuer: string, id: string, body = '', code = 'Success') {
  return `<samlp:ArtifactResponse ${namespaces} ID="ID_${randomUUID()}" Version="2.0" IssueInstant="${new Date().toISOString()}" InResponseTo="${x(id)}"><saml:Issuer>${x(issuer)}</saml:Issuer><samlp:Status><samlp:StatusCode Value="${status}${code}"/></samlp:Status>${body}</samlp:ArtifactResponse>`;
}
async function resolve(tokens: Tokens, original: Element, id: string) {
  const entity = text(original, assertion, 'Issuer');
  const client = await tokens.dir.byName('client', entity);
  if (!client?.enabled || client.protocol !== 'saml' || !client.standardFlowEnabled) return;
  const a = client.attributes;
  const request =
    a['saml.client.signature'] !== 'false' || child(original, ds, 'Signature')
      ? await samlVerifier(tokens, client).post(original.toString(), original)
      : original;
  const time = Date.parse(request.getAttribute('IssueInstant') ?? '');
  const destination = request.getAttribute('Destination');
  if (
    request.getAttribute('ID') !== id ||
    request.getAttribute('Version') !== '2.0' ||
    text(request, assertion, 'Issuer') !== entity ||
    (destination !== null && destination !== tokens.issuer + '/protocol/saml/resolve') ||
    !Number.isFinite(time) ||
    time < Date.now() - 300000 ||
    time > Date.now() + 60000
  )
    return;
  const value = text(request, protocol, 'Artifact');
  checkArtifact(value, tokens.issuer);
  const where = { realm: tokens.realm.id, kind, hash: digest(value) };
  return tokens.db.transaction(async (tx) => {
    const row = await tx('tickets').where(where).where('expires', '>', now()).forUpdate().first('payload');
    if (!row) return;
    const pending: Pending = JSON.parse(row.payload);
    if (pending.clientId !== client.id || pending.version !== settings(client, tokens)) return;
    const current = new Tokens(new Directory(tx, tokens.realm), tokens.issuer);
    const registered = await current.dir.get('client', pending.clientId);
    if (
      !registered.enabled ||
      !registered.standardFlowEnabled ||
      registered.protocol !== 'saml' ||
      settings(registered, current) !== pending.version
    )
      return;
    if (pending.sessionId) {
      const session = await current.session(pending.sessionId);
      if (
        !session ||
        session.client_id !== client.id ||
        !(await validatedUser(current.dir, await current.dir.get('user', session.user_id)))?.enabled
      )
        return;
    }
    const xml = artifactResponse(tokens.issuer, id, pending.xml);
    const signed =
      a['saml.server.signature'] === 'false'
        ? xml
        : sign(
            current,
            xml,
            await realmCertificate(current),
            a['saml.signature.algorithm'],
            a['saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer'],
          );
    // A competing worker must win the same conditional delete before it can return the assertion.
    if (await tx('tickets').where(where).where('expires', '>', now()).del()) return signed;
  });
}
async function resolveEnvelope(tokens: Tokens, xml: string) {
  const request = soapMessage(xml, 'ArtifactResolve');
  const id = request.getAttribute('ID');
  if (!id || !/^[a-zA-Z_][\w.\-]{0,254}$/.test(id)) fail(400, 'Invalid ArtifactResolve identifier');
  try {
    const result = await resolve(tokens, request, id);
    return envelope(result ?? artifactResponse(tokens.issuer, id));
  } catch (e) {
    if (!(e instanceof HttpError) || e.status >= 500) throw e;
    return envelope(artifactResponse(tokens.issuer, id, '', 'RequestDenied'));
  }
}
export async function artifactService(tokens: Tokens, req: FastifyRequest, reply: FastifyReply) {
  if (
    typeof req.body !== 'string' ||
    !['application/soap+xml', 'text/xml'].includes(
      req.headers['content-type']?.split(';')[0]?.trim().toLowerCase() ?? '',
    )
  )
    fail(415, 'Expected SOAP XML');
  reply.type('text/xml; charset=utf-8');
  try {
    return reply.send(await resolveEnvelope(tokens, req.body));
  } catch (e) {
    if (!(e instanceof HttpError) || e.status >= 500) throw e;
    return reply
      .code(500)
      .send(
        envelope(
          '<soap:Fault><faultcode>soap:Client</faultcode><faultstring>Invalid SAML artifact request</faultstring></soap:Fault>',
        ),
      );
  }
}

export async function fetchArtifact(
  tokens: Tokens,
  resolver: URL,
  issuer: string,
  entity: string,
  value: string,
  c: Record<string, string>,
) {
  checkArtifact(value, issuer);
  const { id, xml } = artifactResolve(entity, resolver.href, value);
  const request = envelope(
    c.wantAuthnRequestsSigned === 'true'
      ? sign(
          tokens,
          xml,
          await realmCertificate(tokens),
          c.signatureAlgorithm,
          c.xmlSigKeyInfoKeyNameTransformer,
        )
      : xml,
  );
  let result: string;
  if (resolver.origin === new URL(tokens.issuer).origin) {
    let name: string;
    try {
      name = decodeURIComponent(resolver.pathname.split('/')[2]!);
    } catch {
      return fail(400, 'Invalid local SAML issuer');
    }
    const realm = await realmByName(tokens.db, name);
    if (!realm?.enabled || issuer !== resolver.origin + '/realms/' + encodeURIComponent(name))
      fail(400, 'Invalid local SAML issuer');
    result = await resolveEnvelope(
      new Tokens(
        new Directory(tokens.db, realm),
        issuer,
        undefined,
        tokens.identityProviderOrigins,
        tokens.clientJwksOrigins,
      ),
      request,
    );
  } else {
    try {
      result = await remoteDocument(
        resolver,
        tokens.identityProviderOrigins,
        'text/xml, application/soap+xml',
        request,
      );
    } catch {
      return fail(400, 'Unable to resolve SAML artifact');
    }
  }
  return { id, message: soapMessage(result, 'ArtifactResponse') };
}
