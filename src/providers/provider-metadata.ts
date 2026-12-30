import { federation } from '../broker/federated-config.js';
import { randomUUID, X509Certificate } from 'node:crypto';
import { reloadSamlKeys } from '../saml/saml-key-source.js';
import { brokerMappers } from '../broker/broker-mappers.js';
import { attributeServiceIndex, cacheDuration } from '../saml/saml-descriptor-settings.js';
import { escape } from '../browser/browser-page.js';
import { validProviderUrl } from './provider-url.js';
import { uploadPublicCertificate } from '../clients/client-certificates.js';
import { providerSigningKeys } from '../broker/broker-keys.js';
import { fail, now, object, string } from '../http.js';
import { Directory, realmByName } from '../model.js';
import { providerKeyCache } from './provider-key-cache.js';
import type { Provider } from './providers.js';
import { publicKeys } from '../realm/realm-keys.js';
import { maxSize, remoteDocument } from './remote-document.js';
import { encryptionDescriptors } from '../saml/saml-encryption.js';
import { samlMetadata, signingDescriptors } from '../saml/saml.js';
import {
  assertion,
  children,
  ds,
  formats,
  metadata,
  parse,
  postBinding,
  protocol,
  redirectBinding,
  realmCertificate,
  sign,
} from '../saml/saml-xml.js';
import { Tokens } from '../oidc/tokens.js';

type Settings = Record<string, string>;
function endpoint(value: unknown, origin?: string) {
  const address = string(value, 'metadata endpoint', 8192);
  if (!URL.canParse(address)) fail(400, 'Invalid provider URL');
  const url = new URL(address);
  if (!validProviderUrl(url) || (origin && url.origin !== origin)) fail(400, 'Invalid provider endpoint');
  return url;
}

const paths = {
  oidc: '/.well-known/openid-configuration',
  saml: '/protocol/saml/descriptor',
  keys: '/protocol/openid-connect/certs',
};
async function documentFor(tokens: Tokens, url: URL, type: keyof typeof paths) {
  if (url.origin !== new URL(tokens.issuer).origin) {
    try {
      return await remoteDocument(
        url,
        tokens.identityProviderOrigins,
        type === 'saml'
          ? 'application/samlmetadata+xml, application/xml'
          : 'application/json, application/jwk-set+json',
      );
    } catch {
      fail(400, 'Unable to read provider metadata');
    }
  }
  // A request to our own HTTP listener could wait on the transaction serving this import.
  const match = /^\/realms\/([^/]+)(\/.*)$/.exec(url.pathname);
  if (!match || match[2] !== paths[type]) fail(400, 'Unknown local metadata endpoint');
  let name: string;
  try {
    name = decodeURIComponent(match[1]!);
  } catch {
    fail(400, 'Invalid realm name');
  }
  const realm = await realmByName(tokens.db, name);
  if (!realm?.enabled) fail(400, 'Unknown metadata realm');
  if (type === 'keys') return JSON.stringify({ keys: publicKeys(realm) });
  const issuer = url.origin + '/realms/' + encodeURIComponent(name);
  const dir = new Directory(tokens.db, realm);
  if (type === 'saml') return samlMetadata(new Tokens(dir, issuer));
  const { metadata } = await import('../oidc/oidc.js');
  return JSON.stringify(
    metadata(
      issuer,
      (await dir.list('scope')).filter((s) => s.protocol === 'openid-connect').map((s) => s.name),
    ),
  );
}

export async function localKeyDescriptor(tokens: Tokens, url: URL, idp: boolean) {
  if (idp) return documentFor(tokens, url, 'saml');
  const parts = url.pathname.split('/');
  const realm = await realmByName(tokens.db, decodeURIComponent(parts[2]!));
  if (!realm?.enabled) fail(400, 'Invalid broker realm');
  const dir = new Directory(tokens.db, realm);
  const { providerByAlias } = await import('./providers.js');
  const provider = await providerByAlias(dir, decodeURIComponent(parts[4]!));
  if (!provider?.enabled || provider.providerId !== 'saml') fail(400, 'Unknown SAML provider');
  return brokerDescriptor(
    new Tokens(dir, url.origin + '/realms/' + encodeURIComponent(realm.realm)),
    provider,
  );
}

export async function reloadProviderKeys(tokens: Tokens, p: Provider) {
  const c = p.config;
  if (p.providerId === 'saml') return reloadSamlKeys(tokens, p);
  if (c.useJwksUrl !== 'true' || !c.jwksUrl) return false;
  try {
    const issuer = c.issuer ? endpoint(c.issuer) : undefined;
    const clusterKeys =
      p.providerId === 'kubernetes' && c.issuer
        ? await federation(tokens.db).clusters.keys(tokens.realm.realm, c.issuer, c.jwksUrl)
        : undefined;
    const url = endpoint(c.jwksUrl, clusterKeys === undefined ? issuer?.origin : undefined);
    if (issuer && url.origin === new URL(tokens.issuer).origin && url.href !== issuer.href + paths.keys)
      return false;
    const keys = providerSigningKeys(clusterKeys ?? (await documentFor(tokens, url, 'keys')));
    if (!keys.length) return false;
    providerKeyCache(tokens, p, url.href, { jwks: { keys }, uat: now() });
    return true;
  } catch {
    return false;
  }
}

export async function providerCertificate(dir: Directory, body: unknown) {
  const info = await uploadPublicCertificate(dir, body);
  if (!info.certificate) return info;
  const cert = new X509Certificate(Buffer.from(info.certificate, 'base64'));
  return {
    certificate: info.certificate,
    publicKey: cert.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
  };
}

function oidcSettings(text: string, origin?: string) {
  let data: Record<string, unknown>;
  try {
    data = object(JSON.parse(text));
  } catch {
    fail(400, 'Invalid OpenID Connect metadata');
  }
  const result: Settings = {};
  if (data.issuer != null) origin = endpoint(data.issuer, origin).origin;
  for (const [field, key] of Object.entries({
    issuer: 'issuer',
    authorization_endpoint: 'authorizationUrl',
    token_endpoint: 'tokenUrl',
    userinfo_endpoint: 'userInfoUrl',
    jwks_uri: 'jwksUrl',
    end_session_endpoint: 'logoutUrl',
    introspection_endpoint: 'tokenIntrospectionUrl',
  })) {
    const value = data[field];
    if (value == null) continue;
    endpoint(value, origin);
    result[key] = String(value);
  }
  if (result.jwksUrl) result.validateSignature = result.useJwksUrl = 'true';
  return result;
}

function samlSettings(text: string) {
  const root = parse(text);
  if (
    root.namespaceURI !== metadata ||
    !['EntityDescriptor', 'EntitiesDescriptor'].includes(root.localName ?? '')
  )
    fail(400, 'Invalid SAML metadata');
  const entities =
    root.localName === 'EntityDescriptor' ? [root] : children(root, metadata, 'EntityDescriptor');
  const entity = entities.find((e) => children(e, metadata, 'IDPSSODescriptor').length);
  const idp = entity && children(entity, metadata, 'IDPSSODescriptor')[0];
  if (!entity || !idp) fail(400, 'Missing SAML identity provider');
  const service = (name: string, preferPost = true) => {
    const entries = children(idp, metadata, name);
    return (preferPost ? [postBinding, redirectBinding] : [redirectBinding, postBinding])
      .map((b) => entries.find((e) => e.getAttribute('Binding') === b))
      .find(Boolean);
  };
  const sso = service('SingleSignOnService');
  if (!sso) fail(400, 'Missing SAML sign-in service');
  const post = sso.getAttribute('Binding') === postBinding;
  const logout = service('SingleLogoutService', post);
  const artifact = children(idp, metadata, 'ArtifactResolutionService')[0];
  const names = children(idp, metadata, 'NameIDFormat')
    .map((n) => n.textContent?.trim())
    .filter(Boolean);
  const result: Settings = {
    idpEntityId: string(entity.getAttribute('entityID'), 'entityID', 8192),
    singleSignOnServiceUrl: endpoint(sso.getAttribute('Location')).href,
    wantAuthnRequestsSigned: String(
      ['1', 'true'].includes(idp.getAttribute('WantAuthnRequestsSigned') ?? ''),
    ),
    postBindingResponse: String(post),
    postBindingAuthnRequest: String(post),
    postBindingLogout: String(logout?.getAttribute('Binding') === postBinding),
    enabledFromMetadata: 'true',
    loginHint: 'false',
    addExtensionsElementWithKeyInfo: 'false',
    artifactBindingResponse: 'false',
    validateSignature: 'false',
  };
  if (names[0])
    result.nameIDPolicyFormat = names.includes(formats.persistent) ? formats.persistent : names[0];
  if (logout) result.singleLogoutServiceUrl = endpoint(logout.getAttribute('Location')).href;
  if (artifact) result.artifactResolutionServiceUrl = endpoint(artifact.getAttribute('Location')).href;
  const certs = new Set<string>();
  for (const key of children(idp, metadata, 'KeyDescriptor')) {
    if (key.getAttribute('use') === 'encryption') continue;
    const certificate = key.getElementsByTagNameNS(ds, 'X509Certificate')[0]?.textContent;
    if (!certificate) continue;
    try {
      certs.add(new X509Certificate(Buffer.from(certificate, 'base64')).raw.toString('base64'));
    } catch {
      fail(400, 'Invalid SAML signing certificate');
    }
  }
  if (certs.size) {
    result.signingCertificate = [...certs].join(',');
    result.validateSignature = 'true';
  }
  return result;
}

export async function providerImport(tokens: Tokens, body: unknown) {
  const form = body instanceof FormData ? body : undefined;
  if (form)
    for (const name of new Set(form.keys()))
      if (form.getAll(name).length !== 1) fail(400, 'Duplicate metadata field');
  const data = form ? Object.fromEntries(form) : object(body);
  const type = string(data.providerId, 'providerId');
  if (!['oidc', 'keycloak-oidc', 'saml'].includes(type)) fail(400, 'Unsupported identity provider');
  const file = form?.get('file');
  if (file != null && data.fromUrl != null) fail(400, 'Expected one metadata source');
  const url = file == null ? endpoint(data.fromUrl) : undefined;
  const text = url
    ? await documentFor(tokens, url, type === 'saml' ? 'saml' : 'oidc')
    : typeof file === 'string'
      ? file
      : await file!.text();
  if (Buffer.byteLength(text) > maxSize) fail(400, 'Metadata document too large');
  const result = type === 'saml' ? samlSettings(text) : oidcSettings(text, url?.origin);
  if (url) result.metadataDescriptorUrl = url.href;
  return result;
}

async function attributeService(tokens: Tokens, p: Provider) {
  const attributes: { name: string; friendly: string; format: string }[] = [];
  for (const mapper of await brokerMappers(tokens.dir, p)) {
    const type = mapper.identityProviderMapper;
    const xpath = type === 'saml-xpath-attribute-idp-mapper';
    const user = type === 'saml-user-attribute-idp-mapper';
    if (!xpath && !user && type !== 'saml-role-idp-mapper') continue;
    const name = mapper.config['attribute.name'] ?? '';
    const friendly = mapper.config['attribute.friendly.name'] ?? '';
    if (!name && !friendly) continue;
    if (
      !xpath &&
      attributes.some(
        (a) =>
          (!name || a.name.toLowerCase() === name.toLowerCase()) &&
          (!friendly || a.friendly.toLowerCase() === friendly.toLowerCase()),
      )
    )
      continue;
    const format = user ? mapper.config['attribute.name.format'] : undefined;
    attributes.push({
      name,
      friendly,
      format:
        format === 'ATTRIBUTE_FORMAT_URI'
          ? 'uri'
          : format === 'ATTRIBUTE_FORMAT_UNSPECIFIED'
            ? 'unspecified'
            : 'basic',
    });
  }
  if (!attributes.length) return '';
  const index = attributeServiceIndex(p.config.attributeConsumingServiceIndex) ?? 1;
  const service = p.config.attributeConsumingServiceName ?? tokens.realm.displayName ?? tokens.realm.realm;
  const locale = tokens.realm.defaultLocale ?? 'en';
  const requested = attributes
    .map(
      ({ name, friendly, format }) =>
        `<md:RequestedAttribute${name ? ' Name="' + escape(name) + '"' : ''} NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:${format}"${friendly ? ' FriendlyName="' + escape(friendly) + '"' : ''}/>`,
    )
    .join('');
  return `<md:AttributeConsumingService index="${index}" isDefault="true"><md:ServiceName xml:lang="${escape(locale)}">${escape(service)}</md:ServiceName>${requested}</md:AttributeConsumingService>`;
}

export async function brokerDescriptor(tokens: Tokens, p: Provider) {
  const c = p.config;
  const location = escape(tokens.issuer + '/broker/' + encodeURIComponent(p.alias) + '/endpoint');
  const signed = c.wantAuthnRequestsSigned === 'true';
  const bindings = (post?: string) =>
    post === 'true' ? [postBinding, redirectBinding] : [redirectBinding, postBinding];
  const logout = bindings(c.postBindingLogout)
    .map((b) => `<md:SingleLogoutService Binding="${b}" Location="${location}"/>`)
    .join('');
  const consumers = [...bindings(c.postBindingResponse), 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact']
    .map(
      (b, i) =>
        `<md:AssertionConsumerService Binding="${b}" Location="${location}" index="${i + 1}"${i === 0 ? ' isDefault="true"' : ''}/>`,
    )
    .join('');
  const duration = cacheDuration(c.descriptorCacheSeconds, true);
  const xml = `<md:EntityDescriptor xmlns:md="${metadata}" xmlns:saml="${assertion}" xmlns:ds="${ds}" entityID="${escape(c.entityId || tokens.issuer)}" ID="ID_${randomUUID()}"${duration}><md:SPSSODescriptor protocolSupportEnumeration="${protocol}" AuthnRequestsSigned="${signed}" WantAssertionsSigned="${c.wantAssertionsSigned === 'true'}">${signed ? await signingDescriptors(tokens) : ''}${c.wantAssertionsEncrypted === 'true' ? encryptionDescriptors(tokens.realm) : ''}${logout}<md:NameIDFormat>${escape(c.nameIDPolicyFormat || '')}</md:NameIDFormat>${consumers}${await attributeService(tokens, p)}</md:SPSSODescriptor></md:EntityDescriptor>`;
  return c.signSpMetadata === 'true'
    ? sign(
        tokens,
        xml,
        await realmCertificate(tokens),
        c.signatureAlgorithm,
        c.xmlSigKeyInfoKeyNameTransformer ?? 'NONE',
        'descriptor',
      )
    : xml;
}
