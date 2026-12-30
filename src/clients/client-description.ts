import { jwtGrant, jwtGrantEnabled } from '../oidc/jwt-grant-config.js';
import { isPairwise, pairwiseType } from '../oidc/pairwise.js';
import { validName, requiresCertificate } from '../certificates/mtls.js';
import { clientMethods } from './client-assertion.js';
import { readClientKeys, requestSignatures } from './client-keys.js';
import { disabledFlow, responsePlan, responseTypes } from '../oidc/response-types.js';
import {
  cibaGrant,
  cibaEnabled,
  signingAlg,
  deliveryMode,
  notificationEndpoint,
} from '../oidc/ciba-config.js';
import { deviceGrant } from '../oidc/device.js';
import { fail, object, string, strings } from '../http.js';
import { type Client, type Data } from '../model.js';
import {
  child,
  children,
  ds,
  formats,
  metadata,
  parse,
  artifactBinding,
  soapBinding,
  postBinding,
  redirectBinding,
  signingCertificate,
} from '../saml/saml-xml.js';

export function registrationUri(uri: string) {
  const url = URL.parse(uri);
  if (
    !url ||
    !['http:', 'https:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    /[#*\\\s]/.test(uri) ||
    uri.length > 4096
  )
    fail(400, 'Invalid redirect URI', 'invalid_redirect_uri');
  return url;
}

function samlDescription(xml: string) {
  let root = parse(xml);
  if (root.namespaceURI === metadata && root.localName === 'EntitiesDescriptor') {
    if (child(root, metadata, 'EntitiesDescriptor')) fail(400, 'Expected one SAML entity');
    root = child(root, metadata, 'EntityDescriptor') ?? fail(400, 'Missing SAML entity');
  }
  const sp = child(root, metadata, 'SPSSODescriptor');
  if (root.namespaceURI !== metadata || root.localName !== 'EntityDescriptor' || !sp)
    fail(400, 'Expected SAML service provider metadata');
  const attributes: Record<string, string> = {
    'saml.assertion.signature': String(['true', '1'].includes(sp.getAttribute('WantAssertionsSigned') ?? '')),
    'saml.signature.algorithm': 'RSA_SHA256',
    'saml.authnstatement': 'true',
    'saml.server.signature': 'true',
    'saml.server.signature.keyinfo.ext': 'false',
  };
  const ui = 'urn:oasis:names:tc:SAML:metadata:ui';
  const extensions = child(sp, metadata, 'Extensions');
  const info = extensions && child(extensions, ui, 'UIInfo');
  if (info) {
    const logo = children(info, ui, 'Logo')[0]?.textContent?.trim();
    const policies = children(info, ui, 'PrivacyStatementURL');
    const policy = (
      policies.find((v) => v.getAttribute('xml:lang') === 'en') ?? policies[0]
    )?.textContent?.trim();
    if (logo) attributes.logoUri = registrationUri(logo).href;
    if (policy) attributes.policyUri = registrationUri(policy).href;
  }
  const protocolMappers = children(sp, metadata, 'AttributeConsumingService').flatMap((service) =>
    children(service, metadata, 'RequestedAttribute').map((attr) => {
      const friendly = attr.getAttribute('FriendlyName');
      const name = string(attr.getAttribute('Name') || friendly, 'SAML attribute name');
      const config: Record<string, string> = { 'attribute.name': name };
      if (friendly) config['friendly.name'] = friendly;
      const format = attr.getAttribute('NameFormat');
      if (format === 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri')
        config['attribute.nameformat'] = 'URI Reference';
      if (format === 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic')
        config['attribute.nameformat'] = 'Basic';
      if (format === 'urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified')
        config['attribute.nameformat'] = 'Unspecified';
      return { name, protocol: 'saml', protocolMapper: 'saml-user-attribute-mapper', config };
    }),
  );
  const redirectUris: string[] = [];
  let resolutionPriority = Infinity;
  for (const el of Array.from(sp.childNodes)) {
    if (el.nodeType !== 1 || el.namespaceURI !== metadata || !('getAttribute' in el)) continue;
    const node = el as import('@xmldom/xmldom').Element;
    if (node.localName === 'NameIDFormat') {
      const format = Object.entries(formats).find(([, uri]) => uri === node.textContent?.trim());
      if (format) attributes.saml_name_id_format ??= format[0];
    }
    if (node.localName === 'KeyDescriptor') {
      const cert = node
        .getElementsByTagNameNS(ds, 'X509Certificate')
        .item(0)
        ?.textContent?.replace(/\s/g, '');
      if (node.getAttribute('use') === 'encryption') {
        attributes['saml.encryption.certificate'] = signingCertificate(cert).raw.toString('base64');
        attributes['saml.encrypt'] = 'true';
      } else if (cert) {
        attributes['saml.signing.certificate'] ??= cert;
        attributes['saml.client.signature'] = 'true';
      }
    }
    const acs = node.localName === 'AssertionConsumerService';
    const resolver = node.localName === 'ArtifactResolutionService';
    if (!acs && !resolver && node.localName !== 'SingleLogoutService') continue;
    const binding = node.getAttribute('Binding');
    if (
      resolver
        ? binding !== soapBinding
        : binding !== postBinding &&
          binding !== redirectBinding &&
          binding !== artifactBinding &&
          (acs || binding !== soapBinding)
    )
      continue;
    const location = string(node.getAttribute('Location'), 'Location', 4096);
    registrationUri(location);
    if (resolver) {
      const raw = node.getAttribute('index') ?? '0';
      if (!/^\d+$/.test(raw) || Number(raw) > 65535) fail(400, 'Invalid artifact resolution index');
      const priority = ['1', 'true'].includes(node.getAttribute('isDefault') ?? '') ? -1 : Number(raw);
      if (priority < resolutionPriority) {
        attributes.saml_artifact_resolution_service_url = location;
        resolutionPriority = priority;
      }
      continue;
    }
    if (acs) redirectUris.push(location);
    const key =
      binding === artifactBinding
        ? acs
          ? 'saml_artifact_binding_url'
          : 'saml_single_logout_service_url_artifact'
        : (acs ? 'saml_assertion_consumer_url_' : 'saml_single_logout_service_url_') +
          (binding === postBinding ? 'post' : binding === soapBinding ? 'soap' : 'redirect');
    if (!attributes[key] || node.getAttribute('isDefault') === 'true') attributes[key] = location;
  }
  if (!redirectUris.length) fail(400, 'Missing assertion consumer service');
  return {
    clientId: string(root.getAttribute('entityID'), 'entityID'),
    redirectUris,
    protocol: 'saml',
    attributes,
    fullScopeAllowed: true,
    protocolMappers,
  };
}

const fields = {
  backchannel_token_delivery_mode: deliveryMode,
  backchannel_client_notification_endpoint: notificationEndpoint,
  backchannel_authentication_request_signing_alg: signingAlg,
  frontchannel_logout_uri: 'frontchannel.logout.url',
  backchannel_logout_uri: 'backchannel.logout.url',
  token_endpoint_auth_signing_alg: 'token.endpoint.auth.signing.alg',
  client_uri: 'clientUri',
  logo_uri: 'logoUri',
  policy_uri: 'policyUri',
  tos_uri: 'tosUri',
  request_object_signing_alg: 'request.object.signature.alg',
  request_object_encryption_alg: 'request.object.encryption.alg',
  request_object_encryption_enc: 'request.object.encryption.enc',
  authorization_signed_response_alg: 'authorization.signed.response.alg',
  authorization_encrypted_response_alg: 'authorization.encrypted.response.alg',
  authorization_encrypted_response_enc: 'authorization.encrypted.response.enc',
  id_token_signed_response_alg: 'id.token.signed.response.alg',
  userinfo_signed_response_alg: 'user.info.response.signature.alg',
  id_token_encrypted_response_alg: 'id.token.encrypted.response.alg',
  id_token_encrypted_response_enc: 'id.token.encrypted.response.enc',
  userinfo_encrypted_response_alg: 'user.info.encrypted.response.alg',
  userinfo_encrypted_response_enc: 'user.info.encrypted.response.enc',
};
export function oidcDescription(input: Data, previous?: Client): Data {
  const replacing = !!previous;
  const method = input.token_endpoint_auth_method ?? 'client_secret_basic';
  if (typeof method !== 'string' || (method !== 'none' && !clientMethods.includes(method)))
    fail(400, 'Unsupported token endpoint authentication method');
  const grants = strings(input.grant_types ?? ['authorization_code', 'refresh_token']);
  const specified = strings(input.response_types ?? []);
  const plans = specified.map((t) => responsePlan(t) ?? fail(400, 'Invalid response types'));
  const standard = plans.length
    ? plans.some((p) => !p.noCode || !p.frontChannel)
    : !grants.length || grants.includes('authorization_code');
  const implicit = plans.length ? plans.some((p) => p.frontChannel) : grants.includes('implicit');
  if (
    grants.some(
      (g) =>
        ![
          'authorization_code',
          'implicit',
          'refresh_token',
          'client_credentials',
          'password',
          deviceGrant,
          cibaGrant,
          jwtGrant,
        ].includes(g),
    )
  )
    fail(400, 'Unsupported grant type');
  if (
    (input.subject_type !== undefined &&
      input.subject_type !== 'public' &&
      input.subject_type !== 'pairwise') ||
    (input.dpop_bound_access_tokens !== undefined && typeof input.dpop_bound_access_tokens !== 'boolean') ||
    (input.tls_client_certificate_bound_access_tokens !== undefined &&
      typeof input.tls_client_certificate_bound_access_tokens !== 'boolean') ||
    Object.keys(input).some((k) => k.startsWith('tls_client_auth_san_')) ||
    (method !== 'tls_client_auth' && input.tls_client_auth_subject_dn !== undefined) ||
    (input.require_pushed_authorization_requests !== undefined &&
      typeof input.require_pushed_authorization_requests !== 'boolean')
  )
    fail(400, 'Unsupported client metadata');
  for (const key of [
    'frontchannel_logout_session_required',
    'backchannel_logout_session_required',
    'backchannel_logout_revoke_offline_tokens',
  ])
    if (input[key] !== undefined && typeof input[key] !== 'boolean') fail(400, 'Invalid logout setting');
  const attrs: Data = {
    'tls.client.certificate.bound.access.tokens': String(
      input.tls_client_certificate_bound_access_tokens ?? false,
    ),
    'dpop.bound.access.tokens': String(input.dpop_bound_access_tokens ?? false),
    'require.pushed.authorization.requests': String(input.require_pushed_authorization_requests ?? false),
    [jwtGrantEnabled]: String(grants.includes(jwtGrant)),
    [cibaEnabled]: String(grants.includes(cibaGrant)),
    'oauth2.device.authorization.grant.enabled': String(grants.includes(deviceGrant)),
    'use.refresh.tokens': String(grants.includes('refresh_token')),
    'backchannel.logout.session.required': String(input.backchannel_logout_session_required ?? true),
    'backchannel.logout.revoke.offline.tokens': String(
      input.backchannel_logout_revoke_offline_tokens ?? false,
    ),
    'frontchannel.logout.session.required': String(input.frontchannel_logout_session_required ?? false),
  };
  if (method === 'tls_client_auth') {
    const subject = string(input.tls_client_auth_subject_dn, 'tls_client_auth_subject_dn', 4096);
    if (!validName(subject)) fail(400, 'Invalid certificate subject DN');
    attrs['x509.subjectdn'] = subject;
    attrs['x509.allow.regex.pattern.comparison'] = 'false';
  } else if (replacing) attrs['x509.subjectdn'] = null;
  // PUT replaces front-channel registration. A null entry clears the previous URL during the merge.
  if (replacing && input.frontchannel_logout_uri == null) attrs['frontchannel.logout.url'] = null;
  if (method === 'client_secret_basic' || method === 'client_secret_post')
    attrs['client.secret.authentication.allowed.method'] = method;
  else if (replacing) attrs['client.secret.authentication.allowed.method'] = null;
  const pin = input.token_endpoint_auth_signing_alg;
  if (
    pin !== undefined &&
    (typeof pin !== 'string' ||
      !requestSignatures.includes(pin) ||
      (method === 'private_key_jwt' && pin.startsWith('HS')) ||
      (method === 'client_secret_jwt' && !pin.startsWith('HS')))
  )
    fail(400, 'Invalid token endpoint authentication signing algorithm');
  if (replacing && pin === undefined) attrs['token.endpoint.auth.signing.alg'] = null;
  if (input.post_logout_redirect_uris !== undefined) {
    const urls = strings(input.post_logout_redirect_uris);
    urls.forEach(registrationUri);
    attrs['post.logout.redirect.uris'] = urls.join('##');
  }
  if (input.request_uris !== undefined || replacing) {
    const urls = strings(input.request_uris ?? []);
    urls.forEach(registrationUri);
    attrs['request.uris'] = urls.length ? urls.join('##') : null;
  }
  if (input.jwks !== undefined) {
    const keys = readClientKeys(JSON.stringify(object(input.jwks)));
    if (
      method === 'private_key_jwt' &&
      !keys.some(
        (key) =>
          (!key.use || key.use === 'sig') &&
          (!key.key_ops || key.key_ops.includes('verify')) &&
          (!key.alg || (requestSignatures.includes(key.alg) && (!pin || key.alg === pin))),
      )
    )
      fail(400, 'Missing signing key');
    attrs['jwks.string'] = JSON.stringify({ keys });
    attrs['use.jwks.string'] = 'true';
  } else if (method === 'private_key_jwt') fail(400, 'Missing client public keys');
  else if (replacing) {
    attrs['jwks.string'] = null;
    attrs['use.jwks.string'] = null;
  }
  if (input.jwks_uri !== undefined) fail(400, 'Use inline public keys');
  for (const [key, name] of Object.entries(fields))
    if (input[key] !== undefined && !(key === 'frontchannel_logout_uri' && input[key] === null)) {
      const value = string(input[key], key, 4096);
      if (key.endsWith('_uri')) registrationUri(value);
      attrs[name] = value;
    }
  const result: Data = {
    protocol: 'openid-connect',
    clientAuthenticatorType:
      method === 'private_key_jwt'
        ? 'client-jwt'
        : method === 'client_secret_jwt'
          ? 'client-secret-jwt'
          : method === 'tls_client_auth'
            ? 'client-x509'
            : 'client-secret',
    redirectUris: strings(input.redirect_uris ?? []),
    publicClient: method === 'none',
    standardFlowEnabled: standard,
    implicitFlowEnabled: implicit,
    serviceAccountsEnabled: grants.includes('client_credentials'),
    directAccessGrantsEnabled: grants.includes('password'),
    authorizationServicesEnabled: false,
    frontchannelLogout: !!attrs['frontchannel.logout.url'],
    attributes: attrs,
  };
  if (input.client_uri !== undefined) result.baseUrl = input.client_uri;
  if (input.sector_identifier_uri !== undefined)
    attrs.sectorIdentifierUri = string(input.sector_identifier_uri, 'sector_identifier_uri', 4096);
  const prior = previous?.protocolMappers.find(isPairwise);
  if (input.subject_type === 'pairwise' || prior) {
    const retained = previous?.protocolMappers.filter((m) => !isPairwise(m)) ?? [];
    result.protocolMappers =
      input.subject_type === 'pairwise'
        ? [
            ...retained,
            {
              name: prior?.name ?? 'pairwise subject identifier',
              protocol: 'openid-connect',
              protocolMapper: pairwiseType,
              config:
                input.sector_identifier_uri === undefined
                  ? {}
                  : {
                      sectorIdentifierUri: string(input.sector_identifier_uri, 'sector_identifier_uri', 4096),
                    },
            },
          ]
        : retained;
  }
  if (input.client_id !== undefined) result.clientId = string(input.client_id, 'client_id');
  if (input.client_name !== undefined) result.name = string(input.client_name, 'client_name');
  if (input.scope !== undefined) {
    if (typeof input.scope !== 'string') fail(400, 'Invalid scope');
    result.optionalClientScopes = input.scope.split(/\s+/).filter(Boolean);
  }
  return result;
}

export function oidcRepresentation(client: Client, secret: string | null) {
  const a = client.attributes;
  const grants: string[] = [];
  if (client.standardFlowEnabled) grants.push('authorization_code');
  if (client.implicitFlowEnabled) grants.push('implicit');
  if (client.directAccessGrantsEnabled) grants.push('password');
  if (client.serviceAccountsEnabled) grants.push('client_credentials');
  if (a['oauth2.device.authorization.grant.enabled'] === 'true') grants.push(deviceGrant);
  if (a[jwtGrantEnabled] === 'true') grants.push(jwtGrant);
  if (a[cibaEnabled] === 'true') grants.push(cibaGrant);
  if (a['use.refresh.tokens'] !== 'false') grants.push('refresh_token');
  const pairwise = client.protocolMappers.find(isPairwise);
  const logout = a['post.logout.redirect.uris'];
  return {
    client_id: client.clientId,
    client_name: client.name,
    ...(secret &&
    client.clientAuthenticatorType !== 'client-jwt' &&
    client.clientAuthenticatorType !== 'client-x509' &&
    client.clientAuthenticatorType !== 'federated-jwt'
      ? { client_secret: secret, client_secret_expires_at: Number(a['client.secret.expiration.time'] ?? 0) }
      : {}),
    token_endpoint_auth_method:
      client.clientAuthenticatorType === 'federated-jwt'
        ? undefined
        : client.publicClient
          ? 'none'
          : client.clientAuthenticatorType === 'client-jwt'
            ? 'private_key_jwt'
            : client.clientAuthenticatorType === 'client-secret-jwt'
              ? 'client_secret_jwt'
              : client.clientAuthenticatorType === 'client-x509'
                ? 'tls_client_auth'
                : (a['client.secret.authentication.allowed.method'] ?? 'client_secret_basic'),
    redirect_uris: client.redirectUris,
    post_logout_redirect_uris: logout && logout !== '+' ? logout.split('##') : client.redirectUris,
    grant_types: grants,
    // The registration representation lists OIDC combinations. Discovery also includes OAuth token-only.
    response_types: responseTypes.filter(
      (type) => type !== 'token' && !disabledFlow(client, responsePlan(type)!),
    ),
    scope: client.optionalClientScopes.join(' '),
    subject_type: pairwise ? 'pairwise' : 'public',
    sector_identifier_uri: pairwise?.config.sectorIdentifierUri,
    request_uris: a['request.uris']?.split('##').filter(Boolean) ?? [],
    tls_client_certificate_bound_access_tokens: requiresCertificate(client),
    ...(client.clientAuthenticatorType === 'client-x509'
      ? { tls_client_auth_subject_dn: a['x509.subjectdn'] }
      : {}),
    dpop_bound_access_tokens: a['dpop.bound.access.tokens']?.toLowerCase() === 'true',
    backchannel_logout_session_required: a['backchannel.logout.session.required'] === 'true',
    backchannel_logout_revoke_offline_tokens: a['backchannel.logout.revoke.offline.tokens'] === 'true',
    frontchannel_logout_session_required:
      (a['frontchannel.logout.session.required'] ?? 'true').toLowerCase() === 'true',
    require_pushed_authorization_requests:
      a['require.pushed.authorization.requests']?.toLowerCase() === 'true',
    ...(a['jwks.string'] ? { jwks: JSON.parse(a['jwks.string']) } : {}),
    ...Object.fromEntries(Object.entries(fields).map(([key, name]) => [key, a[name]])),
  };
}
export function convertDescription(body: unknown): Data {
  if (typeof body === 'string') {
    if (body.trimStart().startsWith('<')) return samlDescription(body);
    try {
      body = JSON.parse(body);
    } catch {
      fail(400, 'Unsupported format');
    }
  }
  const input = object(body);
  if (input.clientId) return input;
  if (
    ['client_id', 'client_name', 'redirect_uris', 'grant_types', 'token_endpoint_auth_method'].some((k) =>
      Object.hasOwn(input, k),
    )
  )
    return oidcDescription(input);
  fail(400, 'Unsupported format');
}
