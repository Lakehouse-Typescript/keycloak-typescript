import { registryAuth } from '../integrations/docker.js';
import { certificateGrant } from '../certificates/x509-config.js';
import { certificateUser } from '../certificates/x509-identity.js';
import { verifyOtp } from '../authentication/otp.js';
import { validatedUser } from '../ldap/ldap-validation.js';
import { jwtGrant } from './jwt-grant-config.js';
import { authorizationGrant } from './jwt-grant.js';
import { cibaGrant } from './ciba-config.js';
import { startCiba, callbackCiba, pollCiba } from './ciba.js';
import { manageNode } from '../clients/node-management.js';
import { supportedLevels } from '../authentication/assurance.js';
import { FlowDenied } from '../browser/flow-conditions.js';
import { hasAudience } from '../authz/rpt.js';
import { lightweightToken } from './token-context.js';
import { proofRules, tokenProof, verifyProof } from './dpop.js';
import { clientMethods } from '../clients/client-assertion.js';
import { providerByAlias } from '../providers/providers.js';
import { brokerDescriptor } from '../providers/provider-metadata.js';
import { brokerLogout } from '../broker/broker-logout.js';
import { SessionDenied, type SessionLimit } from '../sessions/session-count.js';
import { expiredPassword } from '../account/password-policy.js';
import { registration } from '../clients/client-registration.js';
import { needsProfile } from '../account/user-profile.js';
import { actionEnabled, authentication, boundFlow } from '../browser/flows.js';
import {
  userInfoResponse,
  encryptionAlgorithms,
  contentAlgorithms,
  requestSignatures,
} from '../clients/client-keys.js';
import {
  publicKeys,
  publicKeyPem,
  selectKey,
  signatureAlgorithms,
  signClaims,
  tokenAlgorithm,
} from '../realm/realm-keys.js';
import { uma, umaGrant } from '../authz/uma.js';
import { protection } from '../authz/protection.js';
import { artifactService } from '../saml/saml-artifact.js';
import { artifactSource, resolveClientArtifact } from '../saml/saml-incoming.js';
import { continueSamlPost, samlMetadata } from '../saml/saml.js';
import { resendVerification } from '../mail/email-actions.js';
import { userEvent } from '../observability/events.js';
import { deviceGrant, startDevice, pollDevice } from './device.js';
import { account } from '../account/account.js';
import { cors, preflight } from '../web.js';
import { isSessionFrame, sessionFrame } from '../sessions/session-frame.js';
import { userInfoClaims, issuedScopes, introspectionClaims } from './oidc-claims.js';
import { requestedScopes } from '../claims/scopes.js';
import { exchange, exchangeGrant } from './exchange.js';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { fail, form, GrantError, HttpError, invalidGrant, now, params } from '../http.js';
import { Tokens, clientAuth, requireReady } from './tokens.js';
import { browser, redeem, loginDenied } from '../browser/browser.js';
import { pushAuthorization } from './par.js';
import { responseModes } from './authorization-response.js';
import { responseTypes } from './response-types.js';
import { logoutBrowser, samlLogoutReturn } from '../browser/browser-logout.js';

import { requestMetrics } from '../observability/metrics.js';
const grantEvents = new Map<string, string>([
  ['password', 'LOGIN'],
  ['authorization_code', 'CODE_TO_TOKEN'],
  ['client_credentials', 'CLIENT_LOGIN'],
  ['refresh_token', 'REFRESH_TOKEN'],
  [exchangeGrant, 'TOKEN_EXCHANGE'],
  [deviceGrant, 'OAUTH2_DEVICE_CODE_TO_TOKEN'],
  [cibaGrant, 'AUTHREQID_TO_TOKEN'],
  [jwtGrant, 'JWT_AUTHORIZATION_GRANT'],
]);

export function metadata(
  issuer: string,
  scopes: string[],
  protocol: 'oidc' | 'uma' = 'oidc',
  jwtAuthorizationGrant = true,
) {
  const base = issuer + '/protocol/openid-connect/';
  const mtlsEndpoints = {
    registration_endpoint: issuer + '/clients-registrations/openid-connect',
    token_endpoint: base + 'token',
    introspection_endpoint: base + 'token/introspect',
    userinfo_endpoint: base + 'userinfo',
    revocation_endpoint: base + 'revoke',
    backchannel_authentication_endpoint: base + 'ext/ciba/auth',
    device_authorization_endpoint: base + 'auth/device',
    ...(protocol === 'oidc' ? { pushed_authorization_request_endpoint: base + 'ext/par/request' } : {}),
  };
  return {
    issuer,
    ...mtlsEndpoints,
    mtls_endpoint_aliases: mtlsEndpoints,
    tls_client_certificate_bound_access_tokens: true,
    authorization_endpoint: base + 'auth',
    authorization_response_iss_parameter_supported: true,
    end_session_endpoint: base + 'logout',
    ...(protocol === 'oidc' ? { check_session_iframe: base + 'login-status-iframe.html' } : {}),
    frontchannel_logout_supported: true,
    frontchannel_logout_session_supported: true,
    backchannel_token_delivery_modes_supported: ['poll', 'ping'],
    backchannel_authentication_request_signing_alg_values_supported: signatureAlgorithms,
    backchannel_logout_supported: true,
    backchannel_logout_session_supported: true,
    jwks_uri: base + 'certs',
    grant_types_supported: [
      deviceGrant,
      cibaGrant,
      ...(jwtAuthorizationGrant ? [jwtGrant] : []),
      'authorization_code',
      'implicit',
      'client_credentials',
      'password',
      'refresh_token',
      exchangeGrant,
      umaGrant,
    ],
    response_types_supported: responseTypes,
    scopes_supported: ['openid', ...scopes],
    subject_types_supported: ['public', 'pairwise'],
    response_modes_supported: responseModes,
    ...(protocol === 'oidc'
      ? {
          require_pushed_authorization_requests: false,
          request_parameter_supported: true,
          request_uri_parameter_supported: true,
          require_request_uri_registration: true,
          request_object_signing_alg_values_supported: requestSignatures,
          request_object_encryption_alg_values_supported: encryptionAlgorithms,
          request_object_encryption_enc_values_supported: contentAlgorithms,
        }
      : {}),
    authorization_signing_alg_values_supported: signatureAlgorithms,
    authorization_encryption_alg_values_supported: encryptionAlgorithms,
    authorization_encryption_enc_values_supported: contentAlgorithms,
    id_token_signing_alg_values_supported: signatureAlgorithms,
    id_token_encryption_alg_values_supported: encryptionAlgorithms,
    id_token_encryption_enc_values_supported: contentAlgorithms,
    userinfo_signing_alg_values_supported: signatureAlgorithms,
    userinfo_encryption_alg_values_supported: encryptionAlgorithms,
    userinfo_encryption_enc_values_supported: contentAlgorithms,
    token_endpoint_auth_methods_supported: clientMethods,
    introspection_endpoint_auth_methods_supported: clientMethods,
    revocation_endpoint_auth_methods_supported: clientMethods,
    token_endpoint_auth_signing_alg_values_supported: requestSignatures,
    introspection_endpoint_auth_signing_alg_values_supported: requestSignatures,
    revocation_endpoint_auth_signing_alg_values_supported: requestSignatures,
    dpop_signing_alg_values_supported: signatureAlgorithms,
    code_challenge_methods_supported: ['S256'],
    ...(protocol === 'oidc'
      ? {
          claims_parameter_supported: true,
          claims_supported: [
            'iss',
            'sub',
            'aud',
            'exp',
            'iat',
            'auth_time',
            'name',
            'given_name',
            'family_name',
            'preferred_username',
            'email',
            'acr',
            'azp',
            'nonce',
          ],
        }
      : {}),
  };
}
export interface OidcOptions {
  requireDPoPNonce?: boolean;
  jwtAuthorizationGrant?: boolean;
  clientAuthFederated?: boolean;
  kubernetesServiceAccounts?: boolean;
  allowUserinfoWithLightweightAccessToken?: boolean;
  allowTokenIntrospectionWithoutAudienceCheck?: boolean;
}
export async function oidc(
  req: FastifyRequest,
  reply: FastifyReply,
  tokens: Tokens,
  path: string,
  dummy: string,
  options: OidcOptions = {},
) {
  const { dir, realm, issuer, db } = tokens;
  const get = req.method === 'GET',
    post = req.method === 'POST';
  const protocol = 'protocol/openid-connect/';
  const descriptor = get && /^broker\/([^/]+)\/endpoint\/descriptor$/.exec(path);
  const logoutReturn = get && /^broker\/([^/]+)\/endpoint\/logout_response$/.exec(path);
  if (logoutReturn) return logoutBrowser(req, reply, tokens, undefined, logoutReturn[1]);
  if (post && path === protocol + 'logout/backchannel-logout') return brokerLogout(req, reply, tokens);
  if (get && path.startsWith(protocol) && isSessionFrame(path.slice(protocol.length)))
    return sessionFrame(req, reply, tokens, path.slice(protocol.length));
  const par = post && (path === protocol + 'ext/par/request' || path === protocol + 'ext/par/request/');
  if (path === 'clients-managements/register-node' || path === 'clients-managements/unregister-node') {
    if (!post) fail(405, 'Method not allowed');
    return manageNode(req, reply, tokens, path.endsWith('/unregister-node'));
  }
  if (!realm.enabled) {
    if (par) fail(403, 'Realm not enabled', 'access_denied');
    // A disabled realm suspends sign-in and token issuance. Published keys, discovery,
    // authenticated reads and explicit sign-out remain available to existing sessions.
    if (
      get &&
      (path === 'protocol/openid-connect/auth' || path === 'protocol/openid-connect/registrations')
    ) {
      await userEvent(dir, req.ip, 'LOGIN_ERROR', { error: 'realm_disabled' });
      fail(400, 'Realm not enabled', 'access_denied');
    }
    const published =
      descriptor ||
      (get &&
        [
          '',
          '.well-known/openid-configuration',
          '.well-known/uma2-configuration',
          'protocol/openid-connect/certs',
          'protocol/saml/descriptor',
        ].includes(path));
    const options = req.method === 'OPTIONS';
    const sessionEndpoint =
      (get || post || options) &&
      (path === 'protocol/openid-connect/userinfo' ||
        path === 'protocol/openid-connect/logout' ||
        path === 'protocol/openid-connect/logout/logout-confirm');
    const accountRead = (get || options) && (path === 'account' || path.startsWith('account/'));
    if (!published && !sessionEndpoint && !accountRead) fail(403, 'Realm not enabled', 'access_denied');
  }
  if (path === 'protocol/docker-v2/auth' || path === 'protocol/docker-v2/auth/')
    return registryAuth(req, reply, tokens, dummy);
  if (descriptor) {
    const provider = await providerByAlias(dir, descriptor[1]!);
    if (!provider?.enabled || provider.providerId !== 'saml') fail(404, 'Unknown SAML provider');
    return reply.type('application/xml; charset=utf-8').send(await brokerDescriptor(tokens, provider));
  }
  if (path.startsWith('clients-registrations/')) return registration(tokens, req, reply, path);
  if (path.startsWith('authz/protection/')) return protection(tokens, req, reply, path.split('/').slice(2));
  if (get && path === '.well-known/uma2-configuration') {
    reply.header('Access-Control-Allow-Origin', '*');
    return {
      ...metadata(
        issuer,
        (await dir.list('scope')).filter((s) => s.protocol === 'openid-connect').map((s) => s.name),
        'uma',
        options.jwtAuthorizationGrant,
      ),
      resource_registration_endpoint: issuer + '/authz/protection/resource_set',
      permission_endpoint: issuer + '/authz/protection/permission',
      policy_endpoint: issuer + '/authz/protection/uma-policy',
    };
  }
  if (post && path === 'protocol/saml/resolve') return artifactService(tokens, req, reply);
  if (get && path === 'protocol/saml/descriptor')
    return reply.type('application/xml; charset=utf-8').send(await samlMetadata(tokens));
  if ((get || post) && path === 'protocol/saml') {
    const fields = post ? form(req) : params(req.query);
    if (fields.SAMLart !== undefined) {
      if (
        (post && Object.keys(req.query as object).length) ||
        Object.keys(fields).some(
          (k) =>
            !['SAMLart', 'RelayState'].includes(k) && !(post && k === 'kc_continue' && fields[k] === '1'),
        ) ||
        Buffer.byteLength(fields.RelayState ?? '') > 80
      )
        fail(400, 'Unexpected SAML artifact parameters');
      const source = artifactSource(fields.SAMLart);
      // Restore the first-party cookie before redeeming a single-use artifact.
      if (post && req.headers.accept?.includes('text/html') && fields.kc_continue === undefined) {
        continueSamlPost(reply, fields);
        return reply;
      }
      const resolved = await resolveClientArtifact(tokens, fields.SAMLart, source);
      if (resolved.message.localName === 'LogoutResponse')
        return samlLogoutReturn(req, reply, tokens, fields, resolved);
      return browser(req, reply, tokens, dummy, 'saml', undefined, resolved);
    }
    if (fields.SAMLResponse !== undefined || fields.kc_logout !== undefined)
      return samlLogoutReturn(req, reply, tokens, fields);
    return browser(req, reply, tokens, dummy, 'saml');
  }
  const initiated = get && /^protocol\/saml\/clients\/([^/]+)$/.exec(path);
  if (initiated) return browser(req, reply, tokens, dummy, 'saml', initiated[1]);
  if (req.method === 'OPTIONS') return preflight(req, reply, tokens, path);
  if (get && ['.well-known/openid-configuration', 'protocol/openid-connect/certs'].includes(path))
    reply.header('Access-Control-Allow-Origin', '*');
  if (get && path === '.well-known/openid-configuration')
    return {
      ...metadata(
        issuer,
        (await dir.list('scope')).filter((s) => s.protocol === 'openid-connect').map((s) => s.name),
        'oidc',
        options.jwtAuthorizationGrant,
      ),
      acr_values_supported: supportedLevels(await authentication(db, realm.id), realm),
    };
  if (get && path === '')
    return {
      realm: realm.realm,
      public_key: publicKeyPem((await selectKey(db, realm, 'RS256')).key),
      'tokens-not-before': 0,
      'token-service': issuer + '/protocol/openid-connect',
      'account-service': issuer + '/account',
    };
  const broker = (get || post) && /^broker\/([^/]+)\/(login|endpoint)$/.exec(path);
  if (broker && (get || broker[2] === 'endpoint'))
    return browser(
      req,
      reply,
      tokens,
      dummy,
      broker[2] === 'login' ? 'broker-start' : 'broker-endpoint',
      broker[1],
    );
  if ((get || post) && path === 'device') return browser(req, reply, tokens, dummy, 'device');
  if (post && (path === protocol + 'ext/ciba/auth' || path === protocol + 'ext/ciba/auth/'))
    return startCiba(req, reply, tokens);
  if (post && (path === protocol + 'ext/ciba/auth/callback' || path === protocol + 'ext/ciba/auth/callback/'))
    return callbackCiba(req, reply, tokens);
  if (post && path === 'protocol/openid-connect/auth/device') return startDevice(req, reply, tokens);
  if (post && path === 'login-actions/email-verification') return resendVerification(tokens, req, reply);
  if ((get || post) && path === 'login-actions/action-token')
    return browser(req, reply, tokens, dummy, 'action-token');
  if ((get || post) && path === 'login-actions/reset-credentials')
    return browser(req, reply, tokens, dummy, 'reset-credentials');
  if (post && path === 'login-actions/consent') return browser(req, reply, tokens, dummy, 'consent');
  if (get && path === 'login-actions/restart') return browser(req, reply, tokens, dummy, 'restart');
  if ((get || post) && path === 'login-actions/authenticate')
    return browser(req, reply, tokens, dummy, 'authenticate');
  if ((get || post) && path === 'login-actions/registration')
    return browser(req, reply, tokens, dummy, 'registration');
  if (path === 'account' || path.startsWith('account/'))
    return account(req, reply, tokens, path.slice('account/'.length));
  if (!path.startsWith(protocol)) fail(404, 'Unknown endpoint');
  const action = path.slice(protocol.length);
  if (get && action === 'certs') return { keys: publicKeys(realm) };
  if (par) return pushAuthorization(req, reply, tokens);
  if ((get || post) && (action === 'auth' || action === 'registrations'))
    return browser(req, reply, tokens, dummy, action);
  if ((get || post) && action === 'logout/logout-confirm') return logoutBrowser(req, reply, tokens);
  if (get && action === 'logout') return logoutBrowser(req, reply, tokens, params(req.query));
  if ((get || post) && action === 'userinfo') {
    const token = req.headers.authorization ? undefined : post ? form(req).access_token : undefined;
    const verified = await tokens.resource(req, { formToken: token });
    const method = { auth_method: 'validate_access_token' };
    if (!verified) {
      await userEvent(dir, req.ip, 'USER_INFO_REQUEST_ERROR', {
        error: 'invalid_token',
        details: {
          ...method,
          reason: token || req.headers.authorization ? 'Invalid token' : 'Missing token',
        },
      });
      fail(401, 'Invalid token', 'invalid_token');
    }
    cors(req, reply, verified.client);
    const scope = String(verified.payload.scope);
    const actor = {
      clientId: verified.client.clientId,
      userId: verified.user.id,
      sessionId: verified.session.sign_in ?? verified.session.id,
    };
    if (!scope.split(' ').includes('openid')) {
      await userEvent(dir, req.ip, 'USER_INFO_REQUEST_ERROR', {
        error: 'access_denied',
        details: { ...method, reason: 'Missing openid scope' },
      });
      fail(403, 'Missing openid scope', 'insufficient_scope');
    }
    if (
      lightweightToken(verified.payload.jti) &&
      options.allowUserinfoWithLightweightAccessToken !== true &&
      verified.client.attributes['allow.userinfo.with.lightweight.access.token']?.toLowerCase() !== 'true'
    ) {
      const reason = 'Lightweight access token not allowed for userinfo endpoint';
      await userEvent(dir, req.ip, 'USER_INFO_REQUEST_ERROR', {
        ...actor,
        error: 'invalid_token',
        details: { ...method, reason },
      });
      const scheme = verified.payload.typ === 'DPoP' ? 'DPoP' : 'Bearer';
      return reply
        .code(401)
        .header(
          'WWW-Authenticate',
          scheme +
            ' realm="' +
            encodeURIComponent(realm.realm) +
            '", error="invalid_token", error_description="' +
            reason +
            '"',
        )
        .send();
    }
    const evaluated = await issuedScopes(dir, verified);
    const info = await userInfoResponse(
      tokens,
      verified.client,
      await userInfoClaims(dir, verified.client, verified.user, evaluated, verified),
    );
    const alg = verified.client.attributes['user.info.response.signature.alg'];
    await userEvent(dir, req.ip, 'USER_INFO_REQUEST', {
      ...actor,
      details: {
        ...method,
        username: verified.user.username,
        signature_required: String(!!alg),
        ...(alg ? { signature_algorithm: alg } : {}),
      },
    });
    if (typeof info === 'string') reply.type('application/jwt');
    return info;
  }
  if (!post || !['token', 'token/introspect', 'revoke', 'logout'].includes(action))
    fail(404, 'Unknown endpoint');
  const audiences: string[] = [];
  const permissions: string[] = [];
  const data = form(req, audiences, permissions);
  if (action === 'token' && data.grant_type === jwtGrant && options.jwtAuthorizationGrant === false)
    fail(400, 'Unsupported grant_type', 'unsupported_grant_type');
  if (action === 'token' && data.grant_type === umaGrant) return uma(tokens, req, reply, data, permissions);
  if (action === 'logout' && !Object.hasOwn(data, 'refresh_token'))
    return logoutBrowser(req, reply, tokens, data);
  const eventType =
    action === 'token'
      ? grantEvents.get(data.grant_type ?? '')
      : action === 'logout'
        ? 'LOGOUT'
        : action === 'revoke'
          ? 'REVOKE_GRANT'
          : 'INTROSPECT_TOKEN';
  const client = await clientAuth(req, tokens, data, eventType, action === 'token/introspect');
  cors(req, reply, client);
  if (action === 'token/introspect') {
    const actor = {
      clientId: client.clientId,
      details: { client_auth_method: client.clientAuthenticatorType ?? 'client-secret' },
    };
    const inactive = async (reason: string) => {
      await userEvent(dir, req.ip, 'INTROSPECT_TOKEN_ERROR', {
        ...actor,
        error: 'invalid_token',
        details: { ...actor.details, reason },
      });
      return { active: false };
    };
    if (!data.token) {
      await userEvent(dir, req.ip, 'INTROSPECT_TOKEN_ERROR', { ...actor, error: 'invalid_request' });
      fail(400, 'Missing token', 'invalid_request');
    }
    const access = await tokens.inspect(data.token);
    const verified =
      access ??
      (data.token_type_hint === 'requesting_party_token'
        ? undefined
        : await tokens.refreshIdentity(client, data.token));
    if (!verified) return inactive('Invalid token');
    const rpt = data.token_type_hint === 'requesting_party_token';
    const claims = rpt && verified.payload.aud ? verified.payload : await introspectionClaims(dir, verified);
    // Prefer the original signed audience, including when it is narrower
    // than the audience produced by today's introspection mappers.
    const audience = verified.payload.aud ?? claims.aud;
    if (
      access &&
      options.allowTokenIntrospectionWithoutAudienceCheck !== true &&
      client.attributes['allow.token.introspection.without.audience.check']?.toLowerCase() !== 'true' &&
      !hasAudience(audience, client.clientId)
    )
      return inactive('Client is outside the token audience');
    const success = async () => {
      const { user, client: issued, payload, session } = verified;
      await userEvent(dir, req.ip, 'INTROSPECT_TOKEN', {
        ...actor,
        userId: user.id,
        sessionId: session.sign_in ?? session.id,
        details: {
          ...actor.details,
          token_id: payload.jti!,
          token_type: String(payload.typ),
          token_issued_for: issued.clientId,
        },
      });
    };
    if (rpt) {
      const { exp, iat, jti, aud, typ, acr, nbf, authorization } = verified.payload;
      const permissions =
        authorization &&
        typeof authorization === 'object' &&
        'permissions' in authorization &&
        Array.isArray(authorization.permissions)
          ? authorization.permissions
          : undefined;
      await success();
      return {
        exp,
        iat,
        jti,
        aud,
        typ,
        acr,
        nbf,
        permissions: permissions?.map((p) => ({
          rsid: p.rsid,
          rsname: p.rsname,
          scopes: p.scopes,
          resource_id: p.rsid,
          resource_scopes: p.scopes,
        })),
        active: true,
      };
    }
    const jwt =
      req.headers.accept === 'application/jwt' &&
      client.attributes['client.introspection.response.allow.jwt.claim.enabled']?.toLowerCase() === 'true'
        ? await signClaims(tokens.db, realm, tokenAlgorithm(realm, client, 'Bearer'), claims)
        : undefined;
    await success();
    return {
      ...claims,
      active: true,
      client_id: verified.client.clientId,
      username: claims.username ?? claims.preferred_username ?? verified.user.username,
      token_type: verified.payload.typ,
      ...(jwt ? { jwt } : {}),
    };
  }
  if (action === 'revoke' || action === 'logout') {
    const value = action === 'logout' ? data.refresh_token : data.token;
    if (!value) fail(400, 'Missing token', 'invalid_request');
    if (action === 'revoke' && proofRules(tokens, client, data).length)
      tokens.proof = { jkt: await verifyProof(tokens, req, 'revocation'), refreshOnly: false };
    const session = await tokens.refreshSession(client, value, action);
    if (session) {
      await tokens.end(session, action === 'logout' ? { notifyProvider: true } : undefined);
      if (action === 'logout')
        await userEvent(dir, req.ip, 'LOGOUT', {
          clientId: client.clientId,
          userId: session.user_id,
          sessionId: session.sign_in ?? session.id,
        });
    } else if (action === 'logout') return invalidGrant('Invalid refresh token');
    else await tokens.revokeAccess(client, value);
    return reply.code(action === 'logout' ? 204 : 200).send();
  }
  const grant = async () => {
    tokens.proof = await tokenProof(tokens, req, client, data);
    switch (data.grant_type) {
      case jwtGrant:
        return authorizationGrant(tokens, client, data);
      case cibaGrant:
        return pollCiba(tokens, client, data);
      case deviceGrant:
        return pollDevice(tokens, client, data);
      case exchangeGrant:
        return exchange(tokens, client, data, audiences);
      case 'password': {
        if (!client.directAccessGrantsEnabled)
          fail(400, 'Client not allowed for direct access grants', 'unauthorized_client');
        if (client.consentRequired) fail(400, 'Client requires user consent', 'invalid_client');
        const state = await authentication(dir.db, dir.realm.id);
        const flow = boundFlow(state, dir.realm, client, 'direct_grant');
        const certificate = flow.steps.find(
          (s) => s.providerId === certificateGrant && s.requirement === 'REQUIRED',
        );
        if (!certificate && !data.username) fail(401, 'Missing parameter: username', 'invalid_request');
        const scope = await requestedScopes(tokens.dir, client, data.scope);
        const otp = data.totp ?? data.otp ?? '';
        const subject = certificate
          ? await certificateUser(dir, req, state.configs.find((c) => c.id === certificate.configId)?.config)
          : undefined;
        const passwordStep = flow.steps.some(
          (s) => s.providerId === 'direct-grant-validate-password' && s.requirement === 'REQUIRED',
        );
        const signIn = async () => {
          if (!subject || passwordStep)
            return dir.authenticate(subject?.username ?? data.username!, data.password ?? '', dummy, req.ip, {
              client,
              scope,
              otp,
              state,
              ...(subject ? { certificateId: subject.id } : {}),
            });
          const limits: SessionLimit[] = [];
          const proof = await verifyOtp(dir, client, subject, otp, scope, limits, state, 'certificate');
          await dir.recordAttempt(subject.id, req.ip, !!proof);
          if (proof) return { user: subject, limits, ...proof, password: undefined };
        };
        const login = await signIn();
        if (!login) throw new GrantError('Invalid user credentials', 'invalid_user_credentials');
        const { user, password } = login;
        if (
          password &&
          expiredPassword(dir.realm.passwordPolicy, password.created) &&
          actionEnabled(state, 'UPDATE_PASSWORD')
        )
          return invalidGrant('Account is not fully set up');
        requireReady(dir, user);
        if (needsProfile(dir.realm, user, scope) && actionEnabled(state, 'VERIFY_PROFILE'))
          return invalidGrant('Account is not fully set up');
        return tokens.issueNew(
          client,
          user,
          scope,
          true,
          undefined,
          login.limits,
          login.completed,
          login.assurance,
        );
      }
      case 'client_credentials': {
        if (client.publicClient || !client.serviceAccountsEnabled)
          fail(401, 'Client not enabled to retrieve service account', 'unauthorized_client');
        const user = await dir.byName('user', 'service-account-' + client.clientId.toLowerCase());
        if (!user?.enabled || user.serviceAccountClientId !== client.clientId)
          fail(401, 'Invalid service account', 'unauthorized_client');
        return tokens.issueNew(
          client,
          user,
          await requestedScopes(tokens.dir, client, data.scope),
          client.attributes['client_credentials.use_refresh_token'] === 'true',
        );
      }
      case 'refresh_token': {
        if (!data.refresh_token) fail(400, 'Missing refresh token', 'invalid_request');
        const session = await tokens.refreshSession(client, data.refresh_token, 'refresh');
        if (!session) return invalidGrant('Invalid refresh token');
        const user = await validatedUser(dir, await dir.get('user', session.user_id));
        if (!user?.enabled) return invalidGrant('User disabled');
        requireReady(dir, user);
        const scope =
          data.scope === undefined || session.offline_scope_id
            ? session.scope
            : await requestedScopes(tokens.dir, client, data.scope);
        if (scope.split(' ').some((s) => !session.scope.split(' ').includes(s)))
          fail(400, 'Invalid scopes', 'invalid_scope');
        return tokens.issue(client, user, session, {
          previous: session.refreshUse,
          scope,
          authorization: session.authorization,
        });
      }
      case 'authorization_code':
        return redeem(tokens, client, data);
      default:
        fail(400, 'Unsupported grant_type', 'unsupported_grant_type');
    }
  };
  if (
    !eventType ||
    (!realm.eventsEnabled &&
      !requestMetrics()?.enabled(eventType) &&
      !['LOGIN', 'CLIENT_LOGIN'].includes(eventType))
  )
    return grant();
  const details = {
    grant_type: data.grant_type!,
    client_auth_method: client.clientAuthenticatorType ?? 'client-secret',
  };
  let result;
  try {
    result = await grant();
  } catch (error) {
    if (error instanceof SessionDenied || error instanceof FlowDenied)
      return loginDenied(tokens, reply, client, error);
    if (error instanceof HttpError)
      await userEvent(dir, req.ip, eventType + '_ERROR', {
        clientId: client.clientId,
        userId: error instanceof GrantError ? error.userId : undefined,
        error: error instanceof GrantError ? error.eventError : (error.oauth ?? 'invalid_request'),
        details:
          error instanceof GrantError && error.eventError === 'invalid_token'
            ? { ...details, reason: error.message }
            : details,
      });
    throw error;
  }
  const sessionId = result.session_state;
  const session = sessionId
    ? await dir
        .db('sessions')
        .where({ realm: dir.realm.id })
        .where('expires', '>', now())
        .where((q) => q.where({ id: sessionId }).orWhere({ sign_in: sessionId }))
        .first('user_id')
    : undefined;
  await userEvent(dir, req.ip, eventType, {
    clientId: client.clientId,
    userId: session?.user_id ?? tokens.assertionUser,
    sessionId,
    details,
  });
  return result;
}
