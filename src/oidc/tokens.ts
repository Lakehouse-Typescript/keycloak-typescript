import { deviceInfo } from '../account/device-activity.js';
import { authentication } from '../browser/flows.js';
import { allowsClientMethod, clientFlowBinding } from '../clients/client-auth-flow.js';
import { verifyFederated } from '../broker/federated-client.js';
import { validatedUser } from '../ldap/ldap-validation.js';
import type { CibaOptions } from './ciba-config.js';
import { acrClaim, sessionAssurance, type Assurance } from '../authentication/assurance.js';
import {
  certificateFor,
  matchesCertificate,
  requiresCertificate,
  boundCertificate,
  validCertificate,
  certificateMismatch,
} from '../certificates/mtls.js';
import {
  checkRefreshBinding,
  confirmation,
  proofRules,
  requiresDPoP,
  thumbprint,
  verifyProof,
} from './dpop.js';
import { checkRotation, refreshUse, rotate, type RefreshUse } from './refresh-rotation.js';
import type { BrokerBinding } from '../broker/broker-client.js';
import { removeSessions, type LogoutOptions } from '../sessions/backchannel-logout.js';
import { removeSignIn } from '../sessions/session-admin.js';
import { offlineLogoutBinding } from '../broker/upstream-logout.js';
import { admitSession, type SessionLimit } from '../sessions/session-count.js';
import { userEvent } from '../observability/events.js';
import type { Completed } from '../authentication/auth-methods.js';
import { selectRequestedClaims } from '../claims/requested-claims.js';
import { sessionNotes, noteClaims, type SessionNotes } from '../sessions/session-notes.js';
import { assertionTarget, authenticateAssertion } from '../clients/client-assertion.js';
import { matchesSecret } from '../clients/client-secrets.js';
import { assertionPolicies, executors, requestPolicies } from '../clients/client-policies.js';
import { accessDeadline, offlineScope, sessionLimits } from '../sessions/session-policy.js';
import { missingConsent } from '../account/consent.js';
import { encryptResponse, responseEncryptor } from '../clients/client-keys.js';
import type { ResponsePlan } from './response-types.js';
import { signToken, verifyToken, accessHash, tokenAlgorithm, selectKey } from '../realm/realm-keys.js';
import { permissionClaims, matchesPermissionSubject } from '../authz/rpt.js';
import { renewAuthorization, type Authorization } from '../authz/uma.js';
import type { MailDelivery } from '../mail/mail.js';
import { tokenClaims } from './oidc-claims.js';
import { pairwiseSubject } from './pairwise.js';
import { effective } from '../claims/scopes.js';
import {
  tokenPrefix,
  lightweightClient,
  lightweightToken,
  transientToken,
  assertionToken,
  grantTokenId,
  tokenGrant,
} from './token-context.js';
import { randomUUID } from 'node:crypto';
import { errors, type JWTPayload } from 'jose';
import type { FastifyRequest } from 'fastify';
import { Directory, type Client, type User } from '../model.js';
import { digest, equal, fail, GrantError, invalidGrant, now } from '../http.js';

export type Session = {
  id: string;
  realm: string;
  user_id: string;
  pairwise_sub: string | null;
  client_id: string;
  scope: string;
  started: number;
  remember_me: boolean;
  client_started: number;
  client_expires: number;
  auth_time: number | null;
  last_access: number;
  offline_scope_id: string | null;
  ip_address: string | null;
  device_info: string | null;
  notes: string | null;
  transient_grant: boolean;
  scope_bindings: string | null;
  requested_claims: string | null;
  completed_executions: string | null;
  assurance: string | null;
  verified_levels: string | null;
  expires: number;
  refresh: string | null;
  previous_refresh?: string | null;
  refresh_uses?: number;
  sso: string | null;
  sign_in: string | null;
  broker_sid: string | null;
  broker_sub: string | null;
  broker_logout: string | null;
  organization_id: string | null;
};
export function requireReady(dir: Directory, user: User) {
  if (user.requiredActions.length || (dir.realm.verifyEmail && !user.emailVerified))
    invalidGrant('Account is not fully set up');
}
export async function clientAuth(
  req: FastifyRequest,
  tokens: Tokens,
  data: Record<string, string>,
  event: string | undefined,
  confidential = false,
) {
  const { dir } = tokens;
  const assertion = data.client_assertion !== undefined || data.client_assertion_type !== undefined;
  let id = data.client_id,
    secret = data.client_secret;
  const auth = req.headers.authorization;
  const reject = (): never => fail(401, 'Invalid client or Invalid client credentials', 'invalid_client');
  let federatedProvider;
  if (assertion) {
    if (auth || secret !== undefined) return reject();
    ({ id, provider: federatedProvider } = await assertionTarget(tokens, data));
  }
  if (auth) {
    if (!/^Basic [A-Za-z0-9+/]+=*$/i.test(auth)) return reject();
    const credentials = Buffer.from(auth.slice(6), 'base64').toString();
    const split = credentials.indexOf(':');
    if (split < 1) return reject();
    const decode = (value: string) => decodeURIComponent(value.replace(/\+/g, ' '));
    try {
      const name = decode(credentials.slice(0, split)),
        pass = decode(credentials.slice(split + 1));
      if ((id && id !== name) || (secret !== undefined && !equal(secret, pass))) return reject();
      id = name;
      secret = pass;
    } catch {
      return reject();
    }
  }
  const queryId = (req.query as Record<string, unknown>).client_id;
  const queryOnly = id === undefined && typeof queryId === 'string';
  if (queryOnly) id = queryId;
  if (!id) return reject();
  const client = await dir.byName('client', id);
  if (queryOnly && client?.clientAuthenticatorType !== 'client-x509') return reject();
  if (event && !client) await userEvent(dir, req.ip, event + '_ERROR', { error: 'client_not_found' });
  if (event && client && !client.enabled) {
    await userEvent(dir, req.ip, event + '_ERROR', {
      clientId: client.clientId,
      error: 'client_disabled',
      details: {
        client_auth_method: client.clientAuthenticatorType ?? 'client-secret',
        ...(data.grant_type &&
        !['LOGOUT', 'INTROSPECT_TOKEN', 'REVOKE_GRANT', 'OAUTH2_DEVICE_AUTH'].includes(event)
          ? { grant_type: data.grant_type }
          : {}),
      },
    });
  }
  if (!client?.enabled || client.protocol !== 'openid-connect' || client.bearerOnly) return reject();
  const state = await authentication(dir.db, dir.realm.id);
  const method = client.publicClient ? 'client-secret' : (client.clientAuthenticatorType ?? 'client-secret');
  if (!allowsClientMethod(clientFlowBinding(state, dir.realm.clientAuthenticationFlow), method))
    return reject();
  let evidence;
  if (federatedProvider) {
    if (client.publicClient || client.clientAuthenticatorType !== 'federated-jwt') return reject();
    evidence = await verifyFederated(tokens, client, federatedProvider, data.client_assertion!);
  } else if (client.publicClient) {
    if (confidential || auth || secret || assertion) return reject();
  } else if (client.clientAuthenticatorType === 'client-x509') {
    if (auth || secret !== undefined || assertion || !matchesCertificate(req, client)) return reject();
  } else if (
    client.clientAuthenticatorType === 'client-jwt' ||
    client.clientAuthenticatorType === 'client-secret-jwt'
  ) {
    if (!assertion) fail(400, 'Parameter client_assertion_type is missing', 'invalid_client');
    evidence = await authenticateAssertion(tokens, client, data.client_assertion!);
  } else {
    if (assertion || (client.clientAuthenticatorType && client.clientAuthenticatorType !== 'client-secret'))
      return reject();
    const method = client.attributes['client.secret.authentication.allowed.method'];
    if ((method === 'client_secret_basic' && !auth) || (method === 'client_secret_post' && auth))
      return reject();
    if (!secret || !(await matchesSecret(dir, client, secret))) return reject();
  }
  const rules = requestPolicies(dir.realm, client, {
    ...(data.grant_type ? { grant: data.grant_type } : {}),
    scope: data.scope ?? '',
  });
  assertionPolicies(rules, event, tokens.issuer, evidence);
  tokens.grantType = data.grant_type;
  tokens.lightweight = rules.some((r) => r.executor === 'use-lightweight-access-token');
  tokens.certificate = certificateFor(req);
  tokens.enforceCertificate = rules.some((rule) => rule.executor === 'holder-of-key-enforcer');
  if (
    (requiresCertificate(client) || tokens.enforceCertificate) &&
    !tokens.certificate &&
    data.grant_type &&
    data.grant_type !== 'refresh_token'
  )
    fail(400, 'Client Certification missing for MTLS HoK Token Binding', 'invalid_request');
  return client;
}
export class Tokens {
  // Each protocol request receives its own Tokens instance.
  grantType: string | undefined;
  assertionUser?: string;
  lightweight = false;
  certificate: string | undefined;
  enforceCertificate = false;
  proof: { jkt: string; refreshOnly: boolean } | undefined;
  constructor(
    readonly dir: Directory,
    readonly issuer: string,
    readonly mailDelivery?: MailDelivery,
    readonly identityProviderOrigins: ReadonlySet<string> = new Set(),
    readonly clientJwksOrigins: ReadonlySet<string> = new Set(),
    readonly ipAddress?: string,
    readonly clientRequestOrigins: ReadonlySet<string> = new Set(),
    readonly intentBindingOrigins: ReadonlySet<string> = new Set(),
    readonly ciba: CibaOptions = { notificationOrigins: new Set() },
    private readonly userAgent?: string,
  ) {}
  get db() {
    return this.dir.db;
  }
  get realm() {
    return this.dir.realm;
  }
  async create(
    client: Client,
    user: User,
    scope: string,
    options: {
      transient?: boolean;
      transientGrant?: boolean;
      sso?: string | null;
      rememberMe?: boolean;
      organizationId?: string | undefined;
      notes?: SessionNotes | undefined;
      requestedClaims?: string | undefined;
      completed?: Completed | undefined;
      assurance?: Assurance | undefined;
      cookieOnly?: boolean;
      broker?: BrokerBinding | undefined;
      pushed?: string | undefined;
      onAdmit?: (dir: Directory, session: Session) => Promise<void>;
      authenticatedAt?: number | null | undefined;
      limits?: SessionLimit[] | undefined;
      evaluated?: Awaited<ReturnType<typeof effective>>;
      existingSession?: string | undefined;
    } = {},
  ) {
    const {
      sso = null,
      organizationId = null,
      notes,
      authenticatedAt,
      limits = [],
      existingSession,
    } = options;
    if (user.federationLink) {
      const current = await validatedUser(this.dir, user);
      if (!current?.enabled) return invalidGrant('User disabled');
      user = current;
    }
    const issued = now();
    const authTime = authenticatedAt === undefined ? issued : authenticatedAt;
    // A brokered authentication may predate this local session. SSO reuse inherits
    // the original local start when admitSession locks the previous session.
    const started = issued;
    const remember = this.realm.rememberMe && !!options.rememberMe;
    const deadlines = sessionLimits(this.realm, client, started, issued, issued, false, remember);
    // A browser can sign out before redeeming its code. Pin the subject at admission.
    const evaluation =
      client.protocol === 'openid-connect'
        ? (options.evaluated ?? (await effective(this.dir, client, scope, user, organizationId)))
        : undefined;
    const mappers = evaluation?.mappers ?? [];
    const subject = pairwiseSubject(client, mappers, user.id);
    const session: Session = {
      pairwise_sub: subject ?? null,
      id: randomUUID(),
      realm: this.realm.id,
      user_id: user.id,
      client_id: client.id,
      started,
      auth_time: authTime,
      last_access: issued,
      offline_scope_id: null,
      ip_address: this.ipAddress ?? null,
      device_info: options.transient ? null : deviceInfo(this.userAgent),
      scope,
      expires: deadlines.userExpires,
      remember_me: remember,
      client_started: issued,
      client_expires: deadlines.expires,
      refresh: null,
      sso,
      sign_in: null,
      broker_sid: options.broker?.session ?? null,
      broker_sub: options.broker?.subject ?? null,
      broker_logout: options.broker?.logout ?? null,
      organization_id: organizationId,
      notes: notes ? JSON.stringify(notes) : null,
      transient_grant: !!options.transientGrant,
      scope_bindings:
        evaluation && Object.keys(evaluation.bindings).length ? JSON.stringify(evaluation.bindings) : null,
      completed_executions: options.completed ? JSON.stringify(options.completed) : null,
      assurance: sessionAssurance(options.assurance, options.cookieOnly),
      verified_levels:
        sso && options.assurance && Object.keys(options.assurance.earned).length
          ? JSON.stringify(options.assurance.earned)
          : null,
      requested_claims: selectRequestedClaims(options.requestedClaims, mappers),
    };
    if (options.transient) return session;
    if (
      user.federationLink ||
      options.onAdmit ||
      options.pushed ||
      existingSession ||
      limits.some((r) => r.realm || r.client)
    ) {
      await this.db.transaction(async (tx) => {
        // Only one browser tab can authorize a pushed request. A failed admission rolls this back.
        if (
          options.pushed &&
          !(await tx('tickets')
            .where({ realm: this.realm.id, kind: 'par', hash: options.pushed })
            .where('expires', '>', now())
            .del())
        )
          fail(400, 'Invalid Request', 'invalid_request');
        const removed = await admitSession(tx, session, limits, this.dir, client, existingSession);
        const dir = new Directory(tx, this.realm);
        await options.onAdmit?.(dir, session);
        for (const sessionId of removed)
          await userEvent(dir, this.ipAddress ?? '', 'LOGOUT', {
            userId: user.id,
            clientId: client.clientId,
            sessionId,
          });
      });
    } else await this.db('sessions').insert(session);
    return session;
  }
  async session(id: string, allowSuspended = false): Promise<Session | undefined> {
    const session: Session | undefined = await this.db('sessions')
      .where({ id, realm: this.realm.id })
      .where('expires', '>', now())
      .first();
    if (session?.remember_me && !this.realm.rememberMe && !allowSuspended) return;
    if (session && !session.offline_scope_id && session.client_expires <= now()) return;
    if (session?.offline_scope_id) {
      const client = await this.dir.get('client', session.client_id);
      const { expires } = sessionLimits(
        this.realm,
        client,
        session.started,
        session.client_started,
        session.last_access,
        true,
      );
      if (expires <= now()) return;
    }
    return session;
  }
  async issueNew(
    client: Client,
    user: User,
    scope: string,
    refresh = true,
    nonce?: string,
    limits?: SessionLimit[],
    completed?: Completed,
    assurance?: Assurance,
  ) {
    // Direct password and service grants have no browser authentication-time note.
    const evaluated = await effective(this.dir, client, scope, user, null);
    const service = this.grantType === 'client_credentials';
    const notes = service
      ? {
          client_id: client.clientId,
          clientId: client.clientId,
          ...(this.ipAddress ? { clientHost: this.ipAddress, clientAddress: this.ipAddress } : {}),
        }
      : undefined;
    const session = await this.create(client, user, scope, {
      transientGrant: service && !refresh,
      notes: refresh ? notes : undefined,
      evaluated,
      limits,
      completed,
      assurance,
      ...(['password', 'client_credentials'].includes(this.grantType ?? '') ? { authenticatedAt: null } : {}),
    });
    // Transient grants keep a revocable binding but only expose connection notes at issuance.
    if (notes && !refresh) session.notes = JSON.stringify(notes);
    try {
      return await this.issue(client, user, session, { refresh, nonce, evaluated });
    } catch (error) {
      await this.end(session);
      throw error;
    }
  }
  async prepareFrontChannel(
    client: Client,
    user: User,
    flow: ResponsePlan & { nonce?: string | undefined; state?: string | undefined },
  ) {
    const requested = flow.frontChannel;
    if (!requested) return;
    // Resolve keys outside the admission transaction, including any remote JWKS.
    if (requested.access) await selectKey(this.db, this.realm, tokenAlgorithm(this.realm, client, 'Bearer'));
    if (requested.identity) await selectKey(this.db, this.realm, tokenAlgorithm(this.realm, client, 'ID'));
    const encrypt = requested.identity ? await responseEncryptor(this, client, 'id.token', true) : undefined;
    return async (dir: Directory, session: Session, fields: Record<string, string>) => {
      const issuer = new Tokens(dir, this.issuer);
      const grant = await issuer.issue(client, user, session, {
        nonce: flow.nonce,
        refresh: false,
        front: { ...requested, code: fields.code, state: flow.state, encrypt },
      });
      if (requested.access) {
        fields.access_token = grant.access_token;
        fields.token_type = grant.token_type;
        fields.expires_in = String(grant.expires_in);
      }
      if (requested.identity) {
        if (!grant.id_token) fail(500, 'Missing identity token');
        fields.id_token = grant.id_token;
      }
    };
  }
  async issue(
    client: Client,
    user: User,
    session: Session,
    options: {
      nonce?: string | undefined;
      refresh?: boolean;
      front?: {
        access: boolean;
        identity: boolean;
        code: string | undefined;
        state: string | undefined;
        encrypt: ((value: string) => Promise<string>) | undefined;
      };
      previous?: RefreshUse;
      evaluated?: Awaited<ReturnType<typeof effective>>;
      scope?: string;
      authorization?: Authorization | undefined;
      assertion?: { until: number; restricted: boolean };
      exchange?: {
        audiences: string[];
        identityOnly: boolean;
        until: number;
        restrictedScopes: ReadonlySet<string> | undefined;
      };
    } = {},
  ) {
    if (user.federationLink) {
      const current = await validatedUser(this.dir, user);
      if (!current?.enabled) return invalidGrant('User disabled');
      user = current;
    }
    const front = options.front;
    const binding = (!front || front.access) && (requiresCertificate(client) || this.enforceCertificate);
    if (binding && !this.certificate)
      fail(400, 'Client Certification missing for MTLS HoK Token Binding', 'invalid_request');
    const cert = binding ? { 'x5t#S256': this.certificate } : undefined;
    const iat = now(),
      scope = options.scope ?? session.scope;
    const offline =
      !front &&
      !options.exchange &&
      options.refresh !== false &&
      (!!session.offline_scope_id || (!options.previous && session.scope.split(' ').includes(offlineScope)));
    const { expires, accessLimit, userExpires } = sessionLimits(
      this.realm,
      client,
      session.started,
      session.client_started,
      iat,
      offline,
      !!session.remember_me,
    );
    if (
      expires <= iat ||
      session.expires <= iat ||
      (session.remember_me && !this.realm.rememberMe) ||
      (!session.offline_scope_id && session.client_expires <= iat) ||
      !user.enabled ||
      !client.enabled ||
      (!options.exchange && session.client_id !== client.id) ||
      session.user_id !== user.id
    )
      return invalidGrant();
    const identityExpiry =
      front && !front.code
        ? Math.min(accessLimit, iat + this.realm.accessTokenLifespanForImplicitFlow)
        : Math.min(
            accessDeadline(this.realm, client, session.started, iat, accessLimit, !!session.remember_me),
            options.exchange?.until ?? Infinity,
          );
    const exp = Math.min(identityExpiry, options.assertion?.until ?? Infinity);
    if (options.assertion && exp <= iat) return invalidGrant('Token is not active');
    const evaluated =
      options.evaluated ??
      (await effective(
        this.dir,
        client,
        scope,
        user,
        session.organization_id,
        options.exchange?.audiences,
        options.exchange?.restrictedScopes,
        session.scope_bindings ? JSON.parse(session.scope_bindings) : {},
      ));
    const { active, visible } = evaluated;
    if (
      client.consentRequired &&
      !user.serviceAccountClientId &&
      (await missingConsent(this.dir, user, client, active)).length
    ) {
      if (options.exchange)
        fail(400, 'Missing consents for Token Exchange in client ' + client.clientId, 'invalid_scope');
      return invalidGrant('Client no longer has requested consent');
    }
    const grantScope = offline ? active.find((s) => s.name === offlineScope) : undefined;
    if (offline && (!grantScope || (session.offline_scope_id && session.offline_scope_id !== grantScope.id)))
      return invalidGrant('Offline session invalid because offline access not granted anymore');
    const notes = sessionNotes(session);
    const lightweight = this.lightweight || lightweightClient(client);
    const transient =
      !!options.assertion || (this.grantType === 'client_credentials' && options.refresh === false);
    const prefix =
      tokenPrefix(lightweight, this.grantType, offline, transient) +
      (options.exchange?.restrictedScopes || options.assertion?.restricted ? '~' : '');
    const { access: claims, identity } = await tokenClaims(
      this.dir,
      client,
      user,
      evaluated,
      {
        iss: this.issuer,
        sid: session.sign_in ?? session.id,
        iat,
        exp,
        ...(session.auth_time !== null ? { auth_time: session.auth_time } : {}),
      },
      {
        offline,
        lightweight,
        transient,
        notes,
        completed: session.completed_executions,
        acr: acrClaim(client, this.realm, session.assurance, session.client_id === client.id),
        requestedClaims: session.client_id === client.id ? session.requested_claims : null,
        audiences: options.exchange?.audiences,
        identity: front
          ? front.identity
          : !options.authorization && (options.exchange?.identityOnly || scope.split(' ').includes('openid')),
      },
    );
    if (options.assertion && identity) {
      identity.exp = identityExpiry;
    }
    const accessId = grantTokenId(session, prefix);
    const sign = (claims: JWTPayload) =>
      signToken(
        this.db,
        this.realm,
        client,
        claims,
        claims.typ === 'Bearer' || claims.typ === 'DPoP' ? accessId : grantTokenId(session),
      );
    const authorization = options.authorization
      ? await renewAuthorization(this, client, user, scope, claims, options.authorization)
      : undefined;
    if (authorization) {
      claims.authorization = { permissions: authorization.permissions };
      claims.resource_server = authorization.client;
    }
    const pairwise = claims.sub && claims.sub !== user.id ? claims.sub : null;
    if (client.id === session.client_id && pairwise !== (session.pairwise_sub ?? null))
      return invalidGrant('Subject configuration changed');
    const proof = front ? undefined : this.proof;
    if (proof && !proof.refreshOnly) {
      claims.typ = 'DPoP';
      claims.cnf = { ...cert, ...confirmation(proof.jkt) };
    } else if (cert) claims.cnf = cert;
    const nonce = options.nonce ?? options.previous?.nonce;
    if (
      nonce !== undefined &&
      evaluated.mappers.some((m) => m.protocolMapper === 'oidc-nonce-backwards-compatible-mapper')
    )
      claims.nonce = nonce;
    const access_token = front && !front.access ? '' : await sign(claims);
    let id_token: string | undefined;
    if (identity) {
      const alg = tokenAlgorithm(this.realm, client, 'ID');
      const detached = front && client.attributes['id.token.as.detached.signature']?.toLowerCase() === 'true';
      const signedId = await sign({
        ...(detached
          ? {
              iss: this.issuer,
              iat,
              exp,
              sub: identity.sub!,
              aud: client.clientId,
              azp: client.clientId,
              typ: 'ID',
              sid: session.sign_in ?? session.id,
            }
          : identity),
        nonce,
        at_hash: access_token ? accessHash(access_token, alg) : undefined,
        c_hash: front?.code ? accessHash(front.code, alg) : undefined,
        s_hash: front?.state ? accessHash(front.state, alg) : undefined,
      });
      id_token = front?.encrypt
        ? await front.encrypt(signedId)
        : await encryptResponse(this, client, 'id.token', signedId, true);
    }
    const refresh_token =
      front || options.refresh === false || (!offline && client.attributes['use.refresh.tokens'] === 'false')
        ? undefined
        : await sign({
            iss: this.issuer,
            iat,
            exp: expires,
            ...(claims.sub ? { sub: claims.sub } : {}),
            azp: client.clientId,
            typ: offline ? 'Offline' : 'Refresh',
            aud: this.issuer,
            prov: 'default',
            ...(this.realm.revokeRefreshToken ? { reuse_id: options.previous?.reuseId ?? randomUUID() } : {}),
            aud_x: claims.aud,
            nonce: claims.nonce,
            ...(proof && client.publicClient
              ? { cnf: { ...cert, ...confirmation(proof.jkt) } }
              : cert
                ? { cnf: cert }
                : {}),
            ...(authorization
              ? {
                  authorization: { permissions: authorization.permissions },
                  resource_server: authorization.client,
                  resource_audience: authorization.audience,
                }
              : {}),
            sid: session.sign_in ?? session.id,
            scope: authorization?.refreshScope ?? session.scope,
          });
    if (refresh_token) {
      const where = { id: session.id, realm: this.realm.id, client_id: client.id };
      const write = {
        refresh: digest(refresh_token),
        expires: offline ? expires : userExpires,
        client_expires: expires,
        last_access: iat,
        ...(grantScope
          ? {
              offline_scope_id: grantScope.id,
              sso: null,
              ...(!session.offline_scope_id
                ? { broker_logout: await offlineLogoutBinding(this, session) }
                : {}),
            }
          : {}),
      };
      const active = () => {
        const query = this.db('sessions').where(where).where('expires', '>', now());
        return session.offline_scope_id
          ? query.whereNotNull('offline_scope_id')
          : query.whereNull('offline_scope_id').where('client_expires', '>', now());
      };
      if (!options.previous) {
        if (!(await active().whereNull('refresh').update(write))) return invalidGrant('Session not active');
      } else {
        const deadlines = { expires: write.expires, client_expires: expires, last_access: iat };
        if (this.realm.revokeRefreshToken)
          await rotate(this.db, this.realm, session, options.previous, write.refresh, deadlines);
        else if (
          !(await active()
            .whereNotNull('refresh')
            .update(authorization ? deadlines : write))
        )
          return invalidGrant('Session not active');
      }
    }
    if (options.exchange && client.id !== session.client_id) {
      const link = { session_id: session.id, client_id: client.id };
      await this.db('exchanges')
        .insert({ ...link, pairwise_sub: pairwise })
        .onConflict(['session_id', 'client_id'])
        .ignore();
      const saved = await this.db('exchanges').where(link).first('pairwise_sub');
      if (!saved || saved.pairwise_sub !== pairwise) return invalidGrant('Subject configuration changed');
    }
    if (options.assertion) {
      // Keep only the subject binding, never a browser or refresh session. This
      // also resolves pairwise subjects without exposing a local ID in the token.
      await this.db('tickets').insert({
        hash: digest(accessId),
        realm: this.realm.id,
        kind: 'jwt-subject',
        user_id: user.id,
        expires: exp,
        payload: JSON.stringify({ user: user.id, client: client.id, subject: claims.sub }),
      });
    }
    // Java filters the refresh response after recording normal session and rotation state.
    const suppress =
      options.previous &&
      executors(this.realm, client, { grant: 'refresh_token', scope: session.scope }).some(
        (rule) => rule.executor === 'suppress-refresh-token-rotation',
      );
    return {
      ...noteClaims(evaluated.mappers, notes, 'response'),
      access_token,
      id_token,
      refresh_token: suppress ? undefined : refresh_token,
      token_type: claims.typ === 'DPoP' ? 'DPoP' : 'Bearer',
      expires_in: exp - iat,
      refresh_expires_in: refresh_token && !suppress ? expires - iat : 0,
      'not-before-policy': Math.max(this.realm.notBefore, client.notBefore ?? 0),
      session_state: transient ? undefined : (session.sign_in ?? session.id),
      scope: visible,
    };
  }
  async requestingParty(
    identity: { payload: JWTPayload; session: Session; client: Client; user: User },
    target: Client,
    authorization: Authorization,
    upgraded: boolean,
  ) {
    const { payload, session, client } = identity;
    const iat = now(),
      { accessLimit } = sessionLimits(
        this.realm,
        client,
        session.started,
        session.client_started,
        iat,
        !!session.offline_scope_id,
        !!session.remember_me,
      ),
      exp = Math.min(
        payload.exp!,
        accessDeadline(this.realm, client, session.started, iat, accessLimit, !!session.remember_me),
      ),
      refreshExpires = Math.min(session.expires, session.client_expires);
    if (exp <= iat) return invalidGrant('Session expired');
    const prefix = tokenPrefix(
      lightweightToken(payload.jti),
      'urn:ietf:params:oauth:grant-type:uma-ticket',
      !!session.offline_scope_id,
      transientToken(payload.jti),
    );
    const sign = (claims: JWTPayload) =>
      signToken(
        this.db,
        this.realm,
        client,
        claims,
        grantTokenId(session, claims.typ === 'Refresh' ? '' : prefix),
      );
    const { access, mappedAudience, scope } = await permissionClaims(
      this.dir,
      target,
      identity,
      this.issuer,
      iat,
      exp,
    );
    const permissions = { permissions: authorization.permissions };
    const access_token = await sign({ ...access, resource_server: target.id, authorization: permissions });
    const refresh_token =
      !session.offline_scope_id &&
      session.refresh &&
      session.client_id === client.id &&
      client.attributes['use.refresh.tokens'] !== 'false'
        ? await sign({
            authorization: permissions,
            aud: this.issuer,
            aud_x: mappedAudience,
            prov: 'default',
            ...(this.realm.revokeRefreshToken ? { reuse_id: randomUUID() } : {}),
            resource_audience: authorization.audience,
            resource_server: authorization.client,
            iss: this.issuer,
            iat,
            exp: refreshExpires,
            ...(access.sub ? { sub: access.sub } : {}),
            azp: client.clientId,
            typ: 'Refresh',
            ...(client.publicClient && payload.typ === 'DPoP'
              ? { cnf: payload.cnf }
              : boundCertificate(payload)
                ? { cnf: { 'x5t#S256': boundCertificate(payload) } }
                : {}),
            sid: session.sign_in ?? session.id,
            scope,
          })
        : undefined;
    return {
      upgraded,
      access_token,
      refresh_token,
      expires_in: exp - iat,
      refresh_expires_in: refresh_token ? refreshExpires - iat : 0,
      token_type: payload.typ === 'DPoP' ? 'DPoP' : 'Bearer',
      'not-before-policy': Math.max(this.realm.notBefore, client.notBefore ?? 0),
    };
  }
  inspect(token: string) {
    return this.checkToken(token, 'Bearer', 'access');
  }
  async inspectId(token: string) {
    const checked = await this.checkToken(token, 'ID', 'access');
    if (!checked) return;
    const { aud, iat } = checked.payload;
    if (
      !iat ||
      iat > now() + 1 ||
      !(Array.isArray(aud) ? aud.includes(checked.client.clientId) : aud === checked.client.clientId)
    )
      return;
    return checked;
  }
  async resource(req: FastifyRequest, userInfo?: { formToken: string | undefined }) {
    const auth = req.headers.authorization?.match(/^(Bearer|DPoP) (\S+)$/i);
    const value = auth?.[2] ?? (req.headers.authorization ? undefined : userInfo?.formToken);
    if (!value) return;
    const checked = await this.inspect(value);
    if (!checked) return;
    const policy =
      userInfo &&
      executors(this.realm, checked.client, { scope: String(checked.payload.scope ?? '') }).some(
        (r) => r.executor === 'holder-of-key-enforcer',
      );
    if (!validCertificate(checked.client, checked.payload, certificateFor(req), policy)) return;
    const bound = checked.payload.typ === 'DPoP';
    if (bound !== (auth?.[1]?.toLowerCase() === 'dpop')) return;
    if (bound) {
      const binding = thumbprint(checked.payload);
      if (!binding) return;
      await verifyProof(this, req, { access: value, client: checked.client, binding });
    } else if (requiresDPoP(checked.client)) return;
    else if (
      userInfo &&
      proofRules(this, checked.client, { scope: String(checked.payload.scope ?? '') }).length
    ) {
      // Refresh-only policy issues Bearer access tokens but still requires a proof at UserInfo.
      await verifyProof(this, req, { access: value, client: checked.client });
    } else if (req.headers.dpop !== undefined) return;
    return checked;
  }
  async logoutHint(token: string) {
    let payload: JWTPayload | undefined;
    try {
      payload = await verifyToken(this.realm, this.issuer, token, 'ID');
    } catch (error) {
      // RP-initiated logout accepts expired ID tokens. JOSE verifies the signature,
      // issuer and required claims before raising this particular expiration error.
      if (!(error instanceof errors.JWTExpired) || error.claim !== 'exp') return;
      payload = error.payload;
    }
    if (
      !payload ||
      payload.typ !== 'ID' ||
      typeof payload.azp !== 'string' ||
      typeof payload.sid !== 'string' ||
      typeof payload.sub !== 'string' ||
      typeof payload.jti !== 'string' ||
      typeof payload.iat !== 'number' ||
      payload.iat > now() + 1 ||
      !(Array.isArray(payload.aud) ? payload.aud.includes(payload.azp) : payload.aud === payload.azp)
    )
      return;
    const client = await this.dir.byName('client', payload.azp);
    if (!client || payload.iat < Math.max(this.realm.notBefore, client.notBefore ?? 0)) return;
    return { client, hint: { sid: payload.sid, sub: payload.sub, iat: payload.iat } };
  }
  async revokeAccess(client: Client, token: string) {
    const access = await this.checkToken(token, 'Bearer', 'revoke');
    if (
      access?.client.id === client.id &&
      this.enforceCertificate &&
      (!this.certificate || boundCertificate(access.payload) !== this.certificate)
    )
      fail(401, certificateMismatch, 'not_allowed');
    if (access?.client.id === client.id && this.proof && this.proof.jkt !== thumbprint(access.payload))
      fail(400, 'DPoP proof and token binding verification failed', 'invalid_token');
    if (access?.client.id === client.id)
      await this.db('revoked')
        .insert({ id: access.payload.jti, expires: access.payload.exp })
        .onConflict('id')
        .ignore();
  }
  private async checkToken(
    token: string,
    typ: 'Bearer' | 'Refresh' | 'ID',
    purpose: 'access' | 'logout' | 'revoke' | 'refresh',
    refreshClient?: Client,
  ) {
    if (!token) return;
    let payload: JWTPayload;
    try {
      const checked = await verifyToken(this.realm, this.issuer, token, typ);
      if (!checked) return;
      payload = checked;
    } catch (error) {
      if (typ === 'ID' && error instanceof errors.JWTExpired && error.payload.typ === 'ID')
        fail(400, 'Expired token', 'invalid_claim_token');
      return;
    }
    if (
      (payload.typ !== typ &&
        !(typ === 'Refresh' && payload.typ === 'Offline') &&
        !(typ === 'Bearer' && payload.typ === 'DPoP')) ||
      typeof payload.jti !== 'string'
    )
      return;
    const transient = typ === 'Bearer' && transientToken(payload.jti);
    if (transient ? payload.sid !== undefined : typeof payload.sid !== 'string') return;
    if (typ === 'Bearer' && (!lightweightToken(payload.jti) || transient) && typeof payload.sub !== 'string')
      return;
    if (await this.db('revoked').where({ id: payload.jti }).first()) return;
    if (assertionToken(payload.jti)) {
      if (typ !== 'Bearer' || typeof payload.azp !== 'string' || !payload.iat || !payload.exp) return;
      const row = await this.db('tickets')
        .where({ hash: digest(payload.jti), realm: this.realm.id, kind: 'jwt-subject' })
        .where('expires', '>', now())
        .first('payload');
      if (!row) return;
      const binding = JSON.parse(row.payload);
      const client = await this.dir.byName('client', payload.azp);
      if (
        !client?.enabled ||
        client.id !== binding.client ||
        payload.sub !== binding.subject ||
        payload.iat < Math.max(this.realm.notBefore, client.notBefore ?? 0)
      )
        return;
      const record = await this.dir.table('user').where({ id: binding.user }).first('data');
      if (!record) return;
      const user = await validatedUser(this.dir, JSON.parse(record.data));
      if (!user?.enabled || user.serviceAccountClientId) return;
      const session = await this.create(
        client,
        user,
        typeof payload.scope === 'string' ? payload.scope : '',
        { transient: true, authenticatedAt: null },
      );
      session.started = session.client_started = payload.iat;
      session.expires = session.client_expires = payload.exp;
      return { user, client, payload, session };
    }
    const grant = tokenGrant(payload.jti, typeof payload.sid === 'string' ? payload.sid : undefined);
    if (!grant) return;
    const session = await this.session(grant, purpose !== 'access');
    // Only the authenticated issuing client receives a reason for a valid signed refresh grant.
    const explain = purpose === 'refresh' && refreshClient && payload.azp === refreshClient.clientId;
    if (!session && explain)
      throw new GrantError(
        payload.typ === 'Offline' ? 'Offline user session not found' : 'Session not active',
        'invalid_token',
      );
    if (!session || (!transient && session.id !== payload.sid && session.sign_in !== payload.sid)) return;
    if (typ === 'Refresh' && (payload.typ === 'Offline') !== !!session.offline_scope_id) return;
    if (typeof payload.azp !== 'string') return;
    let user = await this.dir.get('user', session.user_id);
    const client = await this.dir.byName('client', payload.azp);
    if (
      !client ||
      payload.iat === undefined ||
      payload.iat < Math.max(this.realm.notBefore, client.notBefore ?? 0)
    )
      return;
    const grantSubject =
      client.id === session.client_id
        ? session
        : await this.db('exchanges')
            .where({ session_id: session.id, client_id: client.id })
            .first('pairwise_sub');
    if (
      !grantSubject ||
      ((payload.sub !== undefined || grantSubject.pairwise_sub) &&
        payload.sub !== (grantSubject.pairwise_sub ?? session.user_id) &&
        !(await matchesPermissionSubject(this.dir, payload, user, session)))
    )
      return;
    if (transient && user.serviceAccountClientId !== client.clientId) return;
    if (user.federationLink && purpose !== 'logout' && purpose !== 'revoke') {
      const current = await validatedUser(this.dir, user);
      if (!current?.enabled) {
        if (explain && session.client_id === refreshClient.id)
          throw new GrantError(current ? 'User disabled' : 'Session not active', 'invalid_token');
        return;
      }
      user = current;
    }
    if (!user.enabled && explain && session.client_id === refreshClient.id)
      throw new GrantError('User disabled', 'invalid_token');
    // Suspension blocks authentication. An explicit sign-out or revocation can still close the grant.
    if (!user.enabled && purpose !== 'logout' && purpose !== 'revoke') return;
    if (!client.enabled || payload.azp !== client.clientId) return;
    return { user, client, payload, session };
  }
  refreshIdentity(client: Client, token: string) {
    return this.checkRefresh(client, token, 'access');
  }
  private async checkRefresh(
    client: Client,
    token: string,
    purpose: 'access' | 'logout' | 'revoke' | 'refresh',
  ) {
    const checked = await this.checkToken(token, 'Refresh', purpose, client);
    if (
      !checked ||
      checked.client.id !== client.id ||
      !checked.session.refresh ||
      checked.session.client_id !== client.id
    )
      return;
    const session = checked.session;
    if (
      purpose !== 'access' &&
      (purpose !== 'revoke' || this.enforceCertificate) &&
      !validCertificate(client, checked.payload, this.certificate, this.enforceCertificate)
    ) {
      if (this.enforceCertificate && purpose === 'refresh') fail(400, certificateMismatch, 'invalid_grant');
      fail(401, certificateMismatch, this.enforceCertificate ? 'not_allowed' : 'unauthorized_client');
    }
    if (purpose === 'refresh' && boundCertificate(checked.payload)) this.enforceCertificate = true;
    if (purpose === 'refresh') checkRefreshBinding(client, checked.payload, this.proof?.jkt);
    if (purpose === 'revoke' && this.proof && this.proof.jkt !== thumbprint(checked.payload))
      fail(400, 'DPoP proof and token binding verification failed', 'invalid_token');
    const use = refreshUse(checked.payload, token);
    if (!(await checkRotation(this.db, this.realm, session, use, purpose === 'refresh'))) return;
    if (purpose === 'refresh' && session.remember_me && !this.realm.rememberMe) {
      await this.end(session, session.offline_scope_id ? undefined : { notifyProvider: true });
      throw new GrantError(
        session.offline_scope_id ? 'Offline session not active' : 'Session not active',
        'invalid_token',
      );
    }
    return { ...checked, refreshUse: use };
  }
  async refreshSession(
    client: Client,
    token: string,
    purpose: 'logout' | 'revoke' | 'refresh',
  ): Promise<(Session & { authorization?: Authorization; refreshUse: RefreshUse }) | undefined> {
    const checked = await this.checkRefresh(client, token, purpose);
    if (!checked) return;
    const session = { ...checked.session, refreshUse: checked.refreshUse };
    const { authorization, resource_server } = checked.payload;
    const aud = checked.payload.resource_audience ?? checked.payload.aud;
    if (!authorization) return session;
    if (
      typeof resource_server !== 'string' ||
      typeof aud !== 'string' ||
      typeof authorization !== 'object' ||
      !('permissions' in authorization) ||
      !Array.isArray(authorization.permissions)
    )
      return invalidGrant();
    const refreshScope = typeof checked.payload.scope === 'string' ? checked.payload.scope : session.scope;
    const selected = new Set(refreshScope.split(' '));
    const scope = session.scope
      .split(' ')
      .filter(
        (name) => name !== 'openid' && (client.defaultClientScopes.includes(name) || selected.has(name)),
      )
      .join(' ');
    return {
      ...session,
      scope,
      authorization: {
        client: resource_server,
        audience: aud,
        permissions: authorization.permissions,
        refreshScope,
      },
    };
  }
  async end(session: Session, options?: LogoutOptions) {
    if (options && session.offline_scope_id)
      return removeSignIn(this.dir, session.sign_in ?? session.id, true, session.user_id);
    const query = this.db('sessions').where({ realm: this.realm.id });
    query.where(session.sso ? { sso: session.sso } : { id: session.id });
    if (options) return removeSessions(this.db, query, this.dir, options);
    return query.del();
  }
}
