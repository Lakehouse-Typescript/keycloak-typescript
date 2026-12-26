import { SourceHost, trustedName } from './trusted-hosts.js';
import { registrationPolicies, rulesFor } from './registration-policy.js';
import { randomUUID } from 'node:crypto';
import { compactVerify, importJWK, decodeJwt, decodeProtectedHeader } from 'jose';
import type { FastifyReply, FastifyRequest } from 'fastify';
import {
  convertDescription,
  oidcDescription,
  oidcRepresentation,
  registrationUri,
} from './client-description.js';
import { duplicate } from './database.js';
import { userEvent } from './events.js';
import { digest, fail, HttpError, now, object, string, strings } from './http.js';
import { isPairwise, pairwiseType } from './pairwise.js';
import { mapperTypes } from './mapper-metadata.js';
import { type Client, type Data, Directory, pick } from './model.js';
import { removeClient } from './realm-import.js';
import { signClaims, status } from './realm-keys.js';
import { Tokens } from './tokens.js';

function invalid(message = 'Invalid registration token'): never {
  fail(401, message, 'invalid_token');
}
function denied(message: string): never {
  fail(403, message, 'insufficient_scope');
}

function sign(
  dir: Directory,
  issuer: string,
  typ: string,
  id: string,
  iat: number,
  expiration: number,
  extra: Data = {},
) {
  return signClaims(dir.db, dir.realm, 'HS512', {
    typ,
    jti: id,
    iss: issuer,
    aud: issuer,
    iat,
    exp: expiration ? iat + expiration : 0,
    ...extra,
  });
}
function limit(value: unknown, name: string) {
  if (typeof value === 'string' && /^\d{1,10}$/.test(value)) value = Number(value);
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 2147483647)
    fail(400, 'Invalid value for ' + name);
  return value;
}
export async function initialAccess(
  dir: Directory,
  issuer: string,
  req: FastifyRequest,
  reply: FastifyReply,
  id?: string,
) {
  const realm = dir.realm.id;
  const records = dir.db('client_initial_access').where({ realm });
  if (req.method === 'GET' && !id) {
    return (await records.orderBy('created_at')).map((r) => ({
      id: r.id,
      timestamp: r.created_at,
      expiration: r.expiration,
      count: r.allowed_count,
      remainingCount: r.remaining_count,
    }));
  }
  if (req.method === 'DELETE' && id) {
    await records.where({ id }).del();
    reply.code(204);
    return null;
  }
  if (req.method !== 'POST' || id) fail(405, 'Method not allowed');
  const body = object(req.body ?? {});
  const count = limit(body.count ?? 1, 'count'),
    expiration = limit(body.expiration ?? 0, 'expiration');
  const timestamp = now(),
    key = randomUUID();
  const origins = strings(body.webOrigins ?? []).filter(Boolean);
  for (const origin of origins)
    if (origin !== '*' && (!/^https?:\/\//.test(origin) || URL.parse(origin)?.origin !== origin))
      fail(400, 'Invalid web origin');
  const token = await sign(
    dir,
    issuer,
    'InitialAccessToken',
    key,
    timestamp,
    expiration,
    origins.length ? { 'allowed-origins': origins } : {},
  );
  await dir.db('client_initial_access').insert({
    realm,
    id: key,
    token_hash: digest(token),
    created_at: timestamp,
    expiration,
    allowed_count: count,
    remaining_count: count,
  });
  reply.code(201);
  return { id: key, timestamp, expiration, count, remainingCount: count, token };
}

export async function registrationProviders(dir: Directory) {
  const property = (name: string, type: string, defaultValue?: unknown, options?: string[]) => ({
    name,
    label: name,
    type,
    defaultValue,
    options,
    required: false,
    secret: false,
    readOnly: false,
  });
  const provider = (id: string, helpText: string, ...properties: ReturnType<typeof property>[]) => ({
    id,
    helpText,
    properties,
    metadata: {},
  });
  return [
    provider(
      'allowed-client-templates',
      'Restrict the client scopes available to registered clients.',
      property(
        'allowed-client-scopes',
        'MultivaluedList',
        undefined,
        (await dir.list('scope')).map((s) => s.name),
      ),
      property('allow-default-scopes', 'boolean', true),
    ),
    provider('default-roles', 'Apply default roles to newly registered clients.'),
    provider(
      'registration-web-origins',
      'Configure browser origins for registration.',
      property('web-origins', 'MultivaluedString'),
    ),
    provider('client-disabled', 'Require approval to enable a new client.'),
    provider('scope', 'Restrict the role scope of a new client.'),
    provider('max-clients', 'Limit registered clients per realm.', property('max-clients', 'String', '200')),
    provider(
      'allowed-protocol-mappers',
      'Restrict the protocol mapper types available at registration.',
      property(
        'allowed-protocol-mapper-types',
        'MultivaluedList',
        undefined,
        Object.values(mapperTypes)
          .flat()
          .map((m) => m.id),
      ),
    ),
    provider(
      'trusted-hosts',
      'Require trusted hosts for registration and client URLs.',
      property('trusted-hosts', 'MultivaluedString'),
      property('host-sending-registration-request-must-match', 'boolean', 'true'),
      property('client-uris-must-match', 'boolean', 'true'),
    ),
    provider('consent-required', 'Require user consent for a new client.'),
  ];
}

async function rotate(dir: Directory, issuer: string, client: Client, origins: string[] = []) {
  const token = await sign(dir, issuer, 'RegistrationAccessToken', randomUUID(), now(), 0, {
    registration_auth: 'authenticated',
    'allowed-origins': origins,
  });
  await dir
    .db('client_registration_access')
    .insert({ client_id: client.id, token_hash: digest(token) })
    .onConflict('client_id')
    .merge(['token_hash']);
  return token;
}
async function nativeRepresentation(dir: Directory, client: Client, registrationAccessToken?: string) {
  const secret = await dir.secret(client);
  return {
    ...client,
    protocolMappers: client.protocolMappers.map((m) => {
      if (!isPairwise(m)) return m;
      const config = { ...m.config };
      delete config.pairwiseSubAlgorithmSalt;
      return { ...m, config };
    }),
    clientAuthenticatorType: client.clientAuthenticatorType ?? 'client-secret',
    ...(secret ? { secret } : {}),
    registrationAccessToken,
  };
}
export async function issueRegistration(dir: Directory, issuer: string, client: Client) {
  return nativeRepresentation(dir, client, await rotate(dir, issuer, client));
}

// Registration tokens use exp=0 for unlimited access. Check the signature and the
// issuer independently of the database record that tracks revocation and remaining uses.
async function checkIssued(dir: Directory, issuer: string, token: string, typ: string) {
  const { kid } = decodeProtectedHeader(token);
  const record = dir.realm.signing.find(
    (r) => r.key.kid === kid && r.key.alg === 'HS512' && r.key.use === 'sig' && status(r) !== 'DISABLED',
  );
  if (!record) invalid();
  try {
    await compactVerify(token, await importJWK(record.key, 'HS512'), { algorithms: ['HS512'] });
  } catch {
    invalid();
  }
  const claims = decodeJwt(token);
  if (claims.iss !== issuer || claims.aud !== issuer || claims.typ !== typ) invalid();
  if (claims.exp && claims.exp <= now()) invalid('Expired registration token');
  return strings(claims['allowed-origins'] ?? []);
}
async function authorize(
  dir: Directory,
  issuer: string,
  req: FastifyRequest,
  token: string,
  client?: Client,
) {
  const hash = digest(token);
  const bearer = /^Bearer /i.test(req.headers.authorization ?? '');
  if (client && bearer) {
    const row = await dir
      .db('client_registration_access')
      .where({ client_id: client.id })
      .forUpdate()
      .first();
    if (row?.token_hash === hash) {
      const origins = await checkIssued(dir, issuer, token, 'RegistrationAccessToken');
      return { origins, current: token, source: 'ByRegistrationAccessToken' as const };
    }
  } else if (!client && bearer) {
    const row = await dir
      .db('client_initial_access')
      .where({ realm: dir.realm.id, token_hash: hash })
      .forUpdate()
      .first();
    if (row?.token_hash === hash) {
      const origins = await checkIssued(dir, issuer, token, 'InitialAccessToken');
      const claimed = await dir
        .db('client_initial_access')
        .where({ id: row.id, realm: dir.realm.id, token_hash: hash })
        .where('remaining_count', '>', 0)
        .decrement('remaining_count', 1);
      if (!claimed) invalid('No remaining count on initial access token');
      return { origins, current: undefined, source: 'ByInitialAccessToken' as const };
    }
  }
  const identity = await new Tokens(dir, issuer).resource(req);
  if (!identity) invalid();
  const management = await dir.byName('client', 'realm-management');
  const roles = await dir.roles(identity.user.id);
  const access = identity.payload.resource_access as Record<string, { roles?: unknown }> | undefined;
  const granted = access?.['realm-management']?.roles;
  const permits = (name: string) =>
    Array.isArray(granted) &&
    granted.includes(name) &&
    roles.some((r) => r.clientRole && r.containerId === management?.id && r.name === name);
  if (!permits('realm-admin') && !permits('manage-clients') && (client || !permits('create-client')))
    denied('Client registration permission required');
  return {
    origins: identity.client.webOrigins,
    current: undefined,
    userId: identity.user.id,
    source: 'ByAuthenticatedUser' as const,
  };
}

async function restricted(dir: Directory, data: Data, rules: ReturnType<typeof rulesFor>, existing?: Client) {
  const trusted = rules('trusted-hosts').filter((c) => c['client-uris-must-match']?.[0] !== 'false');
  const checkUri = (uri: string) => {
    const url = registrationUri(uri);
    if (trusted.some((config) => !trustedName(url.hostname, config['trusted-hosts'] ?? [])))
      denied('Client URI host not trusted');
    return url;
  };
  const protocol = data.protocol ?? existing?.protocol ?? 'openid-connect';
  for (const policy of rules('max-clients')) {
    if (!existing) {
      const count = await dir.table('client').count({ total: 'id' }).first();
      if (Number(count?.total) >= Number(policy['max-clients']?.[0] ?? 200)) denied('Client limit reached');
    }
  }
  if (data.protocolMappers !== undefined) {
    if (!Array.isArray(data.protocolMappers)) fail(400, 'Expected protocol mappers');
    for (const entry of data.protocolMappers) {
      const mapper = object(entry);
      // Registration credentials manage redirect metadata. Salts belong to the realm administrator.
      if (mapper.protocolMapper === pairwiseType && mapper.config != null) {
        const config = object(mapper.config);
        delete config.pairwiseSubAlgorithmSalt;
        if (trusted.length && config.sectorIdentifierUri)
          checkUri(string(config.sectorIdentifierUri, 'sector identifier URI', 4096));
      }
      for (const policy of rules('allowed-protocol-mappers')) {
        const permitted = policy['allowed-protocol-mapper-types'] ?? [];
        if (typeof mapper.protocolMapper !== 'string' || !permitted.includes(mapper.protocolMapper))
          denied('Protocol mapper type not allowed');
      }
    }
  }
  for (const [field, kind] of [
    ['defaultClientScopes', 'default'],
    ['optionalClientScopes', 'optional'],
  ] as const) {
    if (data[field] === undefined) continue;
    const defaults = (await dir.assigned('scope', kind))
      .filter((s) => s.protocol === protocol)
      .map((s) => s.name);
    for (const policy of rules('allowed-client-templates')) {
      const permitted = new Set(policy['allowed-client-scopes'] ?? []);
      if (policy['allow-default-scopes']?.[0] !== 'false') for (const name of defaults) permitted.add(name);
      if (strings(data[field]).some((name) => !permitted.has(name)))
        denied('Not permitted to use specified clientScope');
    }
  }
  const urls = strings(data.redirectUris ?? existing?.redirectUris ?? []);
  const origins = [...new Set(urls.map((uri) => checkUri(uri).origin))];
  const attributes = object(data.attributes ?? {});
  const safe = pick(
    attributes,
    'pkce.code.challenge.method',
    'require.pushed.authorization.requests',
    'dpop.bound.access.tokens',
    'tls.client.certificate.bound.access.tokens',
    'x509.subjectdn',
    'request.object.signature.alg',
    'request.object.encryption.alg',
    'request.object.encryption.enc',
    'request.uris',
    'client.secret.authentication.allowed.method',
    'token.endpoint.auth.signing.alg',
    'oauth2.device.authorization.grant.enabled',
    'oidc.ciba.grant.enabled',
    'oauth2.jwt.authorization.grant.enabled',
    'ciba.backchannel.token.delivery.mode',
    'ciba.backchannel.client.notification.endpoint',
    'ciba.backchannel.auth.request.signing.alg',
    'use.refresh.tokens',
    'post.logout.redirect.uris',
    'id.token.as.detached.signature',
    'authorization.signed.response.alg',
    'authorization.encrypted.response.alg',
    'authorization.encrypted.response.enc',
    'id.token.signed.response.alg',
    'user.info.response.signature.alg',
    'id.token.encrypted.response.alg',
    'id.token.encrypted.response.enc',
    'user.info.encrypted.response.alg',
    'user.info.encrypted.response.enc',
    'use.jwks.string',
    'jwks.string',
    'clientUri',
    'logoUri',
    'policyUri',
    'tosUri',
    'backchannel.logout.url',
    'backchannel.logout.session.required',
    'backchannel.logout.revoke.offline.tokens',
    'frontchannel.logout.url',
    'frontchannel.logout.session.required',
  );
  if (Object.hasOwn(safe, 'x509.subjectdn')) safe['x509.allow.regex.pattern.comparison'] = 'false';
  for (const key of [
    'clientUri',
    'logoUri',
    'policyUri',
    'tosUri',
    'backchannel.logout.url',
    'frontchannel.logout.url',
  ])
    if (safe[key]) checkUri(string(safe[key], key, 4096));
  for (const key of ['request.uris', 'post.logout.redirect.uris']) {
    if (!safe[key]) continue;
    for (const uri of string(safe[key], key, 65536).split('##')) {
      if (key === 'post.logout.redirect.uris' && (uri === '+' || uri === '-')) continue;
      checkUri(uri);
    }
  }
  if (protocol === 'saml') {
    Object.assign(
      safe,
      pick(
        attributes,
        'saml.signing.certificate',
        'saml.encrypt',
        'saml.encryption.certificate',
        'saml.encryption.algorithm',
        'saml.encryption.keyAlgorithm',
        'saml.encryption.digestMethod',
        'saml.encryption.maskGenerationFunction',
        'saml.client.signature',
        'saml.server.signature',
        'saml.assertion.signature',
        'saml.signature.algorithm',
        'saml.force.post.binding',
        'saml.artifact.binding',
        'saml.server.signature.keyinfo.ext',
        'saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer',
        'saml.authnstatement',
        'saml_name_id_format',
        'saml_assertion_consumer_url_post',
        'saml_single_logout_service_url_post',
        'saml_assertion_consumer_url_redirect',
        'saml_single_logout_service_url_redirect',
        'saml_artifact_binding_url',
        'saml_single_logout_service_url_artifact',
        'saml_single_logout_service_url_soap',
        'saml_artifact_resolution_service_url',
      ),
    );
    for (const key of [
      'saml_assertion_consumer_url_post',
      'saml_single_logout_service_url_post',
      'saml_assertion_consumer_url_redirect',
      'saml_single_logout_service_url_redirect',
      'saml_artifact_binding_url',
      'saml_single_logout_service_url_artifact',
      'saml_single_logout_service_url_soap',
      'saml_artifact_resolution_service_url',
    ])
      if (safe[key]) checkUri(string(safe[key], key, 4096));
  }
  if (trusted.length) {
    // Check submitted metadata before projecting it onto the fields that registration can store.
    if (data.rootUrl) checkUri(string(data.rootUrl, 'root URL', 4096));
    for (const key of ['adminUrl', 'baseUrl']) {
      if (!data[key]) continue;
      const value = string(data[key], key, 4096);
      if (key === 'baseUrl' && value.startsWith('//')) checkUri('https:' + value);
      else if (!value.startsWith('/')) checkUri(value);
    }
    for (const origin of strings(data.webOrigins ?? [])) {
      if (['+', '*', 'null'].includes(origin)) continue;
      checkUri(origin.includes('://') ? origin : 'https://' + origin);
    }
    for (const key of [
      'jwks.url',
      'sectorIdentifierUri',
      'ciba.backchannel.client.notification.endpoint',
      'saml.metadataDescriptorUrl',
    ]) {
      if (attributes[key]) checkUri(string(attributes[key], key, 4096));
    }
  }
  return {
    ...pick(
      data,
      'clientId',
      'name',
      'description',
      'protocol',
      'publicClient',
      'clientAuthenticatorType',
      'standardFlowEnabled',
      'implicitFlowEnabled',
      'directAccessGrantsEnabled',
      'serviceAccountsEnabled',
      'frontchannelLogout',
      'consentRequired',
      'protocolMappers',
      'registeredNodes',
      'defaultClientScopes',
      'optionalClientScopes',
    ),
    attributes: safe,
    ...(rules('client-disabled').length && !existing ? { enabled: false } : {}),
    ...(rules('consent-required').length ? { consentRequired: true } : {}),
    fullScopeAllowed: rules('scope').length
      ? false
      : (data.fullScopeAllowed ?? existing?.fullScopeAllowed ?? true),
    redirectUris: urls,
    webOrigins: origins,
  };
}

export async function registration(tokens: Tokens, req: FastifyRequest, reply: FastifyReply, path: string) {
  const { issuer, realm } = tokens;
  const [, format, ...segments] = path.split('/');
  const id = segments.join('/');
  const oidc = format === 'openid-connect',
    saml = format === 'saml2-entity-descriptor';
  const create = req.method === 'POST',
    read = req.method === 'GET',
    remove = req.method === 'DELETE';
  if (!oidc && !saml && format !== 'default') fail(404, 'Unknown registration format');
  const origin = req.headers.origin;
  if (origin && (!/^https?:\/\//.test(origin) || URL.parse(origin)?.origin !== origin))
    denied('Invalid origin');
  // Preflight carries no bearer credential. Authorize the actual origin with the signed token.
  if (req.method === 'OPTIONS') {
    if (!origin) denied('Missing origin');
    return reply
      .headers({
        'access-control-allow-origin': origin,
        'access-control-allow-methods': 'DELETE, POST, GET, OPTIONS, PUT',
        'access-control-allow-headers': 'Authorization, DPoP, Content-Type',
        vary: 'Origin',
      })
      .code(200)
      .send();
  }
  if ((create && id) || (!create && (!id || saml)) || (!create && !read && !remove && req.method !== 'PUT'))
    fail(405, 'Method not allowed');
  const bearer = req.headers.authorization?.match(/^(?:Bearer|DPoP) (\S+)$/i)?.[1];
  if (!bearer) {
    if (create && !req.headers.authorization) denied('Registration requires authorization');
    invalid();
  }
  const event = create ? 'CLIENT_REGISTER' : remove ? 'CLIENT_DELETE' : 'CLIENT_UPDATE';
  try {
    const result = await tokens.db.transaction(async (tx) => {
      let dir = new Directory(tx, realm, undefined, tokens.dir.sectorOrigins);
      const policies = rulesFor(await registrationPolicies(dir, create), 'authenticated');
      let client: Client | undefined;
      if (!create) {
        const row = await dir.table('client').where({ name: id, container: realm.id }).forUpdate().first();
        if (!row || row.name !== id) invalid();
        client = JSON.parse(row.data) as Client;
      }
      const { current, origins, userId, source } = await authorize(dir, issuer, req, bearer, client);
      const host = new SourceHost(req.ip);
      dir = new Directory(tx, realm, undefined, tokens.dir.sectorOrigins, { userId, host });
      for (const config of policies('trusted-hosts')) {
        if (
          config['host-sending-registration-request-must-match']?.[0] !== 'false' &&
          !(await host.matches(config['trusted-hosts'] ?? [], true))
        )
          denied('Host not trusted');
      }
      if (origin) {
        const allowed = policies('registration-web-origins')
          .flatMap((c) => c['web-origins'] ?? [])
          .concat(origins);
        if (!allowed.includes(origin) && !allowed.includes('*') && new URL(issuer).origin !== origin)
          denied('Registration origin not allowed');
        reply.headers({
          'access-control-allow-origin': origin,
          'access-control-expose-headers': 'Location',
          vary: 'Origin',
        });
      }
      let keep = false;
      if (client && oidc && client.protocol !== 'openid-connect') fail(400, 'Expected OpenID Connect client');
      if (client && remove) {
        await removeClient(dir, client);
        await userEvent(dir, req.ip, event, { clientId: client.clientId });
        return null;
      }
      if (!read) {
        const input = saml ? convertDescription(req.body) : object(req.body);
        if (saml && input.protocol !== 'saml') fail(400, 'Expected SAML metadata');
        if (oidc && create && input.client_id !== undefined) fail(400, 'Client Identifier included');
        const data = oidc ? oidcDescription(input, client) : input;
        if (client && client.clientId !== data.clientId) fail(400, 'Client Identifier modified');
        if (!client) data.clientId ??= randomUUID();
        const name = string(data.clientId, 'clientId');
        if (name === '.' || name === '..') fail(400, 'Invalid client identifier');
        if (create && (await dir.byName('client', name))) fail(400, 'Client Identifier in use');
        const saved = await dir.clientWithPolicies(await restricted(dir, data, policies, client), client, {
          generatedId: create && oidc ? name : undefined,
          source,
          // Policies inspect submitted metadata before registration filters and derives stored fields.
          registration: data,
        });
        client = saved.client;
        keep =
          !!current && saved.rules.some((e) => e.executor === 'registration-access-token-rotation-disabled');
        await userEvent(dir, req.ip, event, { clientId: client.clientId });
      }
      if (!client) invalid();
      const token = read || keep ? current : await rotate(dir, issuer, client, origins);
      const location =
        issuer +
        '/clients-registrations/' +
        (oidc ? 'openid-connect' : 'default') +
        '/' +
        encodeURIComponent(client.clientId);
      const body = oidc
        ? {
            ...oidcRepresentation(client, await dir.secret(client)),
            registration_client_uri: location,
            registration_access_token: token,
            ...(create ? { client_id_issued_at: now() } : {}),
          }
        : await nativeRepresentation(dir, client, token);
      return { location, body };
    });
    if (!result) return reply.code(204).send();
    if (create) reply.code(201).header('Location', result.location);
    return result.body;
  } catch (error) {
    if (!read && (error instanceof HttpError || duplicate(error)))
      await userEvent(tokens.dir, req.ip, event + '_ERROR', {
        error:
          error instanceof HttpError ? (error.oauth ?? 'invalid_client_metadata') : 'invalid_client_metadata',
      });
    if (duplicate(error)) fail(400, 'Client Identifier in use', 'invalid_client_metadata');
    if (error instanceof HttpError && error.status === 400 && !error.oauth)
      fail(400, error.message, 'invalid_client_metadata');
    throw error;
  }
}
