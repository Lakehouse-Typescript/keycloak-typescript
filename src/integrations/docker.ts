import { createHash, randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { importJWK, SignJWT } from 'jose';
import { Secret } from 'otpauth';
import { dockerMapper, dockerProtocol, dockerSettings } from './docker-config.js';
import { userEvent } from '../observability/events.js';
import { actionEnabled, authentication, registryFlow } from '../browser/flows.js';
import { fail, now, object, params } from '../http.js';
import { enabledAtAdmission } from '../ldap/ldap-validation.js';
import { Directory, realmByName, type Client, type User } from '../model.js';
import { expiredPassword } from '../account/password-policy.js';
import { publicKeyPem, selectKey } from '../realm/realm-keys.js';
import type { Tokens } from '../oidc/tokens.js';
import { needsProfile } from '../account/user-profile.js';

interface Access {
  type: string;
  name: string;
  actions: string[];
}

function accessList(raw: unknown): Access[] {
  if (raw === undefined) return [];
  const malformed = (): never => fail(400, 'scope parameter is malformed', 'invalid_request');
  return (Array.isArray(raw) ? raw : [raw]).flatMap((value) => {
    if (typeof value !== 'string' || !value) return malformed();
    return value
      .trimEnd()
      .split(' ')
      .map((item) => {
        let decoded;
        try {
          decoded = decodeURIComponent(item.replaceAll('+', ' '));
        } catch {
          return malformed();
        }
        const [type, name, permissions, ...extra] = decoded.split(':');
        if (!type || !name || !permissions || extra.length || /[\s\u0000-\u001f]/.test(decoded))
          return malformed();
        const actions = permissions.split(',');
        if (actions.includes('')) return malformed();
        return { type, name, actions };
      });
  });
}

function basic(header?: string) {
  const encoded = /^Basic +([A-Za-z0-9+/]+=*)$/i.exec(header ?? '')?.[1];
  if (!encoded) return;
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.toString('base64').replace(/=+$/, '') !== encoded.replace(/=+$/, '')) return;
  const value = bytes.toString('utf8'),
    separator = value.indexOf(':');
  if (
    separator < 1 ||
    separator > 255 ||
    value.includes('\0') ||
    value.includes('\uFFFD') ||
    value.length - separator > 4097
  )
    return;
  return { username: value.slice(0, separator), password: value.slice(separator + 1) };
}

async function grants(dir: Directory, client: Client) {
  const allow = (m: { protocol: string; protocolMapper: string }) =>
    m.protocol === dockerProtocol && m.protocolMapper === dockerMapper;
  if (client.protocolMappers.some(allow)) return true;
  if (!client.defaultClientScopes.length) return false;
  const defaults = new Set(client.defaultClientScopes);
  return (await dir.list('scope')).some(
    (s) => s.protocol === dockerProtocol && defaults.has(s.name) && s.protocolMappers.some(allow),
  );
}

async function issue(dir: Directory, issuer: string, user: User, client: Client, access: Access[]) {
  const { realm, db } = dir;
  const { key } = await selectKey(db, realm, 'RS256');
  // Registry v2 identifies an RSA key by the first 30 bytes of its SPKI digest.
  const fingerprint = createHash('sha256')
    .update(Buffer.from(publicKeyPem(key), 'base64'))
    .digest()
    .subarray(0, 30);
  const kid = Secret.fromHex(fingerprint.toString('hex')).base32.match(/.{4}/g)!.join(':');
  const iat = now(),
    expires_in = realm.accessTokenLifespan;
  const token = await new SignJWT({ typ: 'Bearer', azp: client.clientId, access })
    .setProtectedHeader({ typ: 'JWT', alg: 'RS256', kid })
    .setIssuer(issuer)
    .setSubject(user.username)
    .setAudience(client.clientId)
    .setJti(randomUUID())
    .setIssuedAt(iat)
    .setNotBefore(iat)
    .setExpirationTime(iat + expires_in)
    .sign(await importJWK(key, 'RS256'));
  return { token, expires_in, issued_at: new Date(iat * 1000).toISOString().replace('.000Z', 'Z') };
}

export async function registryAuth(req: FastifyRequest, reply: FastifyReply, tokens: Tokens, dummy: string) {
  const { dir, realm, db } = tokens;
  if (!dockerSettings(db)) fail(404, 'Docker Registry protocol is disabled');
  if (req.method !== 'GET') fail(405, 'Method not allowed');
  reply.header('Cache-Control', 'no-store').header('Pragma', 'no-cache');
  const { scope, ...rest } = object(req.query);
  const { service } = params(rest);
  const error = async (reason: string, description: string, kind = 'invalid_request'): Promise<never> => {
    await userEvent(dir, req.ip, 'LOGIN_ERROR', { ...(service ? { clientId: service } : {}), error: reason });
    return fail(400, description, kind);
  };
  if (service === undefined) return error('invalid_request', 'service parameter must be provided');
  const client = await dir.byName('client', service);
  if (!client || client.protocol !== dockerProtocol)
    return error(
      'client_not_found',
      "Client specified by 'service' parameter does not exist",
      'invalid_client',
    );
  if (!client.enabled)
    return error('client_disabled', "Client specified by 'service' is disabled", 'invalid_client');
  let requested: Access[];
  try {
    requested = accessList(scope);
  } catch (e) {
    await userEvent(dir, req.ip, 'LOGIN_ERROR', { clientId: service, error: 'invalid_request' });
    throw e;
  }
  const credentials = basic(req.headers.authorization);
  if (!credentials) return error('invalid_request', 'HTTP Basic credentials required');
  const denied = async () => {
    await userEvent(dir, req.ip, 'LOGIN_ERROR', {
      clientId: service,
      error: 'invalid_user_credentials',
      details: { auth_method: dockerProtocol },
    });
    return reply.code(401).send({
      errors: [
        {
          code: 'UNAUTHORIZED',
          message: 'Invalid username or password.',
          detail: requested.length ? requested : [{}],
        },
      ],
    });
  };
  const login = await dir.authenticate(
    credentials.username,
    credentials.password,
    dummy,
    req.ip,
    undefined,
    undefined,
    true,
  );
  if (!login || login.user.username.toLowerCase() !== credentials.username.toLowerCase()) return denied();
  // The registry gets a transient grant. Recheck the client, flow and account before signing it.
  const result = await db.transaction(async (tx) => {
    const current = await realmByName(tx, realm.realm, true);
    if (!current?.enabled || current.id !== realm.id) return;
    const locked = new Directory(tx, current);
    const app = await locked.byName('client', service);
    if (!app?.enabled || app.protocol !== dockerProtocol || app.id !== client.id) return;
    const row = await locked.table('user').where({ id: login.user.id }).forUpdate().first('data');
    if (!row) return;
    const user: User = JSON.parse(row.data);
    const state = await authentication(tx, realm.id);
    registryFlow(state, current.dockerAuthenticationFlow);
    if (
      !user.enabled ||
      user.username !== login.user.username ||
      user.serviceAccountClientId ||
      user.requiredActions.length ||
      (current.verifyEmail && !user.emailVerified) ||
      (actionEnabled(state, 'UPDATE_PASSWORD') &&
        expiredPassword(current.passwordPolicy, login.password.created)) ||
      (actionEnabled(state, 'VERIFY_PROFILE') && needsProfile(current, user, '')) ||
      !(await enabledAtAdmission(tx, dir, user)) ||
      !(await tx('credentials')
        .where({ user_id: user.id, id: login.password.id })
        .whereIn('type', ['password', 'ldap-password'])
        .first('id'))
    )
      return;
    const response = await issue(
      locked,
      tokens.issuer,
      user,
      app,
      (await grants(locked, app)) ? requested : [],
    );
    await userEvent(locked, req.ip, 'LOGIN', {
      clientId: service,
      userId: user.id,
      details: { auth_method: dockerProtocol, username: user.username },
    });
    return response;
  });
  return result ?? denied();
}
