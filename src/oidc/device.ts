import type { OtpEvidence } from '../authentication/conditional-otp.js';
import { requestAssurance, type Assurance } from '../authentication/assurance.js';
import { FlowDenied } from '../browser/flow-conditions.js';
import { browserLimits } from '../browser/flows.js';
import { SessionDenied } from '../sessions/session-count.js';
import { saveConsent } from '../account/consent.js';
import { Directory } from '../model.js';
import { randomInt } from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type { Client, User } from '../model.js';
import { clientAuth, requireReady, type Tokens } from './tokens.js';
import { requestedScopes } from '../claims/scopes.js';
import { digest, fail, form, invalidGrant, now, random } from '../http.js';
import { cors } from '../web.js';

export const deviceGrant = 'urn:ietf:params:oauth:grant-type:device_code';
export function deviceEnabled(client: Client) {
  return (
    client.enabled &&
    client.protocol === 'openid-connect' &&
    !client.bearerOnly &&
    client.attributes['oauth2.device.authorization.grant.enabled'] === 'true'
  );
}
function duration(value: string | undefined, fallback: number) {
  const seconds = Number(value);
  return Number.isSafeInteger(seconds) && seconds > 0 && seconds <= 86400 ? seconds : fallback;
}
function normalize(code: string) {
  return code.toUpperCase().replace(/[\s-]/g, '');
}
export async function startDevice(req: FastifyRequest, reply: FastifyReply, tokens: Tokens) {
  const data = form(req);
  const client = await clientAuth(req, tokens, data, 'OAUTH2_DEVICE_AUTH');
  cors(req, reply, client);
  if (!deviceEnabled(client)) fail(400, 'Device authorization is disabled', 'unauthorized_client');
  const device_code = random(),
    alphabet = 'BCDFGHJKLMNPQRSTVWXZ';
  const code = Array.from({ length: 8 }, () => alphabet[randomInt(alphabet.length)]).join('');
  const user_code = code.slice(0, 4) + '-' + code.slice(4);
  const verification_uri = tokens.issuer + '/device';
  const expires_in = duration(
    client.attributes['oauth2.device.code.lifespan'],
    tokens.realm.oauth2DeviceCodeLifespan,
  );
  const interval = duration(
    client.attributes['oauth2.device.polling.interval'],
    tokens.realm.oauth2DevicePollingInterval,
  );
  const scope = await requestedScopes(tokens.dir, client, data.scope);
  await tokens.db('devices').insert({
    id: digest(device_code),
    user_code: digest(code),
    realm: tokens.realm.id,
    client_id: client.id,
    state: 'pending',
    expires: now() + expires_in,
    poll_seconds: interval,
    available: 0,
    scope,
    nonce: data.nonce ?? null,
  });
  return {
    device_code,
    user_code,
    verification_uri,
    verification_uri_complete: verification_uri + '?user_code=' + user_code,
    expires_in,
    interval,
  };
}
export async function findDevice(tokens: Tokens, code: string) {
  const value = normalize(code);
  const row = await tokens
    .db('devices')
    .whereNull('ciba')
    .where({ realm: tokens.realm.id, user_code: digest(value), state: 'pending' })
    .where('expires', '>', now())
    .first();
  if (!row) fail(400, 'The device code is invalid or has expired');
  const client = await tokens.dir.get('client', row.client_id);
  if (!deviceEnabled(client)) fail(400, 'Device authorization is disabled');
  return {
    clientId: client.id,
    scope: row.scope as string,
    device: { id: row.id as string, code: value.slice(0, 4) + '-' + value.slice(4), name: client.clientId },
  };
}
export async function decideDevice(
  tokens: Tokens,
  reply: FastifyReply,
  client: Client,
  id: string,
  user: User,
  approve: boolean,
  scopeIds: string[],
  used: string[] = [],
  completed?: Record<string, number>,
  assurance?: Assurance,
  { otpHeaderVotes, selectedOtp }: OtpEvidence = {},
) {
  if (approve) requireReady(tokens.dir, user);
  await tokens.db.transaction(async (tx) => {
    const updated = await tx('devices')
      .where({ id, realm: tokens.realm.id, client_id: client.id, state: 'pending' })
      .where('expires', '>', now())
      .update({
        state: approve ? 'approved' : 'denied',
        user_id: user.id,
        completed_executions: approve && completed ? JSON.stringify(completed) : null,
        assurance: approve && assurance ? JSON.stringify(assurance) : null,
        used_credentials: approve
          ? JSON.stringify(otpHeaderVotes || selectedOtp ? { used, otpHeaderVotes, selectedOtp } : used)
          : null,
      });
    if (!updated) fail(400, 'The device code is invalid or has expired');
    if (approve) await saveConsent(new Directory(tx, tokens.realm), user, client, scopeIds);
  });
  const title = approve ? 'Device connected' : 'Access declined';
  return reply
    .type('text/html; charset=utf-8')
    .send(
      '<!doctype html><html lang="en"><title>' +
        title +
        '</title><main><h1>' +
        title +
        '</h1><p>You can close this window.</p></main></html>',
    );
}
export async function pollDevice(tokens: Tokens, client: Client, data: Record<string, string>) {
  if (!deviceEnabled(client)) return invalidGrant('Device authorization is disabled');
  if (!data.device_code) fail(400, 'Missing device_code', 'invalid_request');
  const where = { id: digest(data.device_code), client_id: client.id, realm: tokens.realm.id };
  const row = await tokens.db('devices').whereNull('ciba').where(where).first();
  if (!row) return invalidGrant('Device code not valid');
  if (row.expires <= now()) fail(400, 'Device code is expired', 'expired_token');
  const updated = await tokens
    .db('devices')
    .where(where)
    .where('available', '<=', now())
    .update({ available: now() + row.poll_seconds });
  if (!updated) fail(400, 'Slow down', 'slow_down');
  if (row.state === 'pending') fail(400, 'Authorization is pending', 'authorization_pending');
  if (
    !(await tokens
      .db('devices')
      .where({ ...where, state: row.state })
      .del())
  )
    return invalidGrant();
  if (row.state !== 'approved') fail(400, 'Access denied', 'access_denied');
  const user = await tokens.dir.get('user', row.user_id);
  if (!user.enabled) return invalidGrant();
  requireReady(tokens.dir, user);
  const assurance: Assurance = row.assurance
    ? JSON.parse(row.assurance)
    : requestAssurance(client, tokens.realm);
  const proof = row.used_credentials ? JSON.parse(row.used_credentials) : ['password'];
  try {
    return await tokens.issueNew(
      client,
      user,
      row.scope,
      true,
      row.nonce ?? undefined,
      await browserLimits(
        tokens.dir,
        client,
        user,
        row.scope,
        Array.isArray(proof) ? proof : proof.used,
        false,
        [],
        assurance,
        Array.isArray(proof) ? {} : { otpHeaderVotes: proof.otpHeaderVotes, selectedOtp: proof.selectedOtp },
      ),
      row.completed_executions ? JSON.parse(row.completed_executions) : undefined,
      assurance,
    );
  } catch (error) {
    if (error instanceof FlowDenied) fail(400, 'Access denied', 'access_denied');
    if (error instanceof SessionDenied) fail(400, 'There are too many sessions', 'access_denied');
    throw error;
  }
}
