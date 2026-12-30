import type { FastifyReply, FastifyRequest } from 'fastify';
import { tokenLevel } from '../authentication/assurance.js';
import {
  credentials,
  publicCredential,
  storedLabel,
  type CredentialSummary,
} from '../authentication/credentials.js';
import { userEvent } from '../observability/events.js';
import {
  actionEnabled,
  authentication,
  boundFlow,
  removalLevel,
  enabledCredentialTypes,
} from '../browser/flows.js';
import { fail, params } from '../http.js';
import { Directory } from '../model.js';
import { recoveryThreshold } from './password-policy.js';
import { recoveryAction, recoveryMetadata, recoveryType } from '../authentication/recovery-config.js';
import type { Tokens } from '../oidc/tokens.js';
import { registrationActions } from '../authentication/webauthn-policy.js';

type Verified = NonNullable<Awaited<ReturnType<Tokens['resource']>>>;

const providers = [
  ['password', 'basic-authentication', 'Password', 'UPDATE_PASSWORD'],
  ['otp', 'two-factor', 'OTP', 'CONFIGURE_TOTP'],
  [recoveryType, 'two-factor', 'RecoveryAuthnCodes', recoveryAction],
  ['webauthn', 'two-factor', 'WebAuthn', registrationActions[0]],
  ['webauthn-passwordless', 'passwordless', 'WebAuthnPasswordless', registrationActions[1]],
] as const;

async function list(dir: Directory, userId: string, query: Record<string, string>) {
  const { db, realm } = dir;
  const state = await authentication(db, realm.id);
  const enabled = enabledCredentialTypes(state, realm);
  const include = !query['user-credentials'] || query['user-credentials'].toLowerCase() === 'true';
  const selected = providers.filter(([type]) => enabled.has(type) && (!query.type || query.type === type));
  if (!selected.length) return [];
  const records = include
    ? await credentials(
        db,
        userId,
        selected.map(([type]) => type),
      )
    : [];
  const configured = include
    ? records.some((c) => c.type === 'password')
    : selected.some(([type]) => type === 'password') &&
      !!(await db('credentials')
        .where({ user_id: userId })
        .whereIn('type', ['password', 'ldap-password'])
        .first('id'));
  const recovery = state.actions.find((a) => a.alias === recoveryAction);
  const threshold = Number(recovery?.config.warning_threshold ?? recoveryThreshold(realm.passwordPolicy));
  function metadata(credential: CredentialSummary) {
    if (credential.type === recoveryType)
      return {
        credential,
        ...recoveryMetadata(JSON.parse(credential.credentialData!).remainingCodes, threshold),
      };
    if (credential.federationLink)
      return {
        credential: { id: credential.type + '-id', type: credential.type, createdDate: -1, priority: 0 },
      };
    return { credential };
  }
  return selected.flatMap(([type, category, icon, action]) => {
    const allowed = actionEnabled(state, action);
    const matches = records.filter((c) => c.type === type);
    if (include && !allowed && !matches.length) return [];
    return [
      {
        type,
        category,
        displayName: type + '-display-name',
        helptext: type + '-help-text',
        iconCssClass: 'kcAuthenticator' + icon + 'Class',
        ...(allowed
          ? type === 'password' && configured
            ? { updateAction: action }
            : { createAction: action }
          : {}),
        removeable: type !== 'password',
        ...(include ? { userCredentialMetadatas: matches.map(metadata) } : {}),
      },
    ];
  });
}

function credentialLabel(req: FastifyRequest) {
  if (req.headers['content-type']?.split(';')[0]?.trim().toLowerCase() !== 'application/json')
    fail(415, 'Expected a JSON label');
  const value = req.body;
  if (value === null) return null;
  if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean')
    fail(400, 'Invalid credential label');
  return storedLabel(String(value));
}

export async function accountCredentials(
  req: FastifyRequest,
  reply: FastifyReply,
  dir: Directory,
  verified: Verified,
  path: string,
) {
  const { user, session, client, payload } = verified;
  const { db, realm } = dir;
  if (req.method === 'GET' && /^credentials\/?$/.test(path)) return list(dir, user.id, params(req.query));
  const match = /^credentials\/([^/]+)(\/label)?\/?$/.exec(path);
  if (!match || req.method !== (match[2] ? 'PUT' : 'DELETE')) fail(404, 'Unknown credential operation');
  const id = match[1]!;
  await db.transaction(async (tx) => {
    const owner = await tx('entities')
      .where({ realm: realm.id, kind: 'user', id: user.id })
      .forUpdate()
      .first('id');
    if (!owner) fail(404, 'Account not found');
    const key = () => publicCredential(tx, user.id, id).whereNot({ type: 'password-history' });
    const row = await key().forUpdate().first('type', 'label');
    if (!row) fail(404, 'Credential not found');
    if (match[2]) {
      await key().update({ label: credentialLabel(req) });
      return;
    }
    const type: string = row.type;
    if (type === 'password' || !providers.some((p) => p[0] === type))
      fail(400, 'Credential type cannot be removed');
    const current = tokenLevel(client, realm, payload.acr);
    const state = await authentication(tx, realm.id, true);
    const required = removalLevel(state, boundFlow(state, realm, client, 'browser'), type);
    if (current === undefined || current < required) fail(403, 'Insufficient authentication level');
    if (
      type === 'webauthn-passwordless' &&
      !(await tx('credentials')
        .where({ user_id: user.id })
        .whereNot({ id })
        .whereIn('type', ['password', 'ldap-password', 'webauthn-passwordless'])
        .first('id'))
    )
      fail(400, 'Keep a sign-in method for this account');
    await key().delete();
    const audit = new Directory(tx, realm);
    const event = {
      clientId: client.clientId,
      userId: user.id,
      sessionId: session.sign_in ?? session.id,
      details: {
        credential_type: type,
        selected_credential_id: id,
        ...(row.label ? { credential_user_label: row.label } : {}),
      },
    };
    if (type === 'otp') await userEvent(audit, req.ip, 'REMOVE_TOTP', event);
    await userEvent(audit, req.ip, 'REMOVE_CREDENTIAL', event);
  });
  return reply.code(204).send();
}
