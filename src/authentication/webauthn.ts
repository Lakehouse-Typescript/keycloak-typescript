import { keyLookup } from './webauthn-record.js';
import { enrollmentProof } from './enrollment-proof.js';
import type { ActionProof } from './action-age.js';
import { factorProof, nextCredentialPosition } from './credentials.js';
import { randomUUID } from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import type { Tokens } from '../oidc/tokens.js';
import type { DB } from '../database.js';
import type { User } from '../model.js';
import { keyKind, webAuthnPolicy, type KeyKind, type RegistrationAction } from './webauthn-policy.js';
import { fail, object, string, strings } from '../http.js';

export interface Registration {
  optional?: boolean;
  action: RegistrationAction;
  userId: string;
  credential: ActionProof;
}
export interface Factor {
  kind?: KeyKind;
  userId: string;
  credential: string;
}
export interface Ceremony {
  challenge: string;
  kind: KeyKind;
  rpID: string;
}
export async function userKeys(db: DB, userId: string, kind: KeyKind, rpID: string) {
  const rows = await db('webauthn_keys as k')
    .join('credentials as c', 'c.id', 'k.credential_id')
    .where({ 'c.user_id': userId, 'c.type': kind, 'k.rp_id': rpID })
    .select('k.external_id', 'k.transports');
  return rows.map((r) => ({ id: r.external_id as string, transports: strings(JSON.parse(r.transports)) }));
}
export async function prepareWebAuthn(
  tokens: Tokens,
  registration?: Registration,
  factor?: Factor,
  selectedId?: string,
) {
  const kind = registration
    ? keyKind(registration.action)
    : factor
      ? (factor.kind ?? 'webauthn')
      : 'webauthn-passwordless';
  const p = webAuthnPolicy(tokens.realm, tokens.issuer, kind);
  const { rpID, userVerification, timeout } = p;
  if (registration) {
    const user = await tokens.dir.get('user', registration.userId);
    const options = await generateRegistrationOptions({
      rpID,
      rpName: p.rpName,
      userID: new TextEncoder().encode(user.id),
      userName: user.username,
      userDisplayName: [user.firstName, user.lastName].filter(Boolean).join(' ') || user.username,
      timeout,
      attestationType: p.attestation === 'indirect' ? 'direct' : p.attestation,
      supportedAlgorithmIDs: p.algorithms,
      excludeCredentials: p.exclude ? await userKeys(tokens.db, user.id, kind, rpID) : [],
      authenticatorSelection: {
        residentKey: p.residentKey,
        userVerification,
        ...(p.attachment ? { authenticatorAttachment: p.attachment } : {}),
      },
      extensions: { credProps: true },
    });
    if (p.attestation === 'indirect') options.attestation = 'indirect';
    return { options, ceremony: { challenge: options.challenge, rpID, kind } };
  }
  const account = factor?.userId ?? selectedId;
  const allowCredentials = account ? await userKeys(tokens.db, account, kind, rpID) : [];
  if (account && !allowCredentials.length) fail(400, 'A registered security key is required');
  const options = await generateAuthenticationOptions({ rpID, timeout, userVerification, allowCredentials });
  return { options, ceremony: { challenge: options.challenge, rpID, kind } };
}
function parseResponse(raw: string | undefined) {
  try {
    return object(JSON.parse(string(raw, 'WebAuthn response', 131072)));
  } catch {
    fail(400, 'Invalid WebAuthn response');
  }
}
function requirements(tokens: Tokens, step: Ceremony) {
  const p = webAuthnPolicy(tokens.realm, tokens.issuer, step.kind);
  if (p.rpID !== step.rpID) fail(400, 'The relying party changed during sign-in');
  return {
    expectedRPID: p.rpID,
    expectedChallenge: step.challenge,
    expectedOrigin: p.origins,
    requireUserVerification: p.userVerification === 'required',
  };
}
export async function registerKey(
  tokens: Tokens,
  step: Ceremony,
  registration: Registration,
  raw: string | undefined,
  label: string | undefined,
  identityLink?: string,
) {
  const { db, dir, realm } = tokens;
  if (step.kind !== keyKind(registration.action)) fail(400, 'Wrong registration type');
  const response = parseResponse(raw) as unknown as RegistrationResponseJSON;
  const policy = webAuthnPolicy(realm, tokens.issuer, step.kind);
  const verification = await verifyRegistrationResponse({
    response,
    ...requirements(tokens, step),
    supportedAlgorithmIDs: policy.algorithms,
  }).catch(() => fail(400, 'Unable to verify the new credential'));
  if (!verification.verified) fail(400, 'Unable to verify the new credential');
  const { credential, aaguid, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
  if (credential.id !== response.id) fail(400, 'Credential ID mismatch');
  if (policy.allowed.length && !policy.allowed.includes(aaguid.toLowerCase()))
    fail(400, 'This authenticator is outside the realm policy');
  if (policy.residentKey === 'required' && response.clientExtensionResults?.credProps?.rk === false)
    fail(400, 'A discoverable credential is required');
  const userId = registration.userId;
  return db.transaction(async (tx) => {
    const row = await tx('entities')
      .where({ id: userId, realm: dir.realm.id, kind: 'user' })
      .forUpdate()
      .first();
    if (
      !row ||
      !(await enrollmentProof(tx, userId, registration.credential, identityLink, registration.action))
    )
      fail(400, 'Sign in again to register a credential');
    const user: User = JSON.parse(row.data);
    if (!user.enabled || user.serviceAccountClientId) fail(400, 'Account unavailable');
    const id = randomUUID();
    const position = await nextCredentialPosition(tx, userId);
    await tx('credentials').insert({
      id,
      user_id: userId,
      type: step.kind,
      secret: JSON.stringify({ attestationStatementFormat: verification.registrationInfo.fmt }),
      created: Date.now(),
      position,
      label: label?.trim()
        ? string(label.trim(), 'device name')
        : step.kind === 'webauthn'
          ? 'Security key'
          : 'Passkey',
    });
    await tx('webauthn_keys').insert({
      credential_id: id,
      lookup: keyLookup(step.rpID, credential.id),
      rp_id: step.rpID,
      external_id: credential.id,
      public_key: Buffer.from(credential.publicKey).toString('base64url'),
      aaguid,
      counter: credential.counter,
      transports: JSON.stringify(strings(credential.transports ?? [])),
      backed_up: credentialBackedUp,
      device_type: credentialDeviceType,
    });
    user.requiredActions = user.requiredActions.filter((a) => a !== registration.action);
    await tx('entities')
      .where({ id: userId })
      .update({ data: JSON.stringify(user) });
    return user;
  });
}
export async function authenticateKey(
  tokens: Tokens,
  step: Ceremony,
  raw: string | undefined,
  factor?: Factor,
  identityLink?: string,
  selectedId?: string,
  dedicated = false,
) {
  const { db, realm } = tokens;
  const reject = (): never => fail(400, 'Unable to verify this credential');
  if (
    factor
      ? step.kind !== (factor.kind ?? 'webauthn')
      : step.kind !== 'webauthn-passwordless' ||
        (!dedicated && !realm.webAuthnPolicyPasswordlessPasskeysEnabled)
  )
    reject();
  const response = parseResponse(raw) as unknown as AuthenticationResponseJSON;
  const row = await db('webauthn_keys as k')
    .join('credentials as c', 'k.credential_id', 'c.id')
    .join('entities as u', 'c.user_id', 'u.id')
    .where({
      'u.realm': realm.id,
      'u.kind': 'user',
      'c.type': step.kind,
      'k.lookup': keyLookup(step.rpID, string(response.id, 'credential ID', 4096)),
    })
    .select('k.*', 'c.user_id')
    .first();
  if (
    !row ||
    row.external_id !== response.id ||
    row.rp_id !== step.rpID ||
    (selectedId && selectedId !== row.user_id) ||
    (factor && factor.userId !== row.user_id)
  )
    reject();
  const handle = response.response?.userHandle;
  if (
    ((!factor && !(dedicated && selectedId)) || handle) &&
    handle !== Buffer.from(row.user_id).toString('base64url')
  )
    reject();
  const verified = await verifyAuthenticationResponse({
    response,
    ...requirements(tokens, step),
    credential: {
      id: row.external_id,
      publicKey: new Uint8Array(Buffer.from(row.public_key, 'base64url')),
      counter: Number(row.counter),
    },
  }).catch(reject);
  if (!verified.verified) reject();
  return db.transaction(async (tx) => {
    const account = await tx('entities')
      .where({ id: row.user_id, realm: realm.id, kind: 'user' })
      .forUpdate()
      .first();
    if (!account) reject();
    const user: User = JSON.parse(account.data);
    if (!user.enabled || user.serviceAccountClientId) reject();
    if (factor && !(await factorProof(tx, user.id, factor.credential, identityLink))) reject();
    const key = await tx('webauthn_keys').where({ credential_id: row.credential_id }).forUpdate().first();
    if (!key || Number(key.counter) !== Number(row.counter)) reject();
    await tx('webauthn_keys').where({ credential_id: row.credential_id }).update({
      counter: verified.authenticationInfo.newCounter,
      backed_up: verified.authenticationInfo.credentialBackedUp,
      device_type: verified.authenticationInfo.credentialDeviceType,
    });
    await tx('login_failures').where({ user_id: user.id }).del();
    return { user, credential: row.credential_id as string };
  });
}
