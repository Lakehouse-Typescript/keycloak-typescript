import { enrollmentProof } from './enrollment-proof.js';
import { certificateGrant } from '../certificates/x509-config.js';
import { requestAssurance } from './assurance.js';
import { completed } from './auth-methods.js';
import type { SessionLimit } from '../sessions/session-count.js';
import type { ActionProof } from './action-age.js';
import { escape } from '../browser/browser-page.js';
import { endOtherSessions, nextCredentialPosition } from './credentials.js';
import {
  actionEnabled,
  authentication,
  boundFlow,
  factors,
  steps,
  type Authentication,
} from '../browser/flows.js';
import { recoveryAction, recoveryProvider, recoveryType } from './recovery-config.js';
import { createHmac, randomUUID } from 'node:crypto';
import { HOTP, Secret, TOTP, URI } from 'otpauth';
import QRCode from 'qrcode';
import { otpData } from './otp-data.js';
import { duplicate, type DB } from '../database.js';
import type { Client, Directory, Realm, User } from '../model.js';
import { fail, now, string } from '../http.js';

export function newAuthenticator(realm: Realm, user: User) {
  const options = {
    issuer: realm.realm,
    label: user.username,
    algorithm: realm.otpPolicyAlgorithm.replace('Hmac', ''),
    digits: realm.otpPolicyDigits,
    secret: new Secret({ size: 20 }),
  };
  return (
    realm.otpPolicyType === 'hotp'
      ? new HOTP({ ...options, counter: realm.otpPolicyInitialCounter })
      : new TOTP({ ...options, period: realm.otpPolicyPeriod })
  ).toString();
}
export async function setupFields(uri: string) {
  const otp = URI.parse(uri);
  const moving =
    otp instanceof HOTP
      ? 'Counter-based, initial counter ' + otp.counter
      : 'Time-based, ' + otp.period + ' seconds';
  const image = await QRCode.toDataURL(uri, { width: 224, margin: 3 });
  return `<p>Scan this code with your authenticator app.</p>
    <img width="224" height="224" style="display:block;max-width:100%;height:auto;margin:0 auto" src="${image}" alt="Authenticator setup QR code">
    <details><summary>Enter a setup key instead</summary><p id="kc-totp-secret-key">${otp.secret.base32}</p><p>${moving}, ${otp.digits} digits, ${escape(otp.algorithm)}</p></details>
    <label for="userLabel">Device name</label><input id="userLabel" name="userLabel" maxlength="255" autocomplete="off">`;
}
type Metadata = ReturnType<typeof otpData>;
interface Device {
  id: string;
  secret: string;
  otp_data: string;
}

function validate(uri: string, data: Metadata, token: string, realm: Realm) {
  if (!/^\d{6,8}$/.test(token)) return;
  const otp = URI.parse(uri);
  const window = realm.otpPolicyLookAheadWindow;
  if (otp instanceof HOTP) {
    // The library's window is symmetric. Counter-based devices only move forward.
    for (let counter = data.counter; counter <= data.counter + window; counter++) {
      if (otp.validate({ token, counter, window: 0 }) === 0) return { counter: counter + 1 };
    }
    return;
  }
  if (otp.validate({ token, window }) === null) return;
  if (realm.otpPolicyCodeReusable) return {};
  const fingerprint = createHmac('sha256', uri).update(token).digest('hex');
  return { use: { fingerprint, expires: now() + otp.period * (2 * window + 1) } };
}

async function consume(dir: Directory, device: Device, token: string) {
  const data: Metadata = JSON.parse(device.otp_data);
  const match = validate(device.secret, data, token, dir.realm);
  if (!match) return false;
  if (match.counter !== undefined) {
    const changed = await dir
      .db('credentials')
      .where({ id: device.id, otp_data: device.otp_data })
      .update({
        otp_data: JSON.stringify({ ...data, counter: match.counter }),
      });
    return changed === 1;
  }
  if (!match.use) return true;
  const identity = { credential_id: device.id, fingerprint: match.use.fingerprint };
  try {
    await dir.db('otp_uses').insert({ ...identity, expires: match.use.expires });
    return true;
  } catch (error) {
    if (!duplicate(error)) throw error;
    // A previous use may have expired since the last periodic cleanup.
    return (
      (await dir
        .db('otp_uses')
        .where(identity)
        .where('expires', '<=', now())
        .update({ expires: match.use.expires })) === 1
    );
  }
}

function otpRecords(db: DB, userId: string) {
  return db('credentials')
    .where({ user_id: userId, type: 'otp' })
    .orderBy(['position', 'created', 'id'])
    .select('id', 'secret', 'otp_data');
}
export async function otpDevices(db: DB, userId: string, selected?: string, showSingle = false) {
  const devices = await db('credentials')
    .where({ user_id: userId, type: 'otp' })
    .orderBy(['position', 'created', 'id'])
    .select('id', 'label');
  if (devices.length < (showSingle ? 1 : 2)) return '';
  const chosen = devices.find((d) => d.id === selected) ?? devices[0];
  const controls = devices
    .map((device, index) => {
      const id = 'kc-otp-credential-' + index;
      return (
        '<label for="' +
        id +
        '"><input type="radio" id="' +
        id +
        '" name="selectedCredentialId" value="' +
        escape(device.id) +
        '"' +
        (device === chosen ? ' checked' : '') +
        '><span>' +
        escape(device.label || 'Authenticator ' + (index + 1)) +
        '</span></label>'
      );
    })
    .join('');
  return (
    '<fieldset id="kc-otp-credentials"><legend>Choose an authenticator</legend>' + controls + '</fieldset>'
  );
}
export async function verifySelectedOtp(dir: Directory, userId: string, code: string, selected?: string) {
  const query = otpRecords(dir.db, userId);
  if (selected) query.where({ id: selected });
  const device = await query.first();
  return !!device && consume(dir, device, code);
}
export async function verifyOtp(
  dir: Directory,
  client: Client,
  user: User,
  code: string,
  scope: string,
  limits: SessionLimit[],
  state: Authentication,
  proof: 'password' | 'certificate' | 'certificate-password',
) {
  const rows = await otpRecords(dir.db, user.id);
  const alias = boundFlow(state, dir.realm, client, 'direct_grant').alias;
  const assurance = requestAssurance(client, dir.realm);
  const context = { dir, user, scope, startedBranches: [], assurance };
  const configured = new Set(rows.length ? ['otp'] : []);
  const providers = proof === 'password' ? ['direct-grant-validate-username'] : [certificateGrant];
  const used = new Set<string>();
  if (proof !== 'certificate') {
    providers.push('direct-grant-validate-password');
    used.add('password');
  }
  if (proof !== 'password') used.add('x509');
  const next = await factors(context, state, alias, configured, used, limits);
  if (!next) return { completed: completed(state, alias, providers), assurance };
  if (!user.enabled || user.serviceAccountClientId) return false;
  for (const row of rows)
    if (await consume(dir, row, code)) {
      limits.length = 0;
      used.add('otp');
      if (await factors(context, state, alias, configured, used, limits)) return false;
      return { completed: completed(state, alias, [...providers, 'direct-grant-validate-otp']), assurance };
    }
  return false;
}
function addRecoveryCodes(state: Authentication) {
  const action = state.actions.find((a) => a.alias === 'CONFIGURE_TOTP');
  return (
    action?.config['add-recovery-codes']?.toLowerCase() === 'true' &&
    actionEnabled(state, recoveryAction) &&
    state.flows.some((flow) => steps(flow, true).some(({ step }) => step.providerId === recoveryProvider))
  );
}
interface Enrollment {
  replace?: string[] | undefined;
  credential: ActionProof;
  uri: string;
  code: string;
  label: string;
  logout: boolean;
  identityLink: string | undefined;
}
export async function enrollOtp(dir: Directory, user: User, setup: Enrollment) {
  const { uri, code, credential, identityLink } = setup;
  const label = setup.label.trim();
  const data = otpData(uri, dir.realm);
  if (
    data.subType !== dir.realm.otpPolicyType ||
    data.algorithm !== dir.realm.otpPolicyAlgorithm ||
    data.digits !== dir.realm.otpPolicyDigits ||
    data.period !== dir.realm.otpPolicyPeriod ||
    data.counter !== dir.realm.otpPolicyInitialCounter
  )
    fail(400, 'Authenticator settings changed. Start setup again.');
  const match = validate(uri, data, code, dir.realm);
  if (!match) return;
  if (match.counter !== undefined) data.counter = match.counter;
  return dir.db.transaction(async (tx) => {
    const row = await tx('entities')
      .where({ id: user.id, kind: 'user', realm: dir.realm.id })
      .forUpdate()
      .first();
    if (!row || !(await enrollmentProof(tx, user.id, credential, identityLink, 'CONFIGURE_TOTP')))
      fail(400, 'Sign in again to configure an authenticator');
    const current: User = JSON.parse(row.data);
    if (!current.enabled) fail(400, 'Account disabled');
    const remove = new Set(setup.replace);
    const existing = await tx('credentials').where({ user_id: user.id, type: 'otp' }).select('id', 'label');
    const devices = existing.filter((d) => !remove.has(d.id));
    if (existing.length - devices.length !== remove.size) fail(400, 'Authenticator selection changed');
    if (devices.length && !label) return 'Enter a device name for this authenticator.';
    if (label && devices.some((d) => d.label === label)) return 'Choose a different device name.';
    const state = await authentication(tx, dir.realm.id);
    if (!actionEnabled(state, 'CONFIGURE_TOTP')) fail(400, 'Authenticator setup is disabled');
    if (remove.size)
      await tx('credentials')
        .where({ user_id: user.id, type: 'otp' })
        .whereIn('id', [...remove])
        .del();
    const position = await nextCredentialPosition(tx, user.id);
    const id = randomUUID();
    await tx('credentials').insert({
      id,
      otp_data: JSON.stringify(data),
      user_id: user.id,
      type: 'otp',
      created: Date.now(),
      position,
      secret: uri,
      label: label ? string(label, 'device name') : null,
    });
    if (match.use) await tx('otp_uses').insert({ credential_id: id, ...match.use });
    current.requiredActions = current.requiredActions.filter((a) => a !== 'CONFIGURE_TOTP');
    if (
      addRecoveryCodes(state) &&
      !current.requiredActions.includes(recoveryAction) &&
      !(await tx('credentials').where({ user_id: user.id, type: recoveryType }).first('id'))
    )
      current.requiredActions.push(recoveryAction);
    await tx('entities')
      .where({ id: user.id })
      .update({ data: JSON.stringify(current) });
    if (setup.logout) await endOtherSessions(tx, dir, user.id, credential);
    return current;
  });
}
