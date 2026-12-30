import { fail, string, strings } from '../http.js';
import type { Data, Realm } from '../model.js';

const algorithms = new Map(
  Object.entries({
    ES256: -7,
    ES384: -35,
    ES512: -36,
    EdDSA: -8,
    RS256: -257,
    RS384: -258,
    RS512: -259,
    PS256: -37,
    PS384: -38,
    PS512: -39,
  }),
);
export const registrationActions = ['webauthn-register', 'webauthn-register-passwordless'] as const;
export type RegistrationAction = (typeof registrationActions)[number];
export type KeyKind = 'webauthn' | 'webauthn-passwordless';
export const keyKind = (action: RegistrationAction): KeyKind =>
  action === registrationActions[1] ? 'webauthn-passwordless' : 'webauthn';
export function registrationAction(value: unknown): value is RegistrationAction {
  return registrationActions.some((a) => a === value);
}
const unset = 'not specified';
interface Policy {
  RpEntityName: string;
  RpId: string;
  SignatureAlgorithms: string[];
  AttestationConveyancePreference: 'direct' | 'none' | 'indirect' | 'enterprise' | typeof unset;
  AuthenticatorAttachment: 'platform' | 'cross-platform' | typeof unset;
  RequireResidentKey: 'Yes' | 'No' | typeof unset;
  ResidentKey: 'preferred' | 'required' | 'discouraged' | typeof unset;
  UserVerificationRequirement: 'preferred' | 'required' | 'discouraged' | typeof unset;
  CreateTimeout: number;
  AvoidSameAuthenticatorRegister: boolean;
  AcceptableAaguids: string[];
  ExtraOrigins: string[];
}
type Prefix = 'webAuthnPolicy' | 'webAuthnPolicyPasswordless';
type Settings<P extends Prefix> = { [K in keyof Policy as `${P}${K}`]: Policy[K] };
export type WebAuthnSettings = Settings<'webAuthnPolicy'> &
  Settings<'webAuthnPolicyPasswordless'> & {
    webAuthnPolicyPasswordlessPasskeysEnabled: boolean;
    webAuthnPolicyPasswordlessMediation: 'none' | 'conditional' | 'optional' | 'required' | 'silent';
  };
function choice<T extends string>(value: unknown, options: readonly T[]): T {
  const match = options.find((option) => option === value);
  if (!match) fail(400, 'Invalid WebAuthn policy option');
  return match;
}
function bool(value: unknown) {
  if (typeof value !== 'boolean') fail(400, 'Invalid WebAuthn setting');
  return value;
}
function parse(data: Data, prefix: Prefix, previous?: WebAuthnSettings): Policy {
  const get = (key: keyof Policy, fallback: unknown) =>
    data[prefix + key] ?? previous?.[`${prefix}${key}`] ?? fallback;
  const passwordless = prefix === 'webAuthnPolicyPasswordless';
  const RpId = get('RpId', ''),
    CreateTimeout = get('CreateTimeout', 0);
  if (
    typeof RpId !== 'string' ||
    RpId.length > 253 ||
    (RpId && !/^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$/.test(RpId))
  )
    fail(400, 'Invalid relying party ID');
  if (
    typeof CreateTimeout !== 'number' ||
    !Number.isSafeInteger(CreateTimeout) ||
    CreateTimeout < 0 ||
    CreateTimeout > 86400
  )
    fail(400, 'Invalid WebAuthn timeout');
  const SignatureAlgorithms = strings(get('SignatureAlgorithms', ['ES256', 'RS256']));
  if (!SignatureAlgorithms.length || SignatureAlgorithms.some((a) => !algorithms.has(a)))
    fail(400, 'Unsupported WebAuthn signature algorithm');
  const AcceptableAaguids = strings(get('AcceptableAaguids', [])).map((v) => v.toLowerCase());
  if (AcceptableAaguids.some((a) => !/^([0-9a-f]{8}-)([0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(a)))
    fail(400, 'Invalid authenticator identifier');
  const ExtraOrigins = strings(get('ExtraOrigins', []));
  for (const origin of ExtraOrigins) {
    if (!URL.canParse(origin)) fail(400, 'Invalid WebAuthn origin');
    const url = new URL(origin);
    if (
      url.origin !== origin ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost'))
    )
      fail(400, 'Invalid WebAuthn origin');
  }
  return {
    RpEntityName: string(get('RpEntityName', 'keycloak'), 'relying party name'),
    RpId: RpId.toLowerCase(),
    SignatureAlgorithms,
    CreateTimeout,
    AcceptableAaguids,
    ExtraOrigins,
    AttestationConveyancePreference: choice(get('AttestationConveyancePreference', unset), [
      unset,
      'direct',
      'indirect',
      'enterprise',
      'none',
    ]),
    AuthenticatorAttachment: choice(get('AuthenticatorAttachment', unset), [
      unset,
      'platform',
      'cross-platform',
    ]),
    RequireResidentKey: choice(get('RequireResidentKey', unset), [unset, 'Yes', 'No']),
    ResidentKey: choice(get('ResidentKey', passwordless ? 'required' : unset), [
      unset,
      'preferred',
      'required',
      'discouraged',
    ]),
    UserVerificationRequirement: choice(
      get('UserVerificationRequirement', passwordless ? 'required' : unset),
      [unset, 'preferred', 'required', 'discouraged'],
    ),
    AvoidSameAuthenticatorRegister: bool(get('AvoidSameAuthenticatorRegister', false)),
  };
}
export function webAuthnSettings(data: Data, previous?: WebAuthnSettings): WebAuthnSettings {
  const prefixed = <P extends Prefix>(prefix: P) =>
    Object.fromEntries(
      Object.entries(parse(data, prefix, previous)).map(([key, v]) => [prefix + key, v]),
    ) as Settings<P>;
  return {
    ...prefixed('webAuthnPolicy'),
    ...prefixed('webAuthnPolicyPasswordless'),
    webAuthnPolicyPasswordlessPasskeysEnabled: bool(
      data.webAuthnPolicyPasswordlessPasskeysEnabled ??
        previous?.webAuthnPolicyPasswordlessPasskeysEnabled ??
        false,
    ),
    webAuthnPolicyPasswordlessMediation: choice(
      data.webAuthnPolicyPasswordlessMediation ??
        previous?.webAuthnPolicyPasswordlessMediation ??
        'conditional',
      ['conditional', 'none', 'optional', 'required', 'silent'],
    ),
  };
}
export function webAuthnPolicy(realm: Realm, issuer: string, kind: KeyKind) {
  const passwordless = kind === 'webauthn-passwordless';
  const p = parse({}, passwordless ? 'webAuthnPolicyPasswordless' : 'webAuthnPolicy', realm);
  const { origin, hostname } = new URL(issuer);
  const rpID = p.RpId || hostname;
  if (hostname !== rpID && !hostname.endsWith('.' + rpID))
    fail(400, 'WebAuthn relying party does not match the issuer');
  const userVerification =
    p.UserVerificationRequirement === unset ? 'preferred' : p.UserVerificationRequirement;
  const residentKey =
    p.ResidentKey === unset ? (p.RequireResidentKey === 'Yes' ? 'required' : 'discouraged') : p.ResidentKey;
  return {
    rpID,
    rpName: p.RpEntityName,
    origins: [origin, ...p.ExtraOrigins],
    userVerification,
    residentKey,
    timeout: (p.CreateTimeout || 60) * 1000,
    algorithms: p.SignatureAlgorithms.map((a) => algorithms.get(a)!),
    attestation: p.AttestationConveyancePreference === unset ? 'none' : p.AttestationConveyancePreference,
    attachment: p.AuthenticatorAttachment === unset ? undefined : p.AuthenticatorAttachment,
    exclude: p.AvoidSameAuthenticatorRegister,
    allowed: p.AcceptableAaguids,
  };
}
