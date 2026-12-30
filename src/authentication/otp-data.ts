import { HOTP, TOTP, URI } from 'otpauth';
import type { Realm } from '../model.js';

// Keep public credential metadata separate from the private provisioning URI.
export function otpData(uri: string, realm?: Realm) {
  const otp = URI.parse(uri);
  return {
    subType: otp instanceof HOTP ? 'hotp' : 'totp',
    digits: otp.digits,
    counter: otp instanceof HOTP ? otp.counter : (realm?.otpPolicyInitialCounter ?? 0),
    period: otp instanceof TOTP ? otp.period : (realm?.otpPolicyPeriod ?? 30),
    algorithm: 'Hmac' + otp.algorithm,
  };
}
