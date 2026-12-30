import { fail } from '../http.js';
import { signatureMethod } from './saml-signatures.js';

export interface DescriptorSettings {
  'saml.signature.algorithm'?: string;
  'saml.descriptor.cache.seconds'?: string;
}

export function realmDescriptorSettings(attributes: Record<string, unknown>): DescriptorSettings {
  const result: DescriptorSettings = {};
  const algorithm = attributes['saml.signature.algorithm'];
  if (algorithm != null && algorithm !== '') {
    if (typeof algorithm !== 'string') fail(400, 'Invalid SAML metadata signature algorithm');
    signatureMethod(algorithm);
    result['saml.signature.algorithm'] = algorithm;
  }
  const seconds = attributes['saml.descriptor.cache.seconds'];
  if (seconds != null && seconds !== '') {
    if (
      (typeof seconds !== 'string' && typeof seconds !== 'number') ||
      !/^\d+$/.test(String(seconds)) ||
      !Number.isFinite(new Date(Number(seconds) * 1000).getTime())
    )
      fail(400, 'Invalid SAML descriptor cache duration');
    result['saml.descriptor.cache.seconds'] = String(Number(seconds));
  }
  return result;
}

export function cacheDuration(seconds?: string, provider = false) {
  if (!seconds || !/^\d+$/.test(seconds) || (provider && !Number(seconds))) return '';
  // Java's DatatypeFactory splits elapsed milliseconds into UTC fields relative to the epoch.
  const d = new Date(Number(seconds) * 1000);
  if (!Number.isFinite(d.getTime())) return '';
  return ` cacheDuration="P${d.getUTCFullYear() - 1970}Y${d.getUTCMonth()}M${d.getUTCDate() - 1}DT${d.getUTCHours()}H${d.getUTCMinutes()}M${d.getUTCSeconds()}.000S"`;
}

export function attributeServiceIndex(value?: string) {
  if (value && /^\d+$/.test(value) && Number(value) <= 65535) return Number(value);
}
