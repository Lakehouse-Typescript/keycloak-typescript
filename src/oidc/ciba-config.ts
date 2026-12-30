import { fail } from '../http.js';
import type { Client, Data, Realm } from '../model.js';
import { signatureAlgorithms } from '../realm/realm-keys.js';

export const cibaGrant = 'urn:openid:params:grant-type:ciba';
export const cibaEnabled = 'oidc.ciba.grant.enabled';
export const signingAlg = 'ciba.backchannel.auth.request.signing.alg';
export const deliveryMode = 'ciba.backchannel.token.delivery.mode';
export const notificationEndpoint = 'ciba.backchannel.client.notification.endpoint';

export const cibaDefaults = {
  cibaBackchannelTokenDeliveryMode: 'poll',
  cibaAuthRequestedUserHint: 'login_hint',
  cibaExpiresIn: '120',
  cibaInterval: '5',
};
export function cibaSettings(data: Data, previous?: Realm) {
  const result = { ...cibaDefaults };
  for (const key of Object.keys(result) as (keyof typeof result)[]) {
    const value = data[key] ?? previous?.attributes?.[key] ?? result[key];
    if (typeof value !== 'string' && typeof value !== 'number') fail(400, 'Invalid ' + key);
    result[key] = String(value);
  }
  for (const k of ['cibaInterval', 'cibaExpiresIn'] as const) {
    if (
      !/^\d+$/.test(result[k]) ||
      Number(result[k]) > 31536000 ||
      (k === 'cibaExpiresIn' && Number(result[k]) === 0)
    )
      fail(400, 'Invalid ' + k);
  }
  if (!['poll', 'ping'].includes(result.cibaBackchannelTokenDeliveryMode))
    fail(400, 'Invalid CIBA delivery mode');
  if (!['login_hint', 'id_token_hint', 'login_hint_token'].includes(result.cibaAuthRequestedUserHint))
    fail(400, 'Invalid CIBA user hint');
  return result;
}
export function cibaMode(client: Client, realm: Realm) {
  return client.attributes[deliveryMode] ?? realm.attributes?.cibaBackchannelTokenDeliveryMode ?? 'poll';
}
export function validateCiba(client: Client, realm: Realm) {
  const attrs = client.attributes;
  const mode = cibaMode(client, realm);
  if (!['poll', 'ping'].includes(mode))
    fail(400, 'Unsupported requested CIBA Backchannel Token Delivery Mode');
  const endpoint = attrs[notificationEndpoint];
  if (mode === 'ping' && !endpoint && (attrs[cibaEnabled] === 'true' || attrs[deliveryMode] === 'ping'))
    fail(400, 'CIBA Backchannel Client Notification Endpoint must be set for the CIBA ping mode');
  if (endpoint !== undefined) {
    const url = URL.parse(endpoint);
    if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash)
      fail(400, 'Invalid backchannel_client_notification_endpoint');
  }
  const alg = attrs[signingAlg];
  if (alg !== undefined && alg !== 'none' && !signatureAlgorithms.includes(alg))
    fail(400, 'Unsupported requested CIBA Backchannel Authentication Request Signing Algorithm');
}
export interface CibaOptions {
  channel?: string;
  notificationOrigins: ReadonlySet<string>;
}
