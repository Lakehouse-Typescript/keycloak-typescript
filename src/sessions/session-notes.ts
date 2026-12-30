import { claimPath, writeClaim, includeClaim, type Output } from '../claims/claim-mapping.js';
import { fail } from '../http.js';
import type { Data } from '../model.js';
import type { Mapper } from '../claims/scopes.js';
import type { Session } from '../oidc/tokens.js';

export type SessionNotes = Record<string, string>;
export function restrictedNote(name: string) {
  return (
    name === 'keycloak.userModel' ||
    /^FEDERATED_(?:ACCESS_TOKEN|REFRESH_TOKEN|TOKEN_EXPIRATION|ID_TOKEN)(?::|$)/i.test(name)
  );
}
export function validateNoteMapper(mapper: Mapper) {
  const key =
    mapper.protocolMapper === 'saml-user-session-note-mapper'
      ? 'note'
      : mapper.protocolMapper === 'oidc-usersessionmodel-note-mapper'
        ? 'user.session.note'
        : undefined;
  if (key && restrictedNote(mapper.config[key] ?? '')) fail(400, 'Session note is reserved for internal use');
}
export function sessionNotes(session?: Pick<Session, 'notes' | 'started' | 'auth_time'>): SessionNotes {
  if (!session) return {};
  const notes = session.notes ? JSON.parse(session.notes) : {};
  return session.auth_time === null ? notes : { ...notes, AUTH_TIME: String(session.auth_time) };
}
export function noteValue(notes: SessionNotes, key?: string) {
  if (!key || restrictedNote(key) || !Object.hasOwn(notes, key)) return;
  const value = notes[key];
  if (typeof value === 'string') return value;
}

const responseFields = new Set([
  'access_token',
  'id_token',
  'refresh_token',
  'token_type',
  'expires_in',
  'refresh_expires_in',
  'not-before-policy',
  'session_state',
  'issued_token_type',
  'error',
  'error_description',
  'active',
  'client_id',
  'token_type_hint',
]);
// Copy nested objects before merging session values with claims from other mappers.
export function noteClaims(mappers: Mapper[], notes: SessionNotes, target: Output, base: Data = {}) {
  const result: Data = { ...base };
  for (const { protocolMapper, config } of mappers) {
    const hardcoded = target === 'response' && protocolMapper === 'oidc-hardcoded-claim-mapper';
    if (!hardcoded && protocolMapper !== 'oidc-usersessionmodel-note-mapper') continue;
    const claim = config['claim.name'];
    if (!claim) continue;
    if (!includeClaim(config, target)) continue;
    const path = claimPath(claim);
    const serviceId =
      target !== 'response' && claim === 'client_id' && config['user.session.note'] === 'client_id';
    if (!serviceId && responseFields.has(path[0]!)) continue;
    const value = hardcoded ? config['claim.value'] : noteValue(notes, config['user.session.note']);
    if (value !== undefined)
      writeClaim(result, path, value, config['jsonType.label'], { strict: !hardcoded });
  }
  return result;
}
