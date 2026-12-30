import { brokerLookup, conditions, type VerifiedClaims } from './broker-conditions.js';
import { mapperMode, type BrokerMapper } from './broker-mappers.js';
import type { Data } from '../model.js';
import type { Provider } from '../providers/providers.js';
import { restrictedNote, type SessionNotes } from '../sessions/session-notes.js';

export function providerIdentity(alias: string, username: string) {
  return { identity_provider: alias, identity_provider_identity: username };
}

export function brokerNotes(
  p: Provider,
  mappers: BrokerMapper[],
  claims: Data,
  verified: VerifiedClaims | undefined,
  username: string,
  mode: 'new' | 'returning' | 'link',
) {
  const notes: SessionNotes = Object.create(null);
  const lookup = brokerLookup(p, claims, verified);
  const add = (key?: string, value?: string) => {
    if (key && value !== undefined && !restrictedNote(key) && key !== 'AUTH_TIME') notes[key] = value;
  };
  for (const m of mappers) {
    if (m.identityProviderMapper === 'hardcoded-user-session-attribute-idp-mapper') {
      add(m.config.attribute, m.config['attribute.value']);
    } else if (
      m.identityProviderMapper === 'oidc-user-session-note-idp-mapper' &&
      p.providerId !== 'saml' &&
      (mode === 'new' || mapperMode(p, m) !== 'IMPORT')
    ) {
      for (const { key, test } of conditions(m.config, false)) {
        const value = lookup(key);
        if (typeof value === 'string' && test(value)) add(key, value);
      }
    }
  }
  return mode === 'link' ? notes : { ...notes, ...providerIdentity(p.alias, username) };
}
