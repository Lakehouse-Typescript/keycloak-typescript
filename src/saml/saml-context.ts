import { contextLevels } from '../authentication/assurance.js';
import type { Client, Realm } from '../model.js';
import { fail } from '../http.js';
import type { Element } from '@xmldom/xmldom';
import { assertion } from './saml-xml.js';

// Select the first compatible request. A requested level is never evidence of a completed step.
export function requestedContext(client: Client, realm: Realm, context?: Element) {
  const refs = context ? Array.from(context.getElementsByTagNameNS(assertion, 'AuthnContextClassRef')) : [];
  const comparison = context?.getAttribute('Comparison') ?? 'exact';
  if (!['exact', 'minimum', 'maximum', 'better'].includes(comparison) || (context && !refs.length))
    fail(400, 'Invalid SAML authentication context');
  const choices = contextLevels(client, realm);
  if (!choices.size) return { requiredLevel: 0 };
  const floor = client.attributes['minimum.acr.value'] ?? '';
  const minimum = choices.get(floor) ?? 0;
  function selected(contextUri: string) {
    return { requiredLevel: choices.get(contextUri)!, contextUri };
  }
  if (!refs.length) return choices.has(floor) ? selected(floor) : { requiredLevel: 0 };
  for (const ref of refs) {
    const uri = ref.textContent ?? '';
    const level = choices.get(uri);
    if (level === undefined) continue;
    if (level < minimum && (comparison === 'minimum' || comparison === 'better')) return selected(floor);
    if (comparison === 'better') {
      const stronger = [...choices].filter(([, n]) => n > level).sort((a, b) => a[1] - b[1])[0];
      if (stronger) return selected(stronger[0]);
    } else if (level >= minimum) return selected(uri);
  }
  return { requiredLevel: null };
}

export function verifiedContext(client: Client, realm: Realm, level: number, requested?: string) {
  if (level < 0) return;
  const choices = contextLevels(client, realm);
  if (requested !== undefined) return (choices.get(requested) ?? Infinity) <= level ? requested : undefined;
  return [...choices]
    .filter(([, n]) => n === level)
    .map(([uri]) => uri)
    .sort()[0];
}
