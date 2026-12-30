import { AndFilter, OrFilter, PresenceFilter, SubstringFilter, type Filter } from 'ldapts';
import type { Directory, User } from '../model.js';
import { importSearchResult } from './ldap.js';
import { fail } from '../http.js';
import {
  attributeMapper,
  fullNameMapper,
  guidFormat,
  providers,
  value,
  type Provider,
} from './ldap-config.js';
import { connection, equal, idFilter, isGuid, pages, search } from './ldap-client.js';
import { properties as fields } from '../account/user-profile.js';

export type Term = { literal: string } | { initial: string; any: string[] };
export type Criteria = {
  terms?: Term[];
  attributes: Map<string, string>;
  exact: boolean;
};

function directoryFilter(p: Provider, criteria: Criteria) {
  const mapped = new Map(
    p.mappers
      .filter((m) => m.providerId === attributeMapper)
      .map((m) => [value(m, 'user.model.attribute'), value(m, 'ldap.attribute')]),
  );
  const filters: Filter[] = [];
  if (criteria.terms) {
    const names = fields.flatMap((field) => (mapped.has(field) ? [mapped.get(field)!] : []));
    if (!names.length) return;
    for (const term of criteria.terms) {
      filters.push(
        new OrFilter({
          filters: names.map((attribute) =>
            'literal' in term
              ? equal(attribute, term.literal)
              : term.initial || term.any.length
                ? new SubstringFilter({ attribute, ...term })
                : new PresenceFilter({ attribute }),
          ),
        }),
      );
    }
  } else {
    const fullName = p.mappers.find((m) => m.providerId === fullNameMapper);
    const parts: string[] = [];
    for (const [name, text] of criteria.attributes) {
      if (name === 'enabled' && text === 'true') continue;
      if (name === 'LDAP_ID') {
        if (guidFormat(p) && !isGuid(text)) return;
        filters.push(idFilter(p, text));
        continue;
      }
      const attribute = mapped.get(name);
      if (
        fullName &&
        (name === 'firstName' || name === 'lastName') &&
        (!attribute || ['givenname', 'sn'].includes(attribute.toLowerCase()))
      ) {
        if (!criteria.exact) fail(400, 'Full name mapper requires exact name filters');
        if (name === 'firstName') parts.unshift(text);
        else parts.push(text);
        if (!attribute) continue;
      }
      if (!attribute) return;
      filters.push(
        !criteria.exact && fields.some((field) => field === name)
          ? text
            ? new SubstringFilter({ attribute, any: [text] })
            : new PresenceFilter({ attribute })
          : equal(attribute, text),
      );
    }
    if (fullName && parts.length)
      filters.push(equal(value(fullName, 'ldap.full.name.attribute'), parts.join(' ')));
  }
  return search(p, filters.length ? new AndFilter({ filters }) : undefined);
}

export async function discover(dir: Directory, criteria: Criteria, needed: number, users: User[]) {
  const matches: User[] = [];
  if (!dir.ldap?.endpoints.size || needed <= 0) return matches;
  const known = new Set(users.map((user) => user.username));
  // Share the provider lock with synchronization, unlink and configuration changes.
  for (const p of await providers(dir, true)) {
    if (value(p, 'enabled', 'true') !== 'true') continue;
    const query = directoryFilter(p, criteria);
    if (!query) continue;
    let importing = false;
    try {
      await connection(dir, p, async (client) => {
        for await (const page of pages(client, p, value(p, 'usersDn'), query, needed - matches.length)) {
          for (const entry of page.searchEntries) {
            importing = true;
            const user = await importSearchResult(dir, p, entry, client, known);
            importing = false;
            if (user) {
              known.add(user.username);
              matches.push(user);
            }
            if (matches.length >= needed) return;
          }
        }
      });
    } catch (error) {
      // An unavailable provider should leave local and other directory results usable.
      if (importing) throw error;
    }
    if (matches.length >= needed) break;
  }
  return matches;
}
