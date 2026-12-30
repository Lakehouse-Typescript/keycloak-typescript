import { type UserAccess } from './admin-v2-evaluation.js';
import { validateImports } from '../ldap/ldap-validation.js';
import { matches, type Query } from './admin-helpers.js';
import { fail, pagination } from '../http.js';
import { discover, type Term, type Criteria } from '../ldap/ldap-search.js';
import type { Directory, User } from '../model.js';
import { properties as fields, valuesOf, visibleUser } from '../account/user-profile.js';

function parseTerm(text: string): Term {
  if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) return { literal: text.slice(1, -1) };
  const [initial = '', ...parts] = text.split(/\*+/);
  return { initial, any: parts.filter(Boolean) };
}

function matchesTerm(actual: string | undefined, term: Term) {
  if (actual === undefined) return false;
  if ('literal' in term) return matches(actual, term.literal, true);
  const text = actual.toLowerCase(),
    prefix = term.initial.toLowerCase();
  if (!text.startsWith(prefix)) return false;
  let offset = prefix.length;
  for (const component of term.any) {
    const part = component.toLowerCase(),
      at = text.indexOf(part, offset);
    if (at < 0) return false;
    offset = at + part.length;
  }
  return true;
}

export function customFields(text: string) {
  const attributes = new Map<string, string>();
  let name = '',
    part = '',
    quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === '\\') {
      if (++i === text.length) fail(400, 'Unterminated search escape');
      part += text[i];
    } else if (ch === '"') quoted = !quoted;
    else if (!quoted && ch === ':' && !name) {
      name = part;
      part = '';
    } else if (!quoted && /\s/.test(ch)) {
      if (name) attributes.set(name, part);
      part = name = '';
    } else part += ch;
  }
  if (quoted) fail(400, 'Unterminated search string');
  if (name) attributes.set(name, part);
  return attributes;
}

const standardFields = [
  ...fields,
  'enabled',
  'emailVerified',
  'idpAlias',
  'idpUserId',
  'createdAfter',
  'createdBefore',
];

function criteriaFor(q: Query): Criteria {
  if (q.search !== undefined)
    return { terms: q.search.trim().split(/\s+/).map(parseTerm), attributes: new Map(), exact: false };
  const attributes = new Map<string, string>();
  for (const name of standardFields) if (q[name] !== undefined) attributes.set(name, q[name]!);
  for (const [name, text] of customFields(q.q ?? '')) attributes.set(name, text);
  return { attributes, exact: q.exact === 'true' };
}

async function directLookup(dir: Directory, users: User[], field: 'id' | 'username' | 'email', text: string) {
  const result: User[] = [];
  for (const term of text.trim().split(/\s+/).filter(Boolean)) {
    const local = users.find((u) => (field === 'id' ? u.id === term : matches(u[field], term, true)));
    if (local) result.push(local);
    else if (field !== 'id') {
      const [user] = await discover(dir, { attributes: new Map([[field, term]]), exact: true }, 1, users);
      if (user) {
        users.push(user);
        result.push(user);
      }
    }
  }
  return result;
}

function dateBoundary(input: string | undefined, end = false) {
  if (input === undefined) return end ? Infinity : -Infinity;
  const day = /^\d{4}-\d\d-\d\d$/.test(input);
  if (!day && /^\d+$/.test(input) && Number.isSafeInteger(Number(input))) return Number(input);
  const date = new Date(day ? input : NaN);
  if (!Number.isFinite(date.getTime()) || (day && date.toISOString().slice(0, 10) !== input))
    fail(400, 'Expected a date or an epoch timestamp');
  return end ? date.setUTCHours(23, 59, 59, 999) : date.setUTCHours(0, 0, 0, 0);
}

export async function userSearch(dir: Directory, q: Query, count: boolean, access?: UserAccess) {
  async function visible(users: User[]) {
    if (!access) return users;
    const result = [];
    for (const user of users) if ((await access(user.id)).view) result.push(user);
    return result;
  }
  const users = await dir.list('user');
  const prefix = /^(id|username|email):/.exec(q.search ?? '');
  if (prefix) {
    const found = await directLookup(
      dir,
      users,
      prefix[1] as 'id' | 'username' | 'email',
      q.search!.slice(prefix[0].length),
    );
    const checked = await validateImports(dir, await visible(found));
    return count ? checked.length : checked;
  }
  const criteria = criteriaFor(q);
  const { terms, attributes, exact } = criteria;
  const custom = [...attributes].filter(([name]) => !standardFields.includes(name));
  const after = dateBoundary(attributes.get('createdAfter') ?? q.createdAfter),
    before = dateBoundary(attributes.get('createdBefore') ?? q.createdBefore, true);
  const enabled = attributes.get('enabled') ?? q.enabled,
    emailVerified = attributes.get('emailVerified') ?? q.emailVerified;
  const idpAlias = attributes.get('idpAlias'),
    idpUserId = attributes.get('idpUserId');
  let linked: Set<string> | undefined;
  if (!terms && (idpAlias !== undefined || idpUserId !== undefined)) {
    const links = await dir
      .db('federated_identities as f')
      .join('identity_providers as p', 'p.id', 'f.provider_id')
      .where({ 'p.realm': dir.realm.id })
      .select('f.user_id', 'p.alias', 'f.subject');
    linked = new Set(
      links
        .filter(
          (row) =>
            (idpAlias === undefined || row.alias === idpAlias) &&
            (idpUserId === undefined || row.subject === idpUserId),
        )
        .map((row) => row.user_id),
    );
  }
  const local = await visible(
    users.filter((user) => {
      if (user.serviceAccountClientId && (terms || (!attributes.size && q.exact === undefined))) return false;
      if (linked && !linked.has(user.id)) return false;
      if (user.createdTimestamp < after || user.createdTimestamp > before) return false;
      if (enabled && String(user.enabled) !== enabled) return false;
      if (emailVerified && String(user.emailVerified) !== emailVerified) return false;
      if (terms) return terms.every((term) => fields.some((name) => matchesTerm(user[name], term)));
      if (!fields.every((name) => matches(user[name], attributes.get(name), exact))) return false;
      if (!custom.length) return true;
      const visible = visibleUser(dir.realm, user);
      return custom.every(([name, text]) => {
        // LDAP may map attributes before a profile field is registered for display.
        const mapped =
          user.federationLink &&
          !name.startsWith('kc.') &&
          !dir.realm.profile.attributes.some((field) => field.name === name);
        return valuesOf(mapped ? user : visible, name).some((v) => matches(v, text, q.exact !== 'false'));
      });
    }),
  );
  if (count) return local.length;
  const { start, limit } = pagination(q, 100);
  if (!limit) return [];
  const end = start + limit;
  const remote =
    end <= local.length ? [] : await visible(await discover(dir, criteria, end - local.length, users));
  // Keycloak validates the selected page, leaving skipped users untouched.
  const page = local.slice(start, end).concat(remote.slice(Math.max(0, start - local.length)));
  return validateImports(dir, page);
}
