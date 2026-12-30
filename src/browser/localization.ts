import type { FastifyReply, FastifyRequest } from 'fastify';
import type { DB } from '../database.js';
import type { Directory, Realm } from '../model.js';
import { noContent, type Query } from '../admin/admin-helpers.js';
import { fail, found, object, string } from '../http.js';

export function localeName(value: unknown) {
  const name = string(value, 'locale', 64);
  if (!/^[a-zA-Z]{2,8}(?:[-_][a-zA-Z0-9]{1,8})*$/.test(name)) fail(400, 'Invalid locale');
  return name;
}
function languageTag(raw: string) {
  if (!/^[a-zA-Z]{2,8}(?:[-_][a-zA-Z0-9]{1,8})*$/.test(raw) || raw.length > 64) return;
  try {
    return new Intl.Locale(raw.replaceAll('_', '-'));
  } catch {
    return;
  }
}

export function supportedLocale(realm: Realm, raw?: string) {
  if (!realm.internationalizationEnabled || !raw) return;
  const tag = languageTag(raw);
  if (!tag) return;
  let best: string | undefined;
  let score = -1;
  for (const name of realm.supportedLocales) {
    const candidate = languageTag(name);
    if (
      !candidate ||
      candidate.language !== tag.language ||
      (candidate.region && tag.region && candidate.region !== tag.region)
    )
      continue;
    if (candidate.baseName === tag.baseName) return name;
    const rank = (candidate.region === tag.region ? 2 : 0) + (candidate.script === tag.script ? 1 : 0);
    if (rank > score) {
      score = rank;
      best = name;
    }
  }
  return best;
}
export function selectLocale(realm: Realm, requested?: string, accept?: string, cookie?: string) {
  if (!realm.internationalizationEnabled) return 'en';
  const preferences = (accept ?? '')
    .split(',')
    .map((s) => {
      const [name, weight] = s.trim().split(';');
      return { name: name?.trim(), quality: weight ? Number(weight.trim().replace(/^q=/i, '')) : 1 };
    })
    .filter((p) => p.quality > 0 && p.quality <= 1)
    .sort((a, b) => b.quality - a.quality);
  for (const language of [...(requested ?? '').split(/\s+/), cookie, ...preferences.map((p) => p.name)]) {
    const match = supportedLocale(realm, language);
    if (match) return match;
  }
  return realm.defaultLocale ?? 'en';
}

// Merge the least specific messages first. The admin API has its own, narrower
// fallback that only includes the requested locale and the realm default.
export function messageLocales(realm: Realm, language: string) {
  const locales = new Set<string>(['en']);
  const target = languageTag(language);
  const fallback =
    realm.internationalizationEnabled && realm.defaultLocale ? languageTag(realm.defaultLocale) : undefined;
  const add = (tag: Intl.Locale) => {
    locales.add(tag.language);
    if (tag.region) locales.add(tag.language + '-' + tag.region);
    if (tag.script) locales.add(tag.language + '-' + tag.script);
    locales.add(tag.baseName);
  };
  if (fallback && target?.language !== 'en' && fallback.language !== target?.language) add(fallback);
  if (target) add(target);
  locales.add(language);
  return [...locales];
}
type Bundles = Map<string, Record<string, string>>;
const serverMessages = new WeakMap<object, Bundles>();
export function setThemeMessages(db: DB, messages: Bundles) {
  serverMessages.set(db.client.config, messages);
}

export async function translations(
  db: DB,
  realm: Realm,
  locale: string,
  fallback: boolean | 'admin',
  ui: 'login' | 'account' | 'admin' = 'login',
) {
  const language = localeName(locale);
  const locales =
    fallback === true
      ? messageLocales(realm, language)
      : fallback && realm.defaultLocale && realm.defaultLocale !== language
        ? [realm.defaultLocale, language]
        : [language];
  const rows = await db('realm_messages')
    .where({ realm: realm.id })
    .whereIn('locale', locales)
    .select('locale', 'message_key', 'value');
  const result: Record<string, string> = Object.create(null);
  const themes =
    ui === 'account'
      ? ['base', 'keycloak.v3']
      : ui === 'admin'
        ? ['base', 'keycloak.v2']
        : ['base', 'keycloak', 'keycloak.v2'];
  const bundles =
    fallback === true && (ui !== 'login' || realm.internationalizationEnabled)
      ? serverMessages.get(db.client.config)
      : undefined;
  for (const lang of locales) {
    if (bundles)
      for (const theme of themes)
        Object.assign(
          result,
          bundles.get(theme + '/' + ui + '/messages_' + lang.replaceAll('-', '_') + '.properties'),
        );
    for (const row of rows) if (row.locale === lang) result[row.message_key] = row.value;
  }
  return result;
}
export async function localization(
  dir: Directory,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  q: Query,
) {
  const { db, realm } = dir;
  const get = req.method === 'GET',
    del = req.method === 'DELETE';
  const table = () => db('realm_messages').where({ realm: realm.id });
  if (!parts.length && get) return (await table().distinct('locale').orderBy('locale')).map((r) => r.locale);
  if (!parts.length || parts.length > 2) fail(404, 'Unknown localization path');
  const locale = localeName(parts[0]),
    key = parts[1];
  const query = table().where({ locale });
  if (key) query.where({ message_key: string(key, 'message key') });
  if (get) {
    if (!key)
      return translations(db, realm, locale, q.useRealmDefaultLocaleFallback === 'true' ? 'admin' : false);
    const row = found(await query.first(), 'Localization text');
    reply.type('text/plain; charset=utf-8');
    return row.value;
  }
  if (del) {
    if (!(await query.delete())) fail(404, 'Localization text not found');
    return noContent(reply);
  }
  if ((req.method === 'PUT' && key) || (req.method === 'POST' && !key)) {
    const entries = key ? [[key, req.body] as const] : Object.entries(object(req.body));
    for (const [message_key, value] of entries) {
      string(message_key, 'message key');
      if (typeof value !== 'string' || value.includes('\0')) fail(400, 'Invalid message');
      await db('realm_messages')
        .insert({ realm: realm.id, locale, message_key, value })
        .onConflict(['realm', 'locale', 'message_key'])
        .merge(['value']);
    }
    return noContent(reply);
  }
  fail(405, 'Method not allowed');
}
