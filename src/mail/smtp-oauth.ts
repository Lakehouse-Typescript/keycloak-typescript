import { digest } from '../http.js';
import { boundedDocument } from '../providers/remote-document.js';
import type { Realm } from '../model.js';

interface Token {
  value: string;
  expires: number;
}
export function tokenEndpoint(value: string) {
  const url = URL.parse(value);
  if (!url || url.username || url.password || url.hash) return;
  if (
    url.protocol === 'https:' ||
    (url.protocol === 'http:' && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname))
  )
    return url;
}

async function requestToken(s: Realm['smtpServer'], origins: ReadonlySet<string>): Promise<Token> {
  const url = tokenEndpoint(s.authTokenUrl ?? '');
  if (!url || !origins.has(url.origin) || !s.authTokenClientId || !s.authTokenClientSecret)
    throw Error('Missing SMTP token configuration');
  const start = Date.now();
  const response = await fetch(url, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
    headers: { accept: 'application/json' },
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: s.authTokenClientId,
      client_secret: s.authTokenClientSecret,
      scope: s.authTokenScope ?? '',
    }),
  });
  const data = JSON.parse(await boundedDocument(response));
  const value = data?.access_token;
  const ttl = data?.expires_in ?? 60;
  if (
    typeof value !== 'string' ||
    !value ||
    value.length > 32768 ||
    !/^[a-zA-Z0-9._~+\/-]+=*$/.test(value) ||
    (data.token_type !== undefined && String(data.token_type).toLowerCase() !== 'bearer') ||
    (typeof ttl !== 'string' && typeof ttl !== 'number') ||
    !/^\d+$/.test(String(ttl)) ||
    !Number.isSafeInteger(Number(ttl)) ||
    Number(ttl) <= 0
  )
    throw Error('Invalid SMTP token response');
  const expires = start + Math.min(Number(ttl), 86400) * 1000;
  if (expires <= Date.now()) throw Error('Expired SMTP token');
  return { value, expires };
}

// One in-flight request per configuration. A late rejection from the relay
// must not invalidate a newer credential acquired by another delivery.
export class SmtpTokens {
  private readonly entries = new Map<string, { key: string; pending: Promise<Token> }>();
  constructor(private readonly origins: ReadonlySet<string>) {}
  clear() {
    this.entries.clear();
  }
  async acquire(realm: Realm): Promise<Token> {
    const s = realm.smtpServer;
    const key = digest(
      JSON.stringify([
        s.host,
        s.port,
        s.user,
        s.ssl,
        s.starttls,
        s.authTokenUrl,
        s.authTokenClientId,
        s.authTokenClientSecret,
        s.authTokenScope,
      ]),
    );
    const existing = this.entries.get(realm.id);
    if (existing?.key === key) {
      const token = await existing.pending;
      if (token.expires > Date.now()) return token;
      if (this.entries.get(realm.id) !== existing) return this.acquire(realm);
    }
    const entry = { key, pending: requestToken(s, this.origins) };
    this.entries.delete(realm.id);
    if (this.entries.size >= 128) this.entries.delete(this.entries.keys().next().value!);
    this.entries.set(realm.id, entry);
    try {
      return await entry.pending;
    } catch (error) {
      if (this.entries.get(realm.id) === entry) this.entries.delete(realm.id);
      throw error;
    }
  }
  async reject(realm: Realm, token: Token) {
    const entry = this.entries.get(realm.id);
    if (
      entry &&
      (await entry.pending.catch(() => undefined)) === token &&
      this.entries.get(realm.id) === entry
    )
      this.entries.delete(realm.id);
  }
}
