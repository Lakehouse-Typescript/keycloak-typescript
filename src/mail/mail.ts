import { tokenEndpoint, type SmtpTokens } from './smtp-oauth.js';
import { createTransport } from 'nodemailer';
import { fail, object } from '../http.js';
import type { Realm } from '../model.js';

type Smtp = Record<string, string>;
export interface EmailMessage {
  realm: string;
  to: string;
  subject: string;
  text: string;
  html: string;
}
export type EmailSender = (message: EmailMessage) => Promise<void> | void;

export interface MailDelivery {
  sender: EmailSender | undefined;
  tokens: SmtpTokens;
  ca: readonly (string | Buffer)[] | undefined;
}
function connectionValue(settings: Smtp, key: string) {
  if (key === 'authType') return (settings[key] || 'basic').toLowerCase();
  if (key === 'port') return settings.port || (settings.ssl === 'true' ? '465' : '25');
  if (['ssl', 'starttls', 'auth'].includes(key)) return settings[key] || 'false';
  return settings[key] ?? '';
}
const mask = '**********';
const supported = [
  'host',
  'port',
  'from',
  'fromDisplayName',
  'replyTo',
  'replyToDisplayName',
  'envelopeFrom',
  'ssl',
  'starttls',
  'auth',
  'authType',
  'authTokenUrl',
  'authTokenClientId',
  'authTokenClientSecret',
  'authTokenScope',
  'timeout',
  'connectionTimeout',
  'writeTimeout',
  'user',
  'password',
  'allowUtf8',
];
export function validMailbox(value: string) {
  return value.length <= 254 && /^[^\s<>@,;:"\\\[\]\p{Cc}]+@[^\s<>@,;:"\\\[\]\p{Cc}]+$/u.test(value);
}
export function smtpSettings(raw: unknown, previous: Smtp = {}): Smtp {
  if (raw === undefined) return previous;
  const settings: Smtp = Object.create(null);
  for (const [key, value] of Object.entries(object(raw))) {
    if (
      !supported.includes(key) ||
      typeof value !== 'string' ||
      value.length > 4096 ||
      /[\r\n\0]/.test(value)
    )
      fail(400, 'Unsupported SMTP setting');
    settings[key] = value;
  }
  // A masked value is a request to reuse the stored secret for this exact connection.
  for (const field of ['password', 'authTokenClientSecret']) {
    if (settings[field] !== mask) continue;
    const secretsMatch = [
      'host',
      'port',
      'ssl',
      'starttls',
      'auth',
      'authType',
      'user',
      'from',
      'replyTo',
      'envelopeFrom',
      'authTokenUrl',
      'authTokenClientId',
      'authTokenScope',
    ].every((k) => connectionValue(settings, k) === connectionValue(previous, k));
    const saved = previous[field];
    if (!saved || !secretsMatch) fail(400, 'Supply the SMTP credential for the new settings');
    settings[field] = saved;
  }
  for (const key of ['ssl', 'starttls', 'auth', 'allowUtf8']) {
    if (settings[key] && !['true', 'false'].includes(settings[key])) fail(400, 'Invalid SMTP option');
  }
  if (settings.host && !/^[\w.:-]+$/.test(settings.host)) fail(400, 'Invalid SMTP host');
  if (
    settings.port &&
    (!/^\d+$/.test(settings.port) || Number(settings.port) < 1 || Number(settings.port) > 65535)
  )
    fail(400, 'Invalid SMTP port');
  for (const key of ['timeout', 'connectionTimeout', 'writeTimeout']) {
    const value = settings[key];
    if (value && (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 2147483647))
      fail(400, 'Invalid SMTP timeout');
  }
  if (settings.authTokenUrl && !tokenEndpoint(settings.authTokenUrl)) fail(400, 'Invalid SMTP token URL');
  if (settings.authType?.toLowerCase() === 'token' && settings.auth === 'true') {
    if (!settings.user || /[\p{Cc}]/u.test(settings.user)) fail(400, 'Invalid SMTP token user');
    if (
      settings.host &&
      !['localhost', '127.0.0.1', '::1'].includes(settings.host) &&
      settings.ssl !== 'true' &&
      settings.starttls !== 'true'
    )
      fail(400, 'Enable TLS for SMTP token authentication');
  }
  if (settings.authType && !['BASIC', 'TOKEN'].includes(settings.authType.toUpperCase()))
    fail(400, 'Unsupported SMTP authentication');
  for (const key of ['from', 'replyTo', 'envelopeFrom']) {
    const value = settings[key];
    if (key === 'envelopeFrom' && value === '<>') continue;
    if (value && !validMailbox(value)) fail(400, 'Invalid sender address');
  }
  return settings;
}
export function publicSmtp(settings: Smtp = {}) {
  return {
    ...settings,
    ...(settings.password ? { password: mask } : {}),
    ...(settings.authTokenClientSecret ? { authTokenClientSecret: mask } : {}),
  };
}
export async function deliver(
  realm: Realm,
  to: string,
  subject: string,
  text: string,
  html: string,
  delivery?: MailDelivery,
) {
  if (!validMailbox(to)) fail(400, 'Invalid email address');
  const s = realm.smtpServer;
  const sender = delivery?.sender;
  if (!sender && (!s.host || !s.from)) fail(400, 'Email delivery is not configured');
  try {
    if (sender) return await sender({ realm: realm.realm, to, subject, text, html });
    const oauth = s.auth === 'true' && s.authType?.toLowerCase() === 'token';
    for (let attempt = 0; ; attempt++) {
      const token = oauth ? await delivery?.tokens.acquire(realm) : undefined;
      if (oauth && !token) throw Error('SMTP token service unavailable');
      const auth = token
        ? {
            type: 'OAuth2' as const,
            user: s.user!,
            accessToken: token.value,
            // Own the single retry across both the 334 challenge and direct 535 replies.
            provisionCallback: (_user: string, _renew: boolean, done: (err: Error) => void) =>
              done(Error('SMTP token rejected')),
          }
        : s.auth === 'true'
          ? { user: s.user ?? '', pass: s.password ?? '' }
          : undefined;
      const options = {
        host: s.host!,
        port: Number(connectionValue(s, 'port')),
        secure: s.ssl === 'true',
        requireTLS: s.starttls === 'true',
        ignoreTLS: s.starttls !== 'true' && s.ssl !== 'true',
        ...(auth ? { auth, forceAuth: true } : {}),
        ...(delivery?.ca?.length ? { tls: { ca: [...delivery.ca] } } : {}),
        connectionTimeout: Number(s.connectionTimeout || 10000),
        greetingTimeout: Number(s.timeout || 10000),
        socketTimeout: Math.min(Number(s.timeout || 10000), Number(s.writeTimeout || 10000)),
        disableFileAccess: true,
        disableUrlAccess: true,
      };
      const transport = createTransport(options);
      try {
        await transport.sendMail({
          from: { address: s.from!, name: s.fromDisplayName ?? '' },
          ...(s.replyTo ? { replyTo: { address: s.replyTo, name: s.replyToDisplayName ?? '' } } : {}),
          envelope: { from: s.envelopeFrom === '<>' ? '' : s.envelopeFrom || s.from!, to: [to] },
          to: { address: to, name: '' },
          subject,
          text,
          html,
        });
        return;
      } catch (error) {
        if (
          !token ||
          !delivery ||
          !(error instanceof Error) ||
          !('code' in error) ||
          error.code !== 'EAUTH' ||
          !('command' in error) ||
          error.command !== 'AUTH XOAUTH2'
        )
          throw error;
        await delivery.tokens.reject(realm, token);
        if (attempt) throw error;
      } finally {
        transport.close();
      }
    }
  } catch {
    fail(500, 'Failed to send email');
  }
}
