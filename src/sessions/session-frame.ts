import type { FastifyReply, FastifyRequest } from 'fastify';
import { params, random } from '../http.js';
import type { Tokens } from '../oidc/tokens.js';
import { version } from '../version.js';
import { allowOrigin } from '../web.js';

const statusPath = 'login-status-iframe.html';
const frames = new Map<string, 'status' | 'write' | 'read'>([
  [statusPath, 'status'],
  ['3p-cookies/step1.html', 'write'],
  ['3p-cookies/step2.html', 'read'],
]);
export function isSessionFrame(path: string) {
  return path === statusPath + '/init' || frames.has(path);
}

// Sent as a self-contained module. The only server input is the mode selected by the route.
function runFrame(mode: 'status' | 'write' | 'read') {
  const testCookies = ['KEYCLOAK_3P_COOKIE', 'KEYCLOAK_3P_COOKIE_SAMESITE'];
  async function storage() {
    if (typeof document.hasStorageAccess !== 'function') return true;
    if (await document.hasStorageAccess()) return true;
    await document.requestStorageAccess();
    return true;
  }
  function readCookie(name: string) {
    for (const item of document.cookie.split(';')) {
      const key = name + '=';
      const text = item.trim();
      if (!text.startsWith(key)) continue;
      const value = text.slice(key.length);
      return value.startsWith('"') && value.endsWith('"') ? value.slice(1, -1) : value;
    }
  }
  if (mode === 'write') {
    void storage()
      .then(() => {
        document.cookie = 'KEYCLOAK_3P_COOKIE_SAMESITE=supported; Max-Age=60; SameSite=None; Secure';
        document.cookie = 'KEYCLOAK_3P_COOKIE=supported; Max-Age=60';
        location.replace('step2.html');
      })
      .catch(() => parent.postMessage('unsupported', '*'));
    return;
  }
  if (mode === 'read') {
    let enabled = false;
    try {
      enabled = testCookies.some((name) => readCookie(name) === 'supported');
      document.cookie = 'KEYCLOAK_3P_COOKIE_SAMESITE=; Max-Age=0; SameSite=None; Secure';
      document.cookie = 'KEYCLOAK_3P_COOKIE=; Max-Age=0';
    } catch {
      enabled = false;
    }
    parent.postMessage(enabled ? 'supported' : 'unsupported', '*');
    return;
  }

  let attempted = false;
  let verified: { client: string; origin: string } | undefined;
  async function status(client: string, origin: string, session: string) {
    await storage();
    if (!verified) {
      // Reserve the one request before awaiting it, including for a rejected origin.
      if (attempted) return 'error';
      attempted = true;
      const url = new URL(location.pathname + '/init', location.origin);
      url.search = new URLSearchParams({ client_id: client, origin }).toString();
      const response = await fetch(url, { credentials: 'omit', redirect: 'error' });
      if (!response.ok) return 'error';
      verified = { client, origin };
    }
    if (client !== verified.client || origin !== verified.origin) return 'error';
    const cookie = readCookie('KEYCLOAK_SESSION');
    if (!cookie) return session ? 'changed' : 'unchanged';
    // Older servers used realm/user/session before switching to a fingerprint.
    const parts = cookie.split('/');
    if (parts.length === 3) return parts[2] === session ? 'unchanged' : 'changed';
    const bytes = await crypto.subtle.digest('SHA-384', new TextEncoder().encode(session));
    const fingerprint = btoa(String.fromCharCode(...new Uint8Array(bytes)))
      .replaceAll('+', '-')
      .replaceAll('/', '_');
    return cookie === fingerprint ? 'unchanged' : 'changed';
  }
  addEventListener('message', async (event: MessageEvent) => {
    if (event.source !== parent || event.origin === 'null' || typeof event.data !== 'string') return;
    const [client, session, extra] = event.data.split(' ');
    if (!client || session === undefined || extra !== undefined) return;
    const answer = await status(client, event.origin, session).catch(() => 'error');
    parent.postMessage(answer, event.origin);
  });
}

export async function sessionFrame(req: FastifyRequest, reply: FastifyReply, tokens: Tokens, action: string) {
  const q = params(req.query);
  if (action === statusPath + '/init') {
    const client = q.client_id ? await tokens.dir.byName('client', q.client_id) : undefined;
    const allowed =
      client?.enabled &&
      q.origin &&
      (q.origin === new URL(tokens.issuer).origin || allowOrigin(client, q.origin));
    return reply.code(allowed ? 204 : 403).send();
  }
  const mode = frames.get(action);
  if (!mode || (q.version !== undefined && q.version !== version)) return reply.code(404).send();
  const nonce = random();
  reply.removeHeader('x-frame-options');
  reply.header('cache-control', q.version ? 'no-cache' : 'no-cache, must-revalidate, no-transform, no-store');
  reply.header(
    'Content-Security-Policy',
    "default-src 'none'; script-src 'nonce-" + nonce + "'; connect-src 'self'; base-uri 'none'",
  );
  return reply
    .type('text/html; charset=utf-8')
    .send(
      '<!doctype html><html lang="en"><title>Session status</title><script type="module" nonce="' +
        nonce +
        '">(' +
        runFrame.toString() +
        ')(' +
        JSON.stringify(mode) +
        ');</script></html>',
    );
}
