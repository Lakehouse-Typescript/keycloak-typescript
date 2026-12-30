import type { FastifyReply, FastifyRequest } from 'fastify';
import { fail } from './http.js';
import type { Client } from './model.js';
import type { Tokens } from './oidc/tokens.js';

export function allowOrigin(client: Client, origin: string) {
  if (!client.enabled || origin === 'null') return false;
  try {
    if (new URL(origin).origin !== origin || !/^https?:\/\//.test(origin)) return false;
  } catch {
    return false;
  }
  return client.webOrigins.some(
    (pattern) =>
      pattern === origin ||
      pattern === '*' ||
      (pattern === '+' &&
        client.redirectUris.some((uri) => {
          try {
            if (uri.startsWith('/') && !uri.startsWith('//') && client.rootUrl)
              return new URL(client.rootUrl).origin === origin;
            return new URL(uri).origin === origin;
          } catch {
            return false;
          }
        })),
  );
}
export function cors(req: FastifyRequest, reply: FastifyReply, client: Client) {
  const origin = req.headers.origin;
  if (origin && allowOrigin(client, origin)) {
    reply.headers({
      'access-control-allow-origin': origin,
      'access-control-allow-credentials': 'true',
      vary: 'Origin',
    });
  }
}
function allowedMethods(path: string) {
  path = path.replace(/^account\/v1alpha1(?=\/|$)/, 'account');
  if (/^account\/credentials\/[^/]+\/label\/?$/.test(path)) return 'PUT, OPTIONS';
  if (/^account\/resources\/[^/]+\/permissions\/?$/.test(path)) return 'GET, PUT, OPTIONS';
  if (/^account\/applications\/.+\/consent$/.test(path)) return 'GET, POST, PUT, DELETE, OPTIONS';
  if (/^account\/sessions\/?$/.test(path)) return 'GET, DELETE, OPTIONS';
  if (/^account\/(?:credentials|sessions\/devices)\/?$/.test(path)) return 'GET, OPTIONS';
  if (
    /^account\/(?:credentials|sessions)\/[^/]+\/?$/.test(path) ||
    /^account\/applications\/.+\/sessions$/.test(path)
  )
    return 'DELETE, OPTIONS';
  return 'GET, POST, OPTIONS';
}
export async function preflight(req: FastifyRequest, reply: FastifyReply, tokens: Tokens, path: string) {
  const origin = req.headers.origin;
  if (!origin || !(await tokens.dir.list('client')).some((c) => allowOrigin(c, origin)))
    fail(403, 'Origin not allowed');
  reply.headers({
    'access-control-allow-origin': origin,
    'access-control-allow-credentials': 'true',
    vary: 'Origin',
    'access-control-allow-methods': allowedMethods(path),
    'access-control-allow-headers': 'Authorization, Content-Type, Accept, DPoP',
    'access-control-max-age': '600',
  });
  return reply.code(204).send();
}
