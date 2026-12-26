import type { FastifyRequest } from 'fastify';
import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';

export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly oauth?: string,
  ) {
    super(message);
  }
}
export class GrantError extends HttpError {
  constructor(
    message: string,
    readonly eventError: 'user_disabled' | 'invalid_token' | 'invalid_user_credentials' | 'user_not_found',
    readonly userId?: string,
  ) {
    super(400, message, 'invalid_grant');
  }
}
export function fail(status: number, message: string, oauth?: string): never {
  throw new HttpError(status, message, oauth);
}
export const invalidGrant = (message = 'Invalid grant'): never => fail(400, message, 'invalid_grant');
export function found<T>(item: T | null | undefined, kind: string): T {
  if (item == null) fail(404, kind + ' not found');
  return item;
}
export function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(400, 'Expected a JSON object');
  return value as Record<string, unknown>;
}
export function string(value: unknown, field: string, max = 255): string {
  if (typeof value !== 'string' || !value.trim() || value.length > max || value.includes('\0'))
    fail(400, 'Invalid ' + field);
  return value;
}
export function strings(value: unknown): string[] {
  if (!Array.isArray(value) || value.some((x) => typeof x !== 'string'))
    fail(400, 'Expected an array of strings');
  return value;
}
export function scopeNames(input?: string) {
  // Java String.split(" ") drops trailing separators but preserves an explicitly empty parameter.
  const names = input?.split(' ') ?? [];
  if (input) while (names.at(-1) === '') names.pop();
  return new Set(names);
}
export function params(value: unknown): Record<string, string> {
  const fields = object(value);
  if (Object.values(fields).some((v) => typeof v !== 'string'))
    fail(400, 'Invalid or repeated parameter', 'invalid_request');
  return Object.assign(Object.create(null), fields);
}
export function form(req: FastifyRequest, audiences?: string[], permissions?: string[]) {
  if (req.headers['content-type']?.split(';')[0]?.trim() !== 'application/x-www-form-urlencoded')
    fail(415, 'Expected a form', 'invalid_request');
  const body = object(req.body ?? {});
  if (
    permissions &&
    body.grant_type === 'urn:ietf:params:oauth:grant-type:uma-ticket' &&
    Object.hasOwn(body, 'permission')
  ) {
    const { permission, ...rest } = body;
    permissions.push(
      ...(Array.isArray(permission) ? strings(permission) : [string(permission, 'permission', 4096)]),
    );
    return params(rest);
  }
  if (
    audiences &&
    body.grant_type === 'urn:ietf:params:oauth:grant-type:token-exchange' &&
    Object.hasOwn(body, 'audience')
  ) {
    const { audience, ...rest } = body;
    audiences.push(...(Array.isArray(audience) ? strings(audience) : [string(audience, 'audience')]));
    return params(rest);
  }
  return params(body);
}
export const random = () => randomBytes(32).toString('base64url');
export const digest = (v: string) => createHash('sha256').update(v).digest('base64url');
export const equal = (a: string, b: string) =>
  timingSafeEqual(Buffer.from(digest(a)), Buffer.from(digest(b)));
export const now = () => Math.floor(Date.now() / 1000);
export function pagination(q: Record<string, string>, max: number) {
  const start = Number(q.first ?? 0),
    limit = Number(q.max ?? max);
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(limit) || start < 0 || limit < 0)
    fail(400, 'Invalid pagination');
  return { start, limit };
}
export function page<T>(rows: T[], q: Record<string, string>, max = 100) {
  const { start, limit } = pagination(q, max);
  return rows.slice(start, start + limit);
}
