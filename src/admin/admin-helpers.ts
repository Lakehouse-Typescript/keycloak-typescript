import { changeLink, signal } from '../workflows/state.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Directory } from '../model.js';
import { fail, object, string } from '../http.js';

export type Query = Record<string, string>;
export const noContent = (reply: FastifyReply) => {
  reply.code(204);
  return null;
};
export function created(reply: FastifyReply, path: string, id: string) {
  reply.header('Location', path + '/' + encodeURIComponent(id)).code(201);
  return null;
}
export function matches(actual: string | undefined, expected: string | undefined, exact = false) {
  if (expected === undefined) return true;
  const value = actual?.toLowerCase() ?? '',
    q = expected.toLowerCase();
  return exact ? value === q : value.includes(q);
}
export async function setMappings(
  dir: Directory,
  source: string,
  body: unknown,
  remove: boolean,
  container?: string,
) {
  if (!Array.isArray(body)) fail(400, 'Expected role mappings');
  for (const value of body) {
    const role = object(value),
      target = await dir.get('role', string(role.id, 'role ID'));
    if (
      (container && target.containerId !== container) ||
      (role.name !== undefined && target.name !== role.name)
    )
      fail(404, 'Role not found');
    if (!remove && (source === target.id || (await dir.roles(target.id)).some((r) => r.id === source)))
      fail(400, 'Invalid composite role');
    if (
      (await changeLink(dir, source, target.id, remove)) &&
      (await dir.table('user').where({ id: source }).first('id'))
    ) {
      const prefix = target.clientRole ? (await dir.get('client', target.containerId)).clientId + '/' : '';
      await signal(dir, remove ? 'user-role-revoked' : 'user-role-granted', source, prefix + target.name);
    }
  }
}
export async function mappings(
  dir: Directory,
  req: FastifyRequest,
  reply: FastifyReply,
  id: string,
  kind?: string,
  child?: string,
  extra?: string,
) {
  const direct = await dir.targets(id, 'role');
  if (!kind && req.method === 'GET') {
    const clientMappings: Record<string, unknown> = Object.create(null);
    for (const cid of new Set(direct.filter((r) => r.clientRole).map((r) => r.containerId))) {
      const c = await dir.get('client', cid);
      clientMappings[c.clientId] = {
        id: cid,
        client: c.clientId,
        mappings: direct.filter((r) => r.containerId === cid),
      };
    }
    return { realmMappings: direct.filter((r) => !r.clientRole), clientMappings };
  }
  const container =
    kind === 'realm'
      ? dir.realm.id
      : kind === 'clients' && child
        ? (await dir.get('client', child)).id
        : fail(404, 'Role container not found');
  const op = kind === 'realm' ? child : extra;
  if (req.method === 'GET') {
    if (op === 'available')
      return (await dir.list('role', container)).filter((r) => !direct.some((d) => d.id === r.id));
    if (op && op !== 'composite') fail(404, 'Unknown mapping');
    return (op ? await dir.roles(id) : direct).filter((r) => r.containerId === container);
  }
  if (op || !['DELETE', 'POST'].includes(req.method)) fail(405, 'Method not allowed');
  await setMappings(dir, id, req.body, req.method === 'DELETE', container);
  return noContent(reply);
}
