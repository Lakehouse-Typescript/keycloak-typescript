import { lookupRole } from '../admin/role-reference.js';
import { syncRoles } from './ldap-roles.js';
import { groupRoot, syncGroups, mappedGroupByPath } from './ldap-groups.js';
import { randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { created, noContent, type Query } from '../admin/admin-helpers.js';
import { fail, found, object } from '../http.js';
import type { Directory } from '../model.js';
import {
  groupMapper,
  guidFormat,
  idAttribute,
  usernameAttribute,
  fixedRoleMapper,
  fixedGroupMapper,
  roleMapper,
  attributeMapper,
  fixedAttributeMapper,
  mapperType,
  mapperTypes,
  newMapper,
  provider,
  providers,
  publicProvider,
  saveProvider,
  storageType,
  value,
  type Provider,
} from './ldap-config.js';
import { detachDirectory, synchronize, testDirectory } from './ldap.js';

export async function userStorage(
  dir: Directory,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  q: Query,
) {
  const [, resource, id, op, child] = parts;
  if (resource === 'ldap-server-capabilities' && !id && req.method === 'POST') {
    return testDirectory(dir, object(req.body), true);
  }
  if (resource === 'testLDAPConnection' && !id && req.method === 'POST') {
    await testDirectory(dir, object(req.body));
    return noContent(reply);
  }
  const mapperSync =
    req.method === 'POST' && op === 'mappers' && child && parts[5] === 'sync' && parts.length === 6;
  if (resource !== 'user-storage' || !id || (child && !mapperSync)) fail(404, 'Unknown directory operation');
  const p = found(
    (await providers(dir, req.method !== 'GET')).find((item) => item.id === id),
    'User storage provider',
  );
  if (mapperSync) {
    const mapper = found(
      p.mappers.find((m) => m.id === child && (m.providerId === roleMapper || m.providerId === groupMapper)),
      'LDAP membership mapper',
    );
    return mapper.providerId === roleMapper
      ? syncRoles(dir, p, mapper, q.direction)
      : syncGroups(dir, p, mapper, q.direction);
  }
  if (req.method === 'GET' && op === 'name') return { id, name: p.name };
  if (req.method === 'POST') {
    if (op === 'sync') return synchronize(dir, p, q.action);
    if (op === 'remove-imported-users' || op === 'unlink-users') {
      await detachDirectory(dir, p, op === 'remove-imported-users');
      await saveProvider(dir, p);
      return noContent(reply);
    }
  }
  fail(404, 'Unknown user storage operation');
}

export async function ldapComponents(
  dir: Directory,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  q: Query,
  url: string,
  list: Provider[],
) {
  const [, , id, op, child] = parts;
  const input = req.method === 'POST' || req.method === 'PUT' ? object(req.body) : {};
  const p = list.find((item) => item.id === id);
  if (!id && req.method === 'POST' && input.providerType === storageType) {
    const next = provider(dir.realm.id, input);
    await saveProvider(dir, next, 'create');
    return created(reply, url, next.id);
  }
  if (p) {
    if (req.method === 'GET' && op === 'sub-component-types' && !child) {
      if (q.type !== mapperType) fail(400, 'Invalid LDAP mapper type');
      return mapperTypes(p);
    }
    if (!op) {
      if (req.method === 'GET') return publicProvider(p);
      if (req.method === 'DELETE') {
        await detachDirectory(dir, p, true);
        await dir.db('ldap_providers').where({ id: p.id, realm: dir.realm.id }).del();
        return noContent(reply);
      }
      if (req.method === 'PUT') {
        const next = provider(dir.realm.id, input, p);
        const replaceSource =
          ['connectionUrl', 'usersDn'].some((k) => value(next, k) !== value(p, k)) ||
          idAttribute(next).toLowerCase() !== idAttribute(p).toLowerCase() ||
          guidFormat(next) !== guidFormat(p);
        if (replaceSource && (await dir.db('ldap_links').where({ provider: p.id }).first()))
          fail(400, 'Unlink imported users before changing the directory identity source');
        if (value(next, 'enabled') === 'false' && value(p, 'enabled') !== 'false') {
          for (const { user_id } of await dir.db('ldap_links').where({ provider: p.id })) {
            await dir.logout(user_id);
            // Invalidate outstanding forms for either sign-in method. Keep public local IDs stable.
            const rows = await dir
              .db('credentials')
              .where({ user_id })
              .whereIn('type', ['ldap-password', 'password'])
              .forUpdate()
              .select('id', 'type', 'password_id');
            for (const row of rows)
              await dir
                .db('credentials')
                .where({ id: row.id, user_id })
                .update({
                  id: randomUUID(),
                  ...(row.type === 'password' ? { password_id: row.password_id ?? row.id } : {}),
                });
          }
        }
        await saveProvider(dir, next, replaceSource ? 'replace' : 'update');
        return noContent(reply);
      }
    }
  }
  const owner = found(
    list.find((item) => (id ? item.mappers.some((m) => m.id === id) : item.id === input.parentId)),
    'LDAP provider',
  );
  const current = owner.mappers.find((m) => m.id === id);
  if (op) fail(404, 'Unknown mapper operation');
  if (current && req.method === 'GET') return current;
  if (current && req.method === 'DELETE') {
    if (current.providerId === attributeMapper && value(current, 'user.model.attribute') === 'username')
      fail(400, 'A username mapper is required');
    owner.mappers = owner.mappers.filter((m) => m.id !== id);
  } else if ((current && req.method === 'PUT') || (!id && req.method === 'POST')) {
    const m = newMapper(owner.id, input, current);
    if (m.providerId === groupMapper) await groupRoot(dir, m);
    if (m.providerId === fixedRoleMapper && !(await lookupRole(dir, value(m, 'role'))))
      fail(400, 'Unknown role for LDAP mapper');
    if (m.providerId === fixedGroupMapper && !(await mappedGroupByPath(dir, value(m, 'group'))))
      fail(400, 'Unknown group for LDAP mapper');
    const target =
      m.providerId === attributeMapper || m.providerId === fixedAttributeMapper
        ? value(m, 'user.model.attribute')
        : '';
    if (
      (current &&
        current.providerId === attributeMapper &&
        value(current, 'user.model.attribute') === 'username' &&
        target !== 'username') ||
      (target === 'username' && value(m, 'ldap.attribute') !== usernameAttribute(owner))
    )
      fail(400, 'Configure the username attribute on the LDAP provider');
    if (
      owner.mappers.some(
        (other) =>
          other.id !== id &&
          (other.name === m.name ||
            (target && other.providerId === m.providerId && value(other, 'user.model.attribute') === target)),
      )
    )
      fail(409, 'Duplicate LDAP mapping');
    owner.mappers = owner.mappers.filter((other) => other.id !== id).concat(m);
    await saveProvider(dir, owner);
    return current ? noContent(reply) : created(reply, url, m.id);
  } else fail(404, 'Unknown LDAP component operation');
  await saveProvider(dir, owner);
  return noContent(reply);
}
