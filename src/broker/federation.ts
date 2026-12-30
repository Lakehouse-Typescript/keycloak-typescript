import { signal } from '../workflows/state.js';
import { createHash, randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { noContent, type Query } from '../admin/admin-helpers.js';
import { fail, found, object, page, string } from '../http.js';
import type { Directory, User, Data } from '../model.js';
import { providerByAlias, searchProvider, type Provider } from '../providers/providers.js';

export const subjectKey = (subject: string) => createHash('sha256').update(subject).digest('hex');
export async function linkedIdentities(dir: Directory, userId: string) {
  const rows = await dir
    .db('federated_identities as f')
    .join('identity_providers as p', 'p.id', 'f.provider_id')
    .where({ 'p.realm': dir.realm.id, 'f.user_id': userId })
    .orderBy('p.alias')
    .select('p.alias', 'f.subject', 'f.username');
  return rows.map((row) => ({ identityProvider: row.alias, userId: row.subject, userName: row.username }));
}
export async function managedHome(dir: Directory, userId: string) {
  if (!dir.realm.organizationsEnabled) return false;
  return !!(await dir
    .db('organization_members as m')
    .join('organization_providers as l', 'm.organization_id', 'l.organization_id')
    .join('federated_identities as f', function () {
      this.on('f.provider_id', 'l.provider_id').andOn('f.user_id', 'm.user_id');
    })
    .where({ 'm.user_id': userId, 'm.membership_type': 'MANAGED' })
    .first());
}
export async function linkSubject(
  dir: Directory,
  user: User,
  p: Provider,
  subject: string,
  username: string,
  pending = false,
  sourceKey?: string,
) {
  if (user.serviceAccountClientId || (await managedHome(dir, user.id)))
    fail(400, 'Account cannot add an identity provider');
  const id = randomUUID();
  await dir.db('federated_identities').insert({
    id,
    provider_id: p.internalId,
    user_id: user.id,
    subject,
    subject_key: subjectKey(subject),
    source_key: sourceKey ?? null,
    pending_enrollment: pending,
    username,
  });
  await signal(dir, 'user-federated-identity-added', user.id, p.alias);
  return id;
}
export async function addIdentity(dir: Directory, user: User, alias: string, data: Data) {
  const p = found(await providerByAlias(dir, alias, false, true), 'Identity provider');
  if (data.identityProvider !== undefined && data.identityProvider !== alias) fail(400, 'Provider mismatch');
  await linkSubject(dir, user, p, string(data.userId, 'subject'), string(data.userName, 'username'));
}
export async function identityLinks(dir: Directory, user: User, q: Query) {
  const linked = q.linked !== 'false';
  if (!linked && (await managedHome(dir, user.id))) return [];
  const query = dir.db('identity_providers as p').where({ 'p.realm': dir.realm.id }).orderBy('p.alias');
  const identities = dir.db('federated_identities').where({ user_id: user.id });
  if (!linked)
    query
      .whereNotIn('p.id', identities.select('provider_id'))
      .whereNotIn('p.id', dir.db('organization_providers').select('provider_id'));
  else
    query
      .join('federated_identities as f', 'p.id', 'f.provider_id')
      .where({ 'f.user_id': user.id })
      .select('f.subject', 'f.username');
  const rows = await query.select('p.data');
  const matches = rows.flatMap((row) => {
    const p: Provider = JSON.parse(row.data);
    if ((!linked && !p.enabled) || !searchProvider(p, q)) return [];
    return [
      {
        identityProvider: p.alias,
        providerId: p.providerId,
        displayName: p.displayName || p.alias,
        social: false,
        ...(linked ? { userId: row.subject, userName: row.username } : {}),
      },
    ];
  });
  return page(matches, q);
}
export async function federatedRoutes(
  dir: Directory,
  user: User,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  q: Query,
) {
  const [kind, alias] = parts;
  if (!alias && req.method === 'GET')
    return kind === 'federated-identity-links' ? identityLinks(dir, user, q) : linkedIdentities(dir, user.id);
  if (kind !== 'federated-identity' || !alias || parts.length !== 2) fail(404, 'Unknown identity link');
  if (req.method === 'POST') await addIdentity(dir, user, alias, object(req.body));
  else if (req.method === 'DELETE') {
    const provider = found(await providerByAlias(dir, alias, false, true), 'Identity provider');
    if (
      !(await dir
        .db('federated_identities')
        .where({ user_id: user.id, provider_id: provider.internalId })
        .del())
    )
      fail(404, 'Identity link not found');
    await signal(dir, 'user-federated-identity-removed', user.id, alias);
  } else fail(405, 'Method not allowed');
  return noContent(reply);
}
