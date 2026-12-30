import type { ActionProof } from '../authentication/action-age.js';
import { factorProof, userPassword } from '../authentication/credentials.js';
import { userEvent } from '../observability/events.js';
import { managedHome } from '../broker/federation.js';
import { actionEnabled, authentication } from '../browser/flows.js';
import { fail, found, page } from '../http.js';
import { Directory, type Client, type User } from '../model.js';
import { providerByAlias, searchProvider, type Provider } from '../providers/providers.js';
import { effective } from '../claims/scopes.js';
import { requireReady, type Tokens } from '../oidc/tokens.js';
import type { Query } from '../admin/admin-helpers.js';

export interface LinkRequest {
  userId: string;
  credential: ActionProof;
  alias: string;
  providerId: string;
  name: string;
}
export async function canLink(dir: Directory, user: User, client: Client, scope: string, alias: string) {
  requireReady(dir, user);
  if (
    !user.enabled ||
    user.serviceAccountClientId ||
    !actionEnabled(await authentication(dir.db, dir.realm.id), 'idp_link')
  )
    fail(400, 'Account linking unavailable');
  const p = found(await providerByAlias(dir, alias), 'Identity provider');
  if (
    !p.enabled ||
    (await managedHome(dir, user.id)) ||
    (await dir.db('organization_providers').where({ provider_id: p.internalId }).first())
  )
    fail(400, 'Provider is unavailable for account linking');
  const account = found(await dir.byName('client', 'account'), 'Account');
  const required = (await dir.roles(user.id)).filter(
    (r) => r.containerId === account.id && ['manage-account', 'manage-account-links'].includes(r.name),
  );
  if (!required.length) fail(403, 'Account link permission required');
  if (!client.fullScopeAllowed) {
    const { active } = await effective(dir, client, scope, user, null);
    const assigned = (await Promise.all([client, ...active].map((v) => dir.roles(v.id)))).flat();
    if (!required.some((r) => assigned.some((a) => a.id === r.id))) fail(403, 'Client cannot link accounts');
  }
  return p;
}
export async function checkLinkRequest(dir: Directory, client: Client, scope: string, link: LinkRequest) {
  const user = await dir.get('user', link.userId);
  const p = await canLink(dir, user, client, scope, link.alias);
  if (
    p.internalId !== link.providerId ||
    !(await factorProof(dir.db, user.id, link.credential, undefined, true))
  )
    fail(400, 'Sign in again to link this account');
  return user;
}
export async function accountLinks(dir: Directory, user: User, q: Query) {
  const rows = await dir
    .db('identity_providers as p')
    .where({ 'p.realm': dir.realm.id })
    .leftJoin('federated_identities as f', function () {
      this.on('f.provider_id', 'p.id').andOnVal('f.user_id', user.id);
    })
    .select('p.data', 'f.username')
    .orderBy('p.alias');
  const scoped = new Set(
    (
      await dir
        .db('organization_providers')
        .whereIn('provider_id', dir.db('identity_providers').where({ realm: dir.realm.id }).select('id'))
        .select('provider_id')
    ).map((row) => row.provider_id),
  );
  const managed = await managedHome(dir, user.id);
  const entries = rows.flatMap((row) => {
    const p: Provider = JSON.parse(row.data),
      connected = row.username != null;
    const visibility = p.config.showInAccountConsole || 'ALWAYS';
    if (!p.enabled || visibility === 'NEVER' || !searchProvider(p, q)) return [];
    if (q.linked !== undefined && connected !== (q.linked === 'true')) return [];
    if (!connected && (managed || visibility !== 'ALWAYS' || scoped.has(p.internalId))) return [];
    return [
      {
        connected,
        social: false,
        providerAlias: p.alias,
        displayName: p.displayName || p.alias,
        guiOrder: p.config.guiOrder,
        providerName: p.alias,
        linkedUsername: row.username ?? undefined,
      },
    ];
  });
  return page(entries, q, entries.length);
}
export async function unlinkAccount(tokens: Tokens, user: User, client: Client, alias: string, ip: string) {
  await tokens.db.transaction(async (tx) => {
    const dir = new Directory(tx, tokens.realm);
    const p = found(await providerByAlias(dir, alias, false, true), 'Identity provider');
    const row = await dir.table('user').where({ id: user.id }).forUpdate().first();
    if (!p.enabled || !row || !JSON.parse(row.data).enabled) fail(400, 'Account unavailable');
    const links = () => tx('federated_identities').where({ user_id: user.id });
    const link = await links().where({ provider_id: p.internalId }).first();
    if (!link) fail(400, 'Account is not linked');
    if (
      (await managedHome(dir, user.id)) &&
      (await tx('organization_providers')
        .where({ provider_id: p.internalId })
        .whereIn(
          'organization_id',
          tx('organization_members')
            .where({ user_id: user.id, membership_type: 'MANAGED' })
            .select('organization_id'),
        )
        .first())
    )
      fail(400, 'This link manages an organization membership');
    if (!(await userPassword(tx, user.id))) {
      const alternatives = await tx('identity_providers')
        .where({ realm: dir.realm.id })
        .whereIn('id', links().whereNot({ id: link.id }).select('provider_id'))
        .select('data');
      if (
        !alternatives.some((row) => {
          const other: Provider = JSON.parse(row.data);
          return other.enabled && !other.linkOnly && ['oidc', 'keycloak-oidc'].includes(other.providerId);
        })
      )
        fail(400, 'Keep at least one sign-in method');
    }
    await links().where({ id: link.id }).del();
    await userEvent(dir, ip, 'REMOVE_FEDERATED_IDENTITY', {
      userId: user.id,
      clientId: client.clientId,
      details: { identity_provider: p.alias },
    });
  });
}
