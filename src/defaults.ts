import { builtIns } from './scopes.js';
import type { Client, Directory, Role } from './model.js';
import { found } from './http.js';

async function clientRoles(dir: Directory, client: Client, names: string[]) {
  const roles = new Map<string, Role>();
  for (const name of names) {
    const role = (await dir.byName('role', name, client.id)) ?? (await dir.role({ name }, client));
    roles.set(name, role);
  }
  return roles;
}
async function compose(dir: Directory, role: Role, children: Role[]) {
  for (const child of children) await dir.link(role.id, child.id);
  role.composite = true;
  await dir.update('role', role, role.name);
}
export async function defaults(dir: Directory) {
  const realm = dir.realm.realm;
  const accountPath = '/realms/' + realm + '/account/*';
  const consolePath = '/admin/' + realm + '/console/*';
  const ensure = async (clientId: string, props: Record<string, unknown>) =>
    (await dir.byName('client', clientId)) ??
    (await dir.client({
      clientId,
      name: '${client_' + clientId + '}',
      defaultClientScopes: builtIns,
      optionalClientScopes: [],
      ...props,
    }));
  const account = await ensure('account', { publicClient: true, redirectUris: [accountPath] });
  await ensure('account-console', {
    publicClient: true,
    redirectUris: [accountPath],
    webOrigins: ['+'],
    attributes: { 'post.logout.redirect.uris': '+' },
  });
  await ensure('security-admin-console', {
    optionalClientScopes: (await dir.assigned('scope', 'optional'))
      .filter((s) => s.protocol === 'openid-connect')
      .map((s) => s.name),
    publicClient: true,
    redirectUris: [consolePath],
    webOrigins: ['+'],
    attributes: { 'post.logout.redirect.uris': '+' },
  });
  await ensure('broker', { bearerOnly: true });
  const management = await ensure('realm-management', { bearerOnly: true });
  const adminRoles = await clientRoles(dir, management, [
    'create-client',
    'impersonation',
    'manage-authorization',
    'manage-clients',
    'manage-events',
    'manage-identity-providers',
    'manage-organizations',
    'manage-realm',
    'manage-users',
    'query-clients',
    'query-groups',
    'query-organizations',
    'query-realms',
    'query-users',
    'view-authorization',
    'view-clients',
    'view-events',
    'view-identity-providers',
    'view-organizations',
    'view-realm',
    'view-users',
    'realm-admin',
  ]);
  await compose(
    dir,
    adminRoles.get('realm-admin')!,
    [...adminRoles.values()].filter((r) => r.name !== 'realm-admin'),
  );
  for (const key of ['clients', 'organizations', 'users']) {
    const query = [adminRoles.get('query-' + key)!];
    if (key === 'users') query.push(adminRoles.get('query-groups')!);
    await compose(dir, adminRoles.get('view-' + key)!, query);
  }
  const accountRoles = await clientRoles(dir, account, [
    'manage-account',
    'view-consent',
    'view-groups',
    'delete-account',
    'manage-account-links',
    'view-applications',
    'view-profile',
    'manage-consent',
  ]);
  await compose(dir, accountRoles.get('manage-account')!, [accountRoles.get('manage-account-links')!]);
  await compose(dir, accountRoles.get('manage-consent')!, [accountRoles.get('view-consent')!]);
  const realmRole = async (name: string) => (await dir.byName('role', name)) ?? (await dir.role({ name }));
  const role = await realmRole('default-roles-' + realm.toLowerCase());
  await compose(dir, role, [
    await realmRole('offline_access'),
    await realmRole('uma_authorization'),
    accountRoles.get('manage-account')!,
    accountRoles.get('view-profile')!,
  ]);
  for (const user of await dir.list('user')) await dir.link(user.id, role.id);
  const row = found(await dir.db('realms').where({ id: dir.realm.id }).first(), 'Realm');
  await dir
    .db('realms')
    .where({ id: dir.realm.id })
    .update({ settings: JSON.stringify({ ...JSON.parse(row.settings), defaultRole: role }) });
  dir.realm.defaultRole = role;
}
