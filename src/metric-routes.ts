import { adminRoutes } from './metric-admin-routes.js';

interface Node {
  literals: Map<string, Node>;
  parameter?: Node;
  template?: string;
}
function branch(): Node {
  return { literals: new Map() };
}
const root = branch();
function register(template: string) {
  let node = root;
  for (const part of template.slice(1).split('/')) {
    if (part.startsWith('{')) node = node.parameter ??= branch();
    else {
      const child = node.literals.get(part) ?? branch();
      node.literals.set(part, child);
      node = child;
    }
  }
  node.template = template;
}
for (const suffix of adminRoutes) register('/admin/realms' + suffix);
for (const route of [
  '/admin/serverinfo',
  '/admin/{realm}/console/whoami',
  '/admin/{realm}/console',
  '/resources/{realm}/{ui}/{locale}',
])
  register(route);
const realm = '/realms/{realm}';
register(realm);
for (const suffix of [
  '.well-known/{alias}',
  'device',
  'protocol/{protocol}',
  'protocol/{protocol}/descriptor',
  'clients-registrations/{provider}',
  'clients-registrations/{provider}/{clientId}',
  'clients-managements/{provider}',
  'broker/{provider_id}/login',
  'broker/{provider_id}/endpoint',
  'broker/{provider_id}/endpoint/descriptor',
  'broker/{provider_id}/link',
  'account',
  'account/credentials',
  'account/sessions',
  'account/sessions/devices',
  'account/sessions/{id}',
  'account/applications',
  'account/applications/{clientId}/consent',
  'account/linked-accounts',
  'account/linked-accounts/{provider_id}',
  'account/credentials/{credentialId}',
  'account/resources',
  'account/resources/shared-with-me',
  'account/resources/shared-with-others',
  'account/resources/pending-requests',
  'account/resources/{id}',
  'account/resources/{id}/user',
  'account/resources/{id}/permissions',
  'account/resources/{id}/permissions/requests',
  'authz/protection/permission',
  'authz/protection/permission/ticket',
  'authz/protection/permission/ticket/count',
  'authz/protection/permission/ticket/{id}',
  'authz/protection/uma-policy',
  'authz/protection/uma-policy/{id}',
  'authz/protection/resource_set',
  'authz/protection/resource_set/{id}',
])
  register(realm + '/' + suffix);
for (const action of [
  'auth',
  'auth/device',
  'certs',
  'token',
  'token/introspect',
  'revoke',
  'logout',
  'logout/logout-confirm',
  'logout/backchannel-logout',
  'userinfo',
  'registrations',
  'ext/par/request',
  'login-status-iframe.html',
  'login-status-iframe.html/init',
  '3p-cookies/step1.html',
  '3p-cookies/step2.html',
])
  register(realm + '/protocol/{protocol}/' + action);
for (const action of [
  'authenticate',
  'registration',
  'reset-credentials',
  'required-action',
  'action-token',
  'email-verification',
  'consent',
  'first-broker-login',
  'post-broker-login',
  'restart',
])
  register(realm + '/login-actions/' + action);

// Only templates enter the registry. Dynamic IDs and unknown paths can contain private values.
export function metricRoute(url: string) {
  const pathname = url.split('?', 1)[0]!;
  if (pathname === '/') return 'root';
  const parts = pathname.slice(1).replace(/\/$/, '').split('/');
  let node: Node | undefined = root;
  for (const value of parts) {
    node = node.literals.get(value) ?? node.parameter;
    if (!node) break;
  }
  return node?.template ?? (parts[0] === 'realms' && parts.length > 2 ? realm + '/{extension}' : 'NOT_FOUND');
}
