import { dockerProtocol, dockerMetadata } from '../integrations/docker-config.js';
import { validatedUser } from '../ldap/ldap-validation.js';
import { parameterRequests, parametersEnabled } from './parameterized-scopes.js';
import { mapperTypes, parameterMappers } from './mapper-metadata.js';
import type { Client, Directory } from '../model.js';
import { fail } from '../http.js';
import { effective, roleScope } from './scopes.js';
import { isOrganizationScope } from '../admin/organization-claims.js';
import { exampleToken, userInfoClaims } from '../oidc/oidc-claims.js';

export async function availableScopes(dir: Directory) {
  return (await dir.list('scope')).map(({ id, name, protocol, description, attributes }) => ({
    id,
    name,
    protocol,
    description,
    attributes: { 'is.parameterized.scope': String(attributes['is.parameterized.scope'] === 'true') },
  }));
}

async function selection(dir: Directory, client: Client, input = '') {
  const params = parameterRequests(
    dir,
    client,
    parametersEnabled(dir.db) ? await dir.list('scope') : [],
    input.split(/\s+/),
  );
  const names = new Set(client.defaultClientScopes);
  for (const name of input.split(/\s+/)) {
    if (isOrganizationScope(name) && !dir.realm.organizationsEnabled) continue;
    if (
      name === 'openid' ||
      params.has(name) ||
      client.optionalClientScopes.includes(name) ||
      (isOrganizationScope(name) && client.optionalClientScopes.includes('organization'))
    )
      names.add(name);
  }
  return { names, params };
}

export async function evaluateScopes(
  dir: Directory,
  client: Client,
  issuer: string,
  parts: string[],
  query: Record<string, string>,
) {
  const [operation, container, type] = parts;
  const { names, params } = await selection(dir, client, query.scope);
  if (
    (operation === 'protocol-mappers' && parts.length === 1) ||
    (operation === 'scope-mappings' && container && parts.length === 3)
  ) {
    for (const { scope } of params.values()) names.add(scope.name);
    if ([...names].some(isOrganizationScope)) names.add('organization');
    const scopes = (await dir.list('scope')).filter(
      (s) => s.protocol === client.protocol && names.has(s.name),
    );
    if (operation === 'protocol-mappers') {
      const providers =
        client.protocol === dockerProtocol
          ? [dockerMetadata]
          : [
              ...mapperTypes[client.protocol],
              ...(parametersEnabled(dir.db) && client.protocol === 'openid-connect' ? parameterMappers : []),
            ];
      const supported = new Set(providers.map((p) => p.id));
      return [client, ...scopes].flatMap((owner) =>
        owner.protocolMappers
          .filter((m) => m.protocol === client.protocol && supported.has(m.protocolMapper))
          .map((m) => ({
            mapperId: m.id,
            mapperName: m.name,
            protocolMapper: m.protocolMapper,
            containerId: owner.id,
            containerName: 'clientId' in owner ? '' : owner.name,
            containerType: 'clientId' in owner ? 'client' : 'client-scope',
          })),
      );
    }
    if (!container || (type !== 'granted' && type !== 'not-granted')) fail(404, 'Unknown role request');
    const owner = container === dir.realm.realm ? dir.realm : await dir.get('client', container);
    const allowed = await roleScope(dir, client, scopes);
    return (await dir.list('role', owner.id)).filter(
      (r) => (!allowed || allowed.has(r.id)) === (type === 'granted'),
    );
  }
  if (
    client.protocol !== 'openid-connect' ||
    parts.length !== 1 ||
    !operation ||
    !['generate-example-userinfo', 'generate-example-access-token', 'generate-example-id-token'].includes(
      operation,
    )
  )
    fail(404, 'Unknown scope evaluation');
  if (!query.userId) fail(404, 'No userId provided');
  const user = await validatedUser(dir, await dir.get('user', query.userId));
  if (!user) fail(404, 'User not found');
  const userInfo = operation === 'generate-example-userinfo';
  const targets = userInfo ? [] : [...new Set(query.audience?.split(/\s+/).filter(Boolean))];
  const audiences = targets.length
    ? (await dir.table('client').whereIn('name', targets).select('name'))
        .map((row) => row.name as string)
        .filter((name) => targets.includes(name))
    : [];
  const scopes = await effective(dir, client, [...names].join(' '), user, null, audiences);
  if (userInfo) return userInfoClaims(dir, client, user, scopes);
  return exampleToken(
    dir,
    client,
    user,
    issuer,
    scopes,
    operation === 'generate-example-id-token',
    audiences,
  );
}
