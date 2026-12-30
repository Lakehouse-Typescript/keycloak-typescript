import type { Directory, Client } from '../model.js';
import type { JWTPayload } from 'jose';
import { createScope } from '../claims/scopes.js';
import { scopeNames } from '../http.js';

export const adminScope = 'kc-admin-api';
export const lightweightSetting = 'client.use.lightweight.access.token.enabled';

export function adminAudience(issuer: string) {
  return issuer.replace(/\/realms\/([^/]+)$/, '/admin/realms/$1');
}

export function targetsAdminApi(payload: JWTPayload, issuer: string) {
  const audience = adminAudience(issuer);
  return (
    (Array.isArray(payload.aud) ? payload.aud.includes(audience) : payload.aud === audience) &&
    typeof payload.scope === 'string' &&
    scopeNames(payload.scope).has(adminScope)
  );
}

export function assignAdminScope(client: Client) {
  if (!client.defaultClientScopes.includes(adminScope) && !client.optionalClientScopes.includes(adminScope))
    client.defaultClientScopes.push(adminScope);
}

// Keep this scope out of the realm defaults. Only clients that administer a realm need it.
export async function seedAdminClients(dir: Directory) {
  const existing = await dir.byName('scope', adminScope);
  if (!existing)
    await createScope(dir, {
      name: adminScope,
      description:
        'Grants access to the Keycloak Admin REST API by adding its required audience to the token',
      attributes: { 'include.in.token.scope': 'true', 'display.on.consent.screen': 'false' },
      protocolMappers: [
        {
          name: 'admin-api-audience',
          protocolMapper: 'oidc-admin-api-audience-mapper',
          config: {
            'access.token.claim': 'true',
            'introspection.token.claim': 'true',
            'lightweight.claim': 'true',
          },
        },
      ],
    });
  for (const name of ['admin-cli', 'security-admin-console']) {
    const client = await dir.byName('client', name);
    if (!client || client.protocol !== 'openid-connect') continue;
    assignAdminScope(client);
    client.attributes[lightweightSetting] ??= 'true';
    if (name === 'security-admin-console') client.attributes['pkce.code.challenge.method'] ??= 'S256';
    await dir.update('client', client, client.clientId);
  }
}
