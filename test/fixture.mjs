import Admin from '@keycloak/keycloak-admin-client';
import { randomUUID } from 'node:crypto';
import { createKeycloakServer } from '../dist/index.js';
// The resource client changes realms during a workflow. Renewal belongs to the original issuer.
export async function authenticateMaster(admin, credentials) {
  const issuer = new Admin({ baseUrl: admin.baseUrl, realmName: 'master' });
  await issuer.auth(credentials);
  admin.registerTokenProvider(issuer);
}

export async function masterAdmin(baseUrl, username, password) {
  const admin = new Admin({ baseUrl, realmName: 'master' });
  await authenticateMaster(admin, { username, password, grantType: 'password', clientId: 'admin-cli' });
  return admin;
}

export async function fixture(t, options = {}) {
  const bootstrapAdmin = options.bootstrapAdmin ?? { username: 'admin', password: randomUUID() };
  const server = await createKeycloakServer({ port: 0, bootstrapAdmin, onError: console.error, ...options });
  const baseUrl = await server.listen();
  if (t) t.after(() => server.close());
  const admin = new Admin({ baseUrl, realmName: 'master' });
  await admin.auth({ ...bootstrapAdmin, clientId: 'admin-cli', grantType: 'password' });
  return { baseUrl, admin, server, bootstrapAdmin };
}
export async function tenant(admin, realm = 'teams') {
  const password = randomUUID();
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  const { id } = await admin.users.create({
    enabled: true,
    firstName: 'A',
    lastName: 'B',
    email: 'alice@example.org',
    username: 'alice',
    emailVerified: true,
    credentials: [{ type: 'password', value: password, temporary: false }],
  });
  return { password, id };
}
export function post(url, fields, headers = {}) {
  return fetch(url, { method: 'POST', body: new URLSearchParams(fields), headers, redirect: 'manual' });
}
