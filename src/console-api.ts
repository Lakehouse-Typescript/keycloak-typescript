import { authorizedRoles } from './oidc-claims.js';
import { archiveFormats } from './java-keystore.js';
import {
  dockerProtocol,
  dockerSettings,
  dockerBuiltin,
  dockerMetadata,
  dockerInstallations,
} from './docker-config.js';
import { federation, federatedComponent } from './federated-config.js';
import { storageType, storageTypes } from './ldap-config.js';
import { version } from './version.js';
import { policyComponents } from './client-policies.js';
import { registrationProviders } from './client-registration.js';
import { registrationPolicyType } from './registration-policy.js';
import { mapperTypes, builtinProtocolMappers } from './mapper-metadata.js';
import { keyTypes, providerType, signatureAlgorithms } from './realm-keys.js';
import { factories } from './providers.js';
import { passwordPolicies } from './password-policy.js';
import { selectLocale } from './localization.js';
import type { FastifyInstance } from 'fastify';
import type { DB } from './database.js';
import { Directory, realmByName } from './model.js';
import { fail, found } from './http.js';
import { Tokens } from './tokens.js';

function serverInfo(
  registration: Awaited<ReturnType<typeof registrationProviders>>,
  clientTypes: boolean,
  fineGrained: boolean,
  jwtAuthorizationGrant: boolean,
  federated: boolean,
  kubernetes: boolean,
  docker: boolean,
  supportedKeystoreTypes: string[],
) {
  const memory = process.memoryUsage();
  const features = [
    'ACCOUNT_API',
    'ACCOUNT_V3',
    'ADMIN_API',
    'ADMIN_V2',
    'CLIENT_POLICIES',
    'PAR',
    'CIBA',
    'WORKFLOWS',
    'AUTHORIZATION',
    'ORGANIZATION',
    'WEB_AUTHN',
    'PASSKEYS',
    'TOKEN_EXCHANGE_STANDARD',
  ].map((name) => ({ name, label: name, type: 'DEFAULT', enabled: true, dependencies: [] }));
  features.push({
    name: 'DOCKER',
    label: 'Docker Registry protocol',
    type: 'DISABLED_BY_DEFAULT',
    enabled: docker,
    dependencies: [],
  });
  features.push({
    name: 'JWT_AUTHORIZATION_GRANT',
    label: 'JWT Profile for OAuth 2.0 Authorization Grant',
    type: 'DEFAULT',
    enabled: jwtAuthorizationGrant,
    dependencies: [],
  });
  features.push({
    name: 'CLIENT_AUTH_FEDERATED',
    label: 'Authenticates client based on assertions issued by identity provider',
    type: 'DEFAULT',
    enabled: federated,
    dependencies: [],
  });
  features.push({
    name: 'KUBERNETES_SERVICE_ACCOUNTS',
    label: 'Kubernetes service accounts trust relationship provider',
    type: 'DEFAULT',
    enabled: kubernetes,
    dependencies: [],
  });
  features.push({
    name: 'CLIENT_TYPES',
    label: 'Client Types',
    type: 'EXPERIMENTAL',
    dependencies: [],
    enabled: clientTypes,
  });
  return {
    cryptoInfo: {
      cryptoProvider: 'Node.js',
      supportedKeystoreTypes,
      clientSignatureSymmetricAlgorithms: ['HS256', 'HS384', 'HS512'],
      clientSignatureAsymmetricAlgorithms: signatureAlgorithms,
    },
    systemInfo: {
      version,
      serverTime: new Date().toISOString(),
      uptime: Math.floor(process.uptime()) + 's',
      uptimeMillis: Math.floor(process.uptime() * 1000),
      nodeVersion: process.version,
      osName: process.platform,
      osArchitecture: process.arch,
    },
    memoryInfo: { total: memory.heapTotal, used: memory.heapUsed, free: memory.heapTotal - memory.heapUsed },
    profileInfo: { name: 'community', disabledFeatures: [], previewFeatures: [], experimentalFeatures: [] },
    features: [
      ...features,
      {
        name: 'ADMIN_FINE_GRAINED_AUTHZ',
        label: 'Fine-Grained Admin Permissions',
        type: 'DEPRECATED',
        deprecated: true,
        dependencies: [],
        enabled: fineGrained,
      },
    ],
    themes: {
      admin: [{ name: 'keycloak.v2' }],
      account: [{ name: 'keycloak.v3' }],
      login: [{ name: 'keycloak' }],
      email: [],
      welcome: [],
      common: [],
    },
    socialProviders: [],
    identityProviders: factories
      .filter((f) => kubernetes || f.id !== 'kubernetes')
      .filter((f) => jwtAuthorizationGrant || f.id !== 'jwt-authorization-grant')
      .map((factory) => ({ ...factory, groupName: 'User-defined' })),
    providers: {
      'client-registration-policy': { providers: Object.fromEntries(registration.map((r) => [r.id, {}])) },
      'login-protocol': {
        providers: { 'openid-connect': {}, saml: {}, ...(docker ? { [dockerProtocol]: {} } : {}) },
      },
    },
    protocolMapperTypes: { ...mapperTypes, ...(docker ? { [dockerProtocol]: [dockerMetadata] } : {}) },
    builtinProtocolMappers: {
      ...builtinProtocolMappers,
      ...(docker ? { [dockerProtocol]: [dockerBuiltin] } : {}),
    },
    clientInstallations: {
      'openid-connect': [],
      saml: [],
      ...(docker ? { [dockerProtocol]: dockerInstallations } : {}),
    },
    componentTypes: {
      ...(federated ? { 'org.keycloak.authentication.ClientAuthenticator': [federatedComponent] } : {}),
      [storageType]: storageTypes,
      ...policyComponents,
      [providerType]: keyTypes,
      [registrationPolicyType]: registration,
    },
    passwordPolicies,
    enums: {},
    parameterizedScopeTypes: [],
  };
}
export function consoleApi(
  app: FastifyInstance,
  db: DB,
  base: () => string,
  clientTypes: boolean,
  fineGrained: boolean,
  jwtAuthorizationGrant: boolean,
) {
  app.get('/admin/serverinfo', async (req) => {
    const { authorize } = await import('./admin.js');
    await authorize(req, db, base(), ['master']);
    const realm = found(await realmByName(db, 'master'), 'Realm');
    return serverInfo(
      await registrationProviders(new Directory(db, realm)),
      clientTypes,
      fineGrained,
      jwtAuthorizationGrant,
      federation(db).federated,
      federation(db).kubernetes,
      !!dockerSettings(db),
      archiveFormats(db),
    );
  });
  app.get('/admin/:realm/console/whoami', async (req) => {
    const { realm } = req.params as { realm: string };
    const dir = new Directory(db, found(await realmByName(db, realm), 'Realm'));
    if (!dir.realm.enabled) fail(403, 'Realm disabled');
    const identity = await new Tokens(dir, base() + '/realms/' + realm).resource(req);
    if (!identity) fail(401, 'Unauthorized');
    if (identity.client.clientId !== 'security-admin-console') fail(403, 'Admin console token required');
    const roles = await authorizedRoles(dir, identity);
    const root = realm === 'master' && roles.some((r) => !r.clientRole && r.name === 'admin');
    const realms = root ? await db('realms').select('name') : [{ name: realm }];
    const access: Record<string, string[]> = Object.create(null);
    for (const row of realms) {
      const current = new Directory(db, found(await realmByName(db, row.name), 'Realm'));
      const management = await current.byName('client', 'realm-management');
      if (!management) continue;
      const names = (
        root
          ? await current.list('role', management.id)
          : roles.filter((r) => r.containerId === management.id)
      ).map((r) => r.name);
      if (root && row.name === 'master') names.push('admin');
      if (names.length) access[row.name] = names;
    }
    if (!Object.keys(access).length) fail(403, 'Admin role required');
    const { user } = identity;
    return {
      userId: user.id,
      realm,
      displayName: [user.firstName, user.lastName].filter(Boolean).join(' ') || user.username,
      locale: selectLocale(
        dir.realm,
        user.attributes.locale?.[0],
        req.headers['accept-language'],
        req.cookies.KEYCLOAK_LOCALE,
      ),
      temporary: false,
      createRealm: root,
      realm_access: access,
    };
  });
}
