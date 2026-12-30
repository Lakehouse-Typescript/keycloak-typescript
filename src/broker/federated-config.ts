import type { OidcOptions } from '../oidc/oidc.js';
import type { DB } from '../database.js';
import { createHash } from 'node:crypto';
import { fail } from '../http.js';
import type { Client, Directory } from '../model.js';
import type { Provider } from '../providers/providers.js';
import { KubernetesMetadata } from '../integrations/kubernetes-metadata.js';
import { validProviderUrl } from '../providers/provider-url.js';

interface FederationSettings {
  federated: boolean;
  kubernetes: boolean;
  clusters: KubernetesMetadata;
}
// A Knex savepoint has fresh userParams. Every level retains the owning connection configuration.
const servers = new WeakMap<object, FederationSettings>();
const disabled: FederationSettings = {
  federated: false,
  kubernetes: false,
  clusters: new KubernetesMetadata(new Set()),
};
export const federation = (db: DB) => servers.get(db.client.config) ?? disabled;
export function enableFederation(db: DB, options: OidcOptions | undefined, clusters: KubernetesMetadata) {
  servers.set(db.client.config, {
    federated: options?.clientAuthFederated !== false,
    kubernetes: options?.kubernetesServiceAccounts !== false,
    clusters,
  });
}
export const federated = 'federated-jwt';
export const providerAttribute = 'jwt.credential.issuer',
  subjectAttribute = 'jwt.credential.sub';
export function mappingId(alias: string, subject: string) {
  return createHash('sha256')
    .update(JSON.stringify([alias, subject]))
    .digest('hex');
}
export async function saveMapping(dir: Directory, c: Client, existing?: Client) {
  if (c.clientAuthenticatorType !== federated && existing?.clientAuthenticatorType !== federated) return;
  const records = () => dir.db('federated_clients').where({ client_id: c.id });
  if (existing) await records().del();
  if (c.clientAuthenticatorType !== federated) return;
  const alias = c.attributes[providerAttribute],
    subject = c.attributes[subjectAttribute];
  // The console selects the authenticator before editing its two settings.
  if (!alias || !subject) return;
  await dir
    .db('federated_clients')
    .insert({ client_id: c.id, realm: dir.realm.id, mapping: mappingId(alias, subject) });
}

export function assertionProvider(p: Provider) {
  return (
    p.providerId === 'kubernetes' ||
    (['oidc', 'keycloak-oidc'].includes(p.providerId) &&
      p.config.supportsClientAssertions?.toLowerCase() === 'true')
  );
}

function checkedUrl(raw: unknown) {
  const url = typeof raw === 'string' && URL.parse(raw);
  if (!url || !validProviderUrl(url)) fail(400, 'Invalid federated issuer or key URL');
  return url;
}
export async function configureFederation(dir: Directory, p: Provider) {
  const c = p.config;
  if (p.providerId === 'kubernetes') {
    if (!federation(dir.db).kubernetes) fail(400, 'Enable Kubernetes service accounts');
    if (
      Object.keys(c).some((name) =>
        /^(?:apiServer|token|tokenFile|tokenProvider|bearerToken|serviceAccountToken|serviceAccountTokenFile|authorization|ca|caFile|jwksCaFile|realms)$/i.test(
          name,
        ),
      )
    )
      fail(400, 'Configure Kubernetes credentials and trust on the server');
    p.hideOnLogin = true;
    if (c.issuerDiscoveryUrl) {
      Object.assign(c, await federation(dir.db).clusters.discover(dir.realm.realm, c.issuerDiscoveryUrl));
    } else {
      c.issuer ||= 'https://kubernetes.default.svc.cluster.local';
      delete c.jwksUrl;
      federation(dir.db).clusters.checkIssuer(c.issuer, dir.realm.realm);
    }
  } else {
    if (c.useJwksUrl === 'true') {
      if (checkedUrl(c.jwksUrl).origin !== checkedUrl(c.issuer).origin)
        fail(400, 'Use the issuer origin for signing keys');
    } else if (!c.publicKeySignatureVerifier?.trim()) fail(400, 'Missing provider public key');
  }
  checkedUrl(c.issuer);
  for (const name of ['allowedClockSkew', 'fedClientAssertionMaxExp']) {
    const raw = c[name];
    if (raw && (!/^\d+$/.test(raw) || Number(raw) > 2147483647)) fail(400, 'Invalid ' + name);
  }
}

export const federatedComponent = {
  id: federated,
  helpText: 'Validates client based on signed JWT issued and signed by an external identity provider',
  properties: [],
  metadata: {},
  clientProperties: [
    {
      name: providerAttribute,
      secret: false,
      readOnly: false,
      label: 'Identity provider',
      type: 'String',
      required: true,
      helpText: 'Issuer of the client assertion. Use the alias of an identity provider set up in this realm.',
    },
    {
      name: subjectAttribute,
      secret: false,
      readOnly: false,
      label: 'Federated subject',
      type: 'String',
      required: true,
      helpText: 'External clientId (subject) as provided by the identity provider.',
    },
  ],
};
