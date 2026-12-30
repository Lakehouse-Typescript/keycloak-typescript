import type { DB } from '../database.js';

export const dockerProtocol = 'docker-v2';
export const dockerMapper = 'docker-v2-allow-all-mapper';
export const dockerAuthenticator = 'docker-http-basic-authenticator';
export const dockerAlias = 'docker auth';
export const dockerBuiltin = {
  name: dockerMapper,
  protocol: dockerProtocol,
  protocolMapper: dockerMapper,
  consentRequired: false,
  config: {},
};
export const dockerMetadata = {
  id: dockerMapper,
  name: 'Allow All',
  category: 'Docker Auth Mapper',
  priority: 0,
  properties: [],
  helpText:
    'Allows all grants, returning the full set of requested access attributes as permitted attributes.',
};
export const dockerInstallations = [
  {
    id: 'docker-v2-variable-override',
    displayType: 'Variable Override',
    helpText: 'Configures environment variable overrides for a Docker registry',
    filename: 'docker-env.txt',
    mediaType: 'text/plain',
    downloadOnly: false,
  },
  {
    id: 'docker-v2-registry-config-file',
    displayType: 'Registry Config File',
    helpText: 'Provides a registry configuration file snippet for use with this client',
    filename: 'config.yml',
    mediaType: 'text/plain',
    downloadOnly: false,
  },
  {
    id: 'docker-v2-compose-yaml',
    displayType: 'Docker Compose YAML',
    helpText: 'Produces a zip file for a development registry on localhost',
    filename: 'keycloak-docker-compose-yaml.zip',
    mediaType: 'application/zip',
    downloadOnly: true,
  },
].map((item) => ({ ...item, protocol: dockerProtocol }));

// Knex transactions and their savepoints share the server's connection configuration.
const settings = new WeakMap<object, { defaultAllowAll: boolean }>();
export function enableDocker(db: DB, defaultAllowAll: boolean) {
  settings.set(db.client.config, { defaultAllowAll });
}
export const dockerSettings = (db: DB) => settings.get(db.client.config);
