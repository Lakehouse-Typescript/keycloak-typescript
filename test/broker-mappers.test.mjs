import { fixture, tenant } from './fixture.mjs';
import Database from 'better-sqlite3';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { brokerNames, mappedAttributes } from '../dist/broker/broker-mappers.js';

const provider = {
  alias: 'Office',
  providerId: 'keycloak-oidc',
  config: { syncMode: 'FORCE', caseSensitiveOriginalUsername: 'true' },
};
const mapper = (target, template, config = {}) => ({
  identityProviderMapper: 'oidc-username-idp-mapper',
  config: { target, template, ...config },
});
test('nested and literal dotted claims use the same path rules for usernames and attributes', () => {
  const claims = {
    sub: '712',
    preferred_username: 'Ann',
    profile: { 'display.name': ['ANN@example.org'], enabled: true },
  };
  const path = 'profile.display\\.name';
  const mappers = [
    mapper('LOCAL', '${ALIAS | lowercase}.${CLAIM.profile.display\\.name | localpart}'),
    mapper('BROKER_USERNAME', '${CLAIM.preferred_username | uppercase}'),
    mapper('BROKER_ID', '${CLAIM.sub}-${CLAIM.profile.enabled}'),
    {
      identityProviderMapper: 'oidc-user-attribute-idp-mapper',
      config: { claim: path, 'user.attribute': 'displayName' },
    },
  ];
  assert.deepEqual(brokerNames(provider, mappers, claims), {
    source: '712',
    subject: '712-true',
    username: 'ANN',
    local: 'office.ANN',
    syncLocal: true,
  });
  assert.deepEqual(mappedAttributes(mappers, provider, claims, {}), { displayName: ['ANN@example.org'] });
  assert.match(brokerNames(provider, [mapper('LOCAL', '${UUID}')], claims).local, /^[a-f0-9-]{36}$/);
  assert.throws(
    () => brokerNames(provider, [mapper('LOCAL', '${CLAIM.profile.unknown}')], claims),
    /template value/,
  );
});
test('SAML keeps NameID separate from the selected principal and respects mapper sync mode', () => {
  const p = { ...provider, providerId: 'saml' };
  const claims = {
    sub: 'staff-71',
    samlNameID: 'Sasha@example.org',
    samlAttributes: [{ name: 'uid', friendly: 'handle', values: ['portal-12'] }],
  };
  const mappers = [
    mapper('LOCAL', '${NAMEID | localpart}', { syncMode: 'IMPORT' }),
    mapper('BROKER_USERNAME', '${ALIAS}.${ATTRIBUTE.handle}'),
    mapper('BROKER_ID', '${ATTRIBUTE.uid}'),
  ].map((m) => ({ ...m, identityProviderMapper: 'saml-username-idp-mapper' }));
  assert.deepEqual(brokerNames(p, mappers, claims), {
    source: 'staff-71',
    subject: 'portal-12',
    username: 'Office.portal-12',
    local: 'Sasha',
    syncLocal: false,
  });
});

test('an existing linked account survives the broker subject migration', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'upgrade-broker-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'auth.db') };
  const first = await fixture(null, { storage });
  const { admin, bootstrapAdmin } = first;
  const identity = { identityProvider: 'school', userId: 'Student-725', userName: 'Student' };
  let id;
  try {
    ({ id } = await tenant(admin));
    await admin.identityProviders.create({ alias: 'school', providerId: 'saml', enabled: true });
    await admin.users.addToFederatedIdentity({
      id,
      federatedIdentityId: 'school',
      federatedIdentity: identity,
    });
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      'DROP INDEX federated_identities_provider_id_source_key_unique; ALTER TABLE federated_identities DROP COLUMN source_key',
    );
    assert.equal(
      db.prepare('DELETE FROM knex_migrations WHERE name=?').run('034-broker-subjects').changes,
      1,
    );
  } finally {
    db.close();
  }
  const restored = await fixture(t, { storage, bootstrapAdmin });
  restored.admin.setConfig({ realmName: 'teams' });
  assert.deepEqual(await restored.admin.users.listFederatedIdentities({ id }), [identity]);
  const upgraded = new Database(storage.filename, { readonly: true });
  try {
    const row = upgraded
      .prepare('SELECT source_key,subject_key FROM federated_identities WHERE user_id=?')
      .get(id);
    assert.match(row.source_key, /^[a-f0-9]{64}$/);
    assert.equal(row.source_key, row.subject_key);
  } finally {
    upgraded.close();
  }
});
