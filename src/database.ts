import { seedAdminClients } from './admin/admin-client.js';
import { associateTickets } from './sessions/ticket-owner.js';
import { samlSource } from './saml/saml-source.js';
import { adjustClientSessions, timeoutKeys } from './sessions/session-policy.js';
import { otpData } from './authentication/otp-data.js';
import { recoveryDefault, recoveryProvider } from './authentication/recovery-config.js';
import { seedRegistrationPolicies } from './authentication/registration-policy.js';
import { defaultProfile } from './account/user-profile.js';
import { builtinMappers } from './claims/builtin-mappers.js';
import { realmKeys } from './realm/realm-keys.js';
import {
  addBrokerFlow,
  steps,
  execution,
  profileActions,
  termsDefault,
  localeDefault,
  deleteAccountDefault,
  registrationTerms,
  seedAuthentication,
  authentication,
  newAction,
  registrationFlow,
  resetFlow,
  clientAuthFlow,
  dockerFlow,
  allFlows,
} from './browser/flows.js';
import { storePassword } from './authentication/credentials.js';
import { defaults } from './defaults.js';
import { Directory, realmByName } from './model.js';
import {
  builtIns,
  parseMappers,
  type ClientScope,
  builtinScope,
  samlRoleConsent,
  scopeModel,
  seedOrganizationScope,
  seedOfflineScope,
  seedApplicationScopes,
  seedSamlScope,
} from './claims/scopes.js';
import knex, { type Knex } from 'knex';
import { mkdir, open } from 'node:fs/promises';
import { dirname } from 'node:path';
import { createRequire } from 'node:module';

export type Storage = { type: 'sqlite'; filename: string } | { type: 'postgres' | 'mysql'; url: string };
export type DB = Knex | Knex.Transaction;

export function duplicate(error: unknown) {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    ['23505', 'SQLITE_CONSTRAINT_UNIQUE', 'SQLITE_CONSTRAINT_PRIMARYKEY', 'ER_DUP_ENTRY'].includes(
      String(error.code),
    )
  );
}

async function addBoundFlow(
  db: DB,
  binding: 'clientAuthenticationFlow' | 'dockerAuthenticationFlow',
  create: typeof dockerFlow,
) {
  for (const { id: realm, settings } of await db('realms').select('id', 'settings')) {
    const current = JSON.parse(settings);
    if (current[binding]) continue;
    const state = await authentication(db, realm);
    const template = create();
    let builtin = state.flows.find(
      (f) => f.builtIn && f.steps[0]?.providerId === template.steps[0]?.providerId,
    );
    if (!builtin) {
      builtin = template;
      const names = new Set(allFlows(state.flows).map((f) => f.alias));
      while (names.has(builtin.alias)) builtin.alias += ' built-in';
      state.flows.push(builtin);
      await db('realm_authentication')
        .where({ realm })
        .update({ data: JSON.stringify(state) });
    }
    await db('realms')
      .where({ id: realm })
      .update({ settings: JSON.stringify({ ...current, [binding]: builtin.alias }) });
  }
}

function storageDriver(type: 'postgres' | 'mysql') {
  const driver = type === 'postgres' ? 'pg' : 'mysql2';
  // Knex resolves drivers relative to its own package.
  try {
    createRequire(import.meta.resolve('knex')).resolve(driver);
  } catch (cause) {
    if (cause instanceof Error && 'code' in cause && cause.code === 'MODULE_NOT_FOUND') {
      throw new Error(`For ${type} storage, run npm install ${driver}`, { cause });
    }
    throw cause;
  }
  return driver;
}

export async function connect(storage: Storage, federated = true) {
  if (storage.type === 'sqlite' && storage.filename !== ':memory:') {
    await mkdir(dirname(storage.filename), { recursive: true, mode: 0o700 });
    await (await open(storage.filename, 'a', 0o600)).close();
  }
  const db = knex(
    storage.type === 'sqlite'
      ? {
          client: 'better-sqlite3',
          connection: { filename: storage.filename },
          useNullAsDefault: true,
          pool: {
            min: 1,
            max: 1,
            afterCreate(conn: { pragma(sql: string): unknown }, done: (error: unknown, c: unknown) => void) {
              try {
                conn.pragma('foreign_keys=ON');
                conn.pragma('journal_mode=WAL');
                conn.pragma('busy_timeout=5000');
                done(null, conn);
              } catch (error) {
                done(error, conn);
              }
            },
          },
        }
      : { client: storageDriver(storage.type), connection: storage.url },
  );
  try {
    const migrations: Record<string, (db: Knex) => Promise<void>> = {
      '001-identity': schema,
      '002-exchanges': exchanges,
      '003-scopes': seedScopes,
      '004-default-roles': seedDefaults,
      '005-login-failures': loginFailures,
      '006-credentials': credentialRecords,
      '007-assignments': realmAssignments,
      '008-refresh-policy': refreshPolicy,
      '009-device': devices,
      '010-organizations': organizations,
      '011-localizations': localizations,
      '012-events': eventLog,
      '013-organization-selection': async (db) => {
        await db.schema.alterTable('sessions', (t) => {
          t.string('organization_id', 64).nullable();
        });
      },
      '014-webauthn': webAuthnKeys,
      '015-authentication': (db) => authenticationSettings(db, federated),
      '016-credential-removal': async (db) => {
        for (const { realm } of await db('realm_authentication').select('realm')) {
          const state = await authentication(db, realm);
          if (!state.actions.some((a) => a.alias === 'delete_credential')) {
            state.actions.push(newAction('delete_credential', 'Delete Credential', 110));
            await db('realm_authentication')
              .where({ realm })
              .update({ data: JSON.stringify(state) });
          }
        }
      },
      '017-registration': async (db) => {
        for (const { realm } of await db('realm_authentication').select('realm')) {
          const state = await authentication(db, realm);
          if (!state.flows.some((f) => f.builtIn && f.alias === 'registration')) {
            const signup = registrationFlow();
            while (state.flows.some((f) => f.alias === signup.alias)) signup.alias += ' built-in';
            state.flows.push(signup);
            await db('realm_authentication')
              .where({ realm })
              .update({ data: JSON.stringify(state) });
            const row = await db('realms').where({ id: realm }).first();
            await db('realms')
              .where({ id: realm })
              .update({
                settings: JSON.stringify({ ...JSON.parse(row.settings), registrationFlow: signup.alias }),
              });
          }
        }
      },
      '018-verify-email': async (db) => {
        for (const { realm } of await db('realm_authentication').select('realm')) {
          const state = await authentication(db, realm);
          if (!state.actions.some((a) => a.alias === 'VERIFY_EMAIL'))
            state.actions.push(newAction('VERIFY_EMAIL', 'Verify Email', 50));
          if (!state.actions.some((a) => a.alias === 'UPDATE_EMAIL'))
            state.actions.push(newAction('UPDATE_EMAIL', 'Update Email', 70));
          await db('realm_authentication')
            .where({ realm })
            .update({ data: JSON.stringify(state) });
        }
      },
      '019-organization-invitations': async (db) => {
        await db.schema.createTable('organization_invitations', (t) => {
          t.string('id', 64).primary();
          t.string('organization_id', 64)
            .notNullable()
            .references('id')
            .inTable('organizations')
            .onDelete('CASCADE');
          t.string('client_id', 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
          t.string('user_id', 64).nullable().references('id').inTable('entities').onDelete('CASCADE');
          t.string('hash', 64).notNullable().unique();
          t.string('email').notNullable();
          t.string('first_name').nullable();
          t.string('last_name').nullable();
          t.text('redirect').notNullable();
          t.integer('sent').notNullable();
          t.integer('expires').notNullable();
          t.unique(['organization_id', 'email']);
        });
      },
      '020-identity-providers': async (db) => {
        await db.schema.createTable('identity_providers', (t) => {
          t.string('id', 64).primary();
          t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
          t.string('alias').notNullable();
          t.text('data', 'longtext').notNullable();
          t.unique(['realm', 'alias']);
        });
        await db.schema.createTable('identity_provider_mappers', (t) => {
          t.string('id', 64).primary();
          t.string('provider_id', 64)
            .notNullable()
            .references('id')
            .inTable('identity_providers')
            .onDelete('CASCADE');
          t.string('name').notNullable();
          t.text('data', 'longtext').notNullable();
          t.unique(['provider_id', 'name']);
        });
        await db.schema.createTable('organization_providers', (t) => {
          t.string('organization_id', 64)
            .notNullable()
            .references('id')
            .inTable('organizations')
            .onDelete('CASCADE');
          t.string('provider_id', 64)
            .notNullable()
            .references('id')
            .inTable('identity_providers')
            .onDelete('CASCADE');
          t.boolean('auto_membership').notNullable();
          // Each provider may manage accounts for one organization. Other links store NULL.
          t.string('managed_provider', 64).nullable().unique();
          t.primary(['organization_id', 'provider_id']);
          t.index('provider_id');
        });
      },
      '021-federated-identities': async (db) => {
        await db.schema.createTable('federated_identities', (t) => {
          t.string('id', 64).primary();
          t.string('provider_id', 64)
            .notNullable()
            .references('id')
            .inTable('identity_providers')
            .onDelete('CASCADE');
          t.string('user_id', 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
          t.string('subject').notNullable();
          t.boolean('pending_enrollment').notNullable().defaultTo(false);
          // Subject identifiers are case sensitive, including on databases with case-insensitive collation.
          t.string('subject_key', 64).notNullable();
          t.string('username').notNullable();
          t.unique(['provider_id', 'subject_key']);
          t.unique(['user_id', 'provider_id']);
        });
      },
      '022-idp-link-action': async (db) => {
        for (const { realm } of await db('realm_authentication').select('realm')) {
          const state = await authentication(db, realm);
          if (!state.actions.some((a) => a.alias === 'idp_link')) {
            state.actions.push(newAction('idp_link', 'Linking Identity Provider', 120));
            await db('realm_authentication')
              .where({ realm })
              .update({ data: JSON.stringify(state) });
          }
        }
      },
      '023-saml': async (db) => {
        await db.schema.createTable('saml_sessions', (t) => {
          t.string('session_id', 64).primary().references('id').inTable('sessions').onDelete('CASCADE');
          t.string('subject', 64).notNullable();
        });
        await db.schema.createTable('saml_certificates', (t) => {
          t.string('realm', 64).primary().references('id').inTable('realms').onDelete('CASCADE');
          t.string('kid', 255).notNullable();
          t.text('certificate').notNullable();
        });
        for (const { name } of await db('realms').select('name')) {
          const realm = await realmByName(db, name);
          if (realm) await seedSamlScope(new Directory(db, realm));
        }
      },
      '024-authorization': async (db) => {
        await db.schema.createTable('resource_servers', (t) => {
          t.string('client_id', 64).primary().references('id').inTable('entities').onDelete('CASCADE');
          t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
          t.text('data', 'longtext').notNullable();
        });
      },
      '025-key-providers': async (db) => {
        for (const row of await db('realms').select('id', 'name', 'signing')) {
          const key = JSON.parse(row.signing);
          if (Array.isArray(key)) continue;
          const cert = await db('saml_certificates').where({ realm: row.id, kid: key.kid }).first();
          const keys = await realmKeys(row.name, { key, ...(cert ? { certificate: cert.certificate } : {}) });
          await db('realms')
            .where({ id: row.id })
            .update({ signing: JSON.stringify(keys) });
        }
      },
      '026-user-consents': async (db) => {
        for (const row of await db('entities')
          .where({ kind: 'scope' })
          .whereIn('name', [...builtIns, 'role_list'])
          .select('id', 'data')) {
          const scope = JSON.parse(row.data);
          if (scope.protocol === 'saml' && scope.name === 'role_list') {
            scope.attributes = { ...samlRoleConsent, ...scope.attributes };
          } else if (scope.protocol === 'openid-connect' && builtIns.includes(scope.name)) {
            const defaults = builtinScope(scope.name);
            scope.description ??= defaults.description;
            scope.attributes = { ...defaults.attributes, ...scope.attributes };
          } else continue;
          await db('entities')
            .where({ id: row.id })
            .update({ data: JSON.stringify(scope) });
        }
        await db.schema.createTable('user_consents', (t) => {
          t.string('id', 64).primary();
          for (const name of ['user_id', 'client_id'])
            t.string(name, 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
          t.bigInteger('created').notNullable();
          t.bigInteger('updated').notNullable();
          t.unique(['user_id', 'client_id']);
        });
        await db.schema.createTable('consent_scopes', (t) => {
          t.string('consent_id', 64)
            .notNullable()
            .references('id')
            .inTable('user_consents')
            .onDelete('CASCADE');
          t.string('scope_id', 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
          t.primary(['consent_id', 'scope_id']);
        });
      },
      '027-offline-sessions': async (db) => {
        await db.schema.alterTable('sessions', (t) => {
          t.string('offline_scope_id', 64).nullable();
          t.integer('last_access').nullable();
          t.string('ip_address', 64).nullable();
          t.index(['realm', 'client_id', 'offline_scope_id', 'expires'], 'sessions_client_status');
          t.index(['user_id', 'offline_scope_id', 'expires'], 'sessions_user_status');
        });
        await db('sessions').update({ last_access: db.ref('started') });
        for (const row of await db('realms').select('name')) {
          const realm = await realmByName(db, row.name);
          if (realm) await seedOfflineScope(new Directory(db, realm));
        }
      },
      '028-scope-mappers': async (db) => {
        for (const row of await db('entities')
          .where({ kind: 'scope' })
          .whereIn('name', ['profile', 'email', 'basic', 'roles'])
          .select('id', 'data')) {
          const scope: ClientScope = JSON.parse(row.data);
          if (scope.protocol !== 'openid-connect') continue;
          const existing = new Set(scope.protocolMappers.map((m) => m.name));
          const added = builtinMappers(scope.name, true).filter((m) => !existing.has(m.name));
          scope.protocolMappers.unshift(...parseMappers(added, scope.protocol));
          await db('entities')
            .where({ id: row.id })
            .update({ data: JSON.stringify(scope) });
        }
      },
      '029-user-profile': async (db) => {
        await db.schema.alterTable('realms', (table) => table.text('user_profile', 'longtext').nullable());
        for (const { id, name } of await db('realms').select('id', 'name')) {
          await db('realms')
            .where({ id })
            .update({ user_profile: JSON.stringify(defaultProfile(name === 'master', true)) });
          const state = await authentication(db, id);
          for (const [alias, title, priority] of profileActions)
            if (!state.actions.some((a) => a.alias === alias))
              state.actions.push(newAction(alias, title, priority));
          await db('realm_authentication')
            .where({ realm: id })
            .update({ data: JSON.stringify(state) });
        }
      },
      '030-client-registration': async (db) => {
        await db.schema.createTable('client_initial_access', (t) => {
          t.string('id', 64).primary();
          t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
          t.string('token_hash', 64).notNullable().unique();
          t.integer('created_at').notNullable();
          t.integer('expiration').notNullable();
          t.integer('allowed_count').notNullable();
          t.integer('remaining_count').notNullable();
          t.index(['realm']);
        });
        await db.schema.createTable('client_registration_access', (t) => {
          t.string('client_id', 64).primary().references('id').inTable('entities').onDelete('CASCADE');
          t.string('token_hash', 64).notNullable().unique();
        });
      },
      '031-registration-policies': async (db) => {
        await db.schema.createTable('registration_policies', (t) => {
          t.string('realm', 64).primary().references('id').inTable('realms').onDelete('CASCADE');
          t.text('data', 'longtext').notNullable();
        });
        for (const { id } of await db('realms').select('id')) await seedRegistrationPolicies(db, id);
      },
      '032-client-secret-rotation': async (db) => {
        await db.schema.createTable('rotated_client_secrets', (t) => {
          t.string('client_id', 64).primary().references('id').inTable('entities').onDelete('CASCADE');
          t.text('credential').notNullable();
          t.bigInteger('expires').notNullable();
        });
      },
      '033-workflows': async (db) => {
        await db.schema.createTable('workflows', (t) => {
          t.string('id', 64).primary();
          t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
          t.string('name_key', 64).notNullable();
          t.boolean('enabled').notNullable();
          t.unique(['realm', 'name_key']);
          t.text('data', 'longtext').notNullable();
          t.bigInteger('next_run').nullable().index();
        });
        await db.schema.createTable('workflow_jobs', (t) => {
          t.string('workflow_id', 64).notNullable().references('id').inTable('workflows').onDelete('CASCADE');
          t.string('resource_id', 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
          t.primary(['workflow_id', 'resource_id']);
          t.index('resource_id');
          t.string('step_id', 64).notNullable();
          t.bigInteger('due').notNullable().index();
          t.integer('attempts').notNullable().defaultTo(0);
        });
      },
      '034-broker-subjects': async (db) => {
        await db.schema.alterTable('federated_identities', (t) => {
          t.string('source_key', 64).nullable();
          t.unique(['provider_id', 'source_key']);
        });
        await db('federated_identities').update({ source_key: db.ref('subject_key') });
      },
      '035-first-broker-login': async (db) => {
        for (const { realm } of await db('realm_authentication').select('realm')) {
          const state = await authentication(db, realm);
          addBrokerFlow(state);
          await db('realm_authentication')
            .where({ realm })
            .update({ data: JSON.stringify(state) });
        }
      },
      '036-session-notes': async (db) => {
        await db.schema.alterTable('sessions', (t) => {
          t.text('notes', 'longtext').nullable();
        });
      },
      '037-recovery-codes': async (db) => {
        await db.schema.alterTable('credentials', (t) => {
          t.integer('recovery_remaining').nullable();
        });
        for (const { realm } of await db('realm_authentication').select('realm')) {
          const state = await authentication(db, realm);
          if (!state.actions.some((a) => a.alias === recoveryDefault[0]))
            state.actions.push(newAction(...recoveryDefault));
          const browser = state.flows.find((f) => f.builtIn && f.alias === 'browser');
          const group =
            browser && steps(browser).find(({ step }) => step.providerId === 'auth-otp-form')?.parent;
          if (group && !group.steps.some((s) => s.providerId === recoveryProvider))
            group.steps.push(execution(recoveryProvider, 'DISABLED', 50));
          await db('realm_authentication')
            .where({ realm })
            .update({ data: JSON.stringify(state) });
        }
      },
      '038-otp-policy': async (db) => {
        await db.schema.alterTable('credentials', (t) => {
          t.text('otp_data').nullable();
        });
        await db.schema.createTable('otp_uses', (t) => {
          t.string('credential_id', 64)
            .notNullable()
            .references('id')
            .inTable('credentials')
            .onDelete('CASCADE');
          t.string('fingerprint', 64).notNullable();
          t.integer('expires').notNullable().index();
          t.primary(['credential_id', 'fingerprint']);
        });
        let after = '';
        for (;;) {
          const rows = await db('credentials')
            .where({ type: 'otp' })
            .where('id', '>', after)
            .orderBy('id')
            .limit(250)
            .select('id', 'secret');
          if (!rows.length) break;
          for (const row of rows) {
            await db('credentials')
              .where({ id: row.id })
              .update({ otp_data: JSON.stringify(otpData(row.secret)) });
            after = row.id;
          }
        }
      },
      '039-session-authentication': async (db) => {
        await db.schema.alterTable('sessions', (t) => {
          // Old sessions carry a grant timestamp, which may follow an earlier SSO sign-in.
          t.integer('auth_time').nullable();
        });
      },
      '040-password-identity': async (db) => {
        await db.schema.alterTable('credentials', (t) => {
          t.string('password_id', 64).nullable();
        });
      },
      '041-session-groups': async (db) => {
        await db.schema.alterTable('sessions', (t) => {
          t.string('sign_in', 64).nullable().index();
        });
        // Only shared browser grants need a common ID. Other sessions use their existing ID.
        const groups = await db('sessions')
          .whereNotNull('sso')
          .whereNull('offline_scope_id')
          .groupBy('realm', 'user_id', 'sso')
          .havingRaw('count(*) > 1')
          .select('realm', 'user_id', 'sso');
        for (const group of groups) {
          const members = db('sessions').where(group).whereNull('offline_scope_id');
          const first = await members.clone().orderBy(['started', 'id']).first('id');
          if (first) await members.update({ sign_in: first.id });
        }
      },
      '042-device-authentication': async (db) => {
        await db.schema.alterTable('devices', (t) => {
          t.text('used_credentials').nullable();
        });
      },
      '043-client-session-timeouts': async (db) => {
        await db.schema.alterTable('sessions', (t) => {
          t.integer('client_started').notNullable().defaultTo(0);
          t.integer('client_expires').notNullable().defaultTo(0);
        });
        // Older rows recorded only the shared start. Keep their original upper bound.
        await db('sessions').update({ client_started: db.ref('started'), client_expires: db.ref('expires') });
        for (const { name } of await db('realms').select('name')) {
          const realm = await realmByName(db, name);
          if (!realm) continue;
          const active = db('sessions').where({ realm: realm.id }).select('client_id');
          for (const row of await db('entities')
            .where({ realm: realm.id, kind: 'client' })
            .whereIn('id', active)
            .select('data')) {
            const client = JSON.parse(row.data);
            if (timeoutKeys.some((key) => client.attributes?.[key]))
              await adjustClientSessions(db, realm, client);
          }
        }
      },
      '044-remember-me': async (db) => {
        await db.schema.alterTable('sessions', (t) => {
          t.boolean('remember_me').notNullable().defaultTo(false);
        });
      },
      '045-broker-logout': async (db) => {
        await db.schema.alterTable('sessions', (t) => {
          t.string('broker_sid', 64).nullable();
          t.string('broker_sub', 64).nullable();
          t.index(['realm', 'broker_sid'], 'sessions_broker_sid');
          t.index(['realm', 'broker_sub'], 'sessions_broker_sub');
        });
      },
      '046-upstream-logout': async (db) => {
        await db.schema.alterTable('sessions', (t) => t.text('broker_logout', 'longtext').nullable());
      },
      '047-pairwise-subjects': async (db) => {
        for (const table of ['sessions', 'exchanges'])
          await db.schema.alterTable(table, (t) => t.string('pairwise_sub', 36).nullable());
      },
      '048-uma-permissions': async (db) => {
        await db.schema.createTable('uma_permissions', (t) => {
          t.string('id', 64).primary();
          t.string('client_id', 64)
            .notNullable()
            .references('client_id')
            .inTable('resource_servers')
            .onDelete('CASCADE');
          for (const col of ['owner_id', 'requester_id'])
            t.string(col, 64).notNullable().references('id').inTable('entities').onDelete('CASCADE').index();
          t.string('resource_id', 64).notNullable();
          t.string('scope_id', 64).notNullable();
          t.boolean('granted').notNullable();
          t.bigInteger('created_at').notNullable();
          t.unique(['client_id', 'resource_id', 'scope_id', 'requester_id'], {
            indexName: 'uma_permission_unique',
          });
        });
      },
      '049-uma-refresh': async (db) => {
        await db.schema.createTable('uma_refresh', (t) => {
          t.string('session_id', 64).notNullable().references('id').inTable('sessions').onDelete('CASCADE');
          t.string('reuse_id', 64).notNullable();
          t.primary(['session_id', 'reuse_id']);
          t.string('refresh', 64).notNullable();
          t.string('previous_refresh', 64).notNullable();
          t.integer('refresh_uses').notNullable();
          t.integer('expires').notNullable().index();
        });
      },
      '050-requested-claims': async (db) => {
        await db.schema.alterTable('sessions', (t) => {
          t.text('requested_claims', 'longtext').nullable();
        });
      },
      '051-completed-executions': async (db) => {
        for (const table of ['sessions', 'devices'])
          await db.schema.alterTable(table, (t) => {
            t.text('completed_executions', 'longtext').nullable();
          });
      },
      '052-saml-scopes': async (db) => {
        // Preserve existing application assignments and any administrator-defined scope with the same name.
        for (const { name } of await db('realms').select('name')) {
          const realm = await realmByName(db, name);
          if (realm) await seedSamlScope(new Directory(db, realm), true);
        }
      },
      '053-saml-logout': async (db) => {
        await db.schema.alterTable('saml_sessions', (t) => {
          t.text('logout_binding', 'longtext').nullable();
        });
      },
      '054-saml-artifact-sources': async (db) => {
        await db.schema.createTable('saml_sources', (t) => {
          t.string('client_id', 64).primary().references('id').inTable('entities').onDelete('CASCADE');
          t.string('realm', 64).notNullable();
          t.string('source', 40).notNullable();
          t.unique(['realm', 'source']);
        });
        for (const row of await db('entities').where({ kind: 'client' }).select('id', 'realm', 'data')) {
          const client = JSON.parse(row.data);
          if (client.protocol !== 'saml') continue;
          const source = samlSource(client.clientId);
          client.attributes['saml.artifact.binding.identifier'] = source.toString('base64');
          await db('entities')
            .where({ id: row.id })
            .update({ data: JSON.stringify(client) });
          await db('saml_sources').insert({
            client_id: row.id,
            realm: row.realm,
            source: source.toString('hex'),
          });
        }
      },
      '055-provider-redirector': async (db) => {
        for (const { realm } of await db('realm_authentication').select('realm')) {
          const state = await authentication(db, realm);
          const browser = state.flows.find((f) => f.builtIn && f.alias === 'browser');
          if (!browser || browser.steps.some((s) => s.providerId === 'identity-provider-redirector'))
            continue;
          browser.steps.push(execution('identity-provider-redirector', 'ALTERNATIVE', 25));
          browser.steps.sort((a, b) => a.priority - b.priority);
          await db('realm_authentication')
            .where({ realm })
            .update({ data: JSON.stringify(state) });
        }
      },
      '056-authentication-levels': async (db) => {
        await db.schema.alterTable('sessions', (t) => {
          t.text('assurance', 'longtext').nullable();
          t.text('verified_levels', 'longtext').nullable();
        });
        await db.schema.alterTable('devices', (t) => {
          t.text('assurance', 'longtext').nullable();
        });
      },
      '057-ciba': async (db) => {
        await db.schema.alterTable('devices', (t) => {
          t.text('ciba', 'longtext').nullable();
        });
      },
      '058-ldap-federation': async (db) => {
        await db.schema.createTable('ldap_providers', (t) => {
          t.string('id', 64).primary();
          t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE').index();
          t.string('name').notNullable();
          t.text('data', 'longtext').notNullable();
          t.bigInteger('last_sync').nullable();
          t.bigInteger('next_full').nullable();
          t.bigInteger('next_changed').nullable();
          t.bigInteger('next_due').nullable().index();
          t.unique(['realm', 'name']);
        });
        await db.schema.createTable('ldap_links', (t) => {
          t.string('user_id', 64).primary().references('id').inTable('entities').onDelete('CASCADE');
          t.string('provider', 64)
            .notNullable()
            .references('id')
            .inTable('ldap_providers')
            .onDelete('CASCADE');
          t.string('external_id', 64).notNullable();
          t.unique(['provider', 'external_id']);
        });
      },
      '059-federated-clients': async (db) => {
        await db.schema.createTable('federated_clients', (t) => {
          t.string('client_id', 64).primary().references('id').inTable('entities').onDelete('CASCADE');
          t.string('realm', 64).notNullable();
          t.string('mapping', 64).notNullable();
          t.unique(['realm', 'mapping']);
        });
      },
      '060-terms-and-conditions': async (db) => {
        for (const { realm } of await db('realm_authentication').select('realm')) {
          const state = await authentication(db, realm);
          if (!state.actions.some((a) => a.alias === termsDefault[0]))
            state.actions.push(newAction(...termsDefault));
          const signup = state.flows.find((f) => f.builtIn && f.alias === 'registration');
          const form = signup?.steps.find((s) => s.providerId === 'registration-page-form')?.flow;
          if (form?.builtIn && !form.steps.some((s) => s.providerId === registrationTerms))
            form.steps.push(execution(registrationTerms, 'DISABLED', 70));
          await db('realm_authentication')
            .where({ realm })
            .update({ data: JSON.stringify(state) });
        }
      },
      '061-update-user-locale': async (db) => {
        for (const { realm } of await db('realm_authentication').select('realm')) {
          const state = await authentication(db, realm);
          if (state.actions.some((a) => a.alias === localeDefault[0])) continue;
          state.actions.push(newAction(...localeDefault));
          await db('realm_authentication')
            .where({ realm })
            .update({ data: JSON.stringify(state) });
        }
      },
      '062-delete-account': async (db) => {
        for (const { realm } of await db('realm_authentication').select('realm')) {
          const state = await authentication(db, realm);
          if (state.actions.some((a) => a.alias === deleteAccountDefault[0])) continue;
          state.actions.push(newAction(...deleteAccountDefault));
          await db('realm_authentication')
            .where({ realm })
            .update({ data: JSON.stringify(state) });
        }
        if (!(await db.schema.hasColumn('tickets', 'user_id')))
          await db.schema.alterTable('tickets', (t) => {
            t.string('user_id', 64).nullable().references('id').inTable('entities').onDelete('CASCADE');
            t.index('user_id', 'ticket_user');
          });
        await associateTickets(db);
      },
      '063-reset-credentials': async (db) => {
        for (const { id: realm, settings } of await db('realms').select('id', 'settings')) {
          const current = JSON.parse(settings);
          if (current.resetCredentialsFlow) continue;
          const state = await authentication(db, realm);
          const aliases = new Set(allFlows(state.flows).map((f) => f.alias));
          const builtin = resetFlow();
          if (!state.flows.some((f) => f.builtIn && f.alias === builtin.alias)) {
            for (const f of allFlows([builtin])) while (aliases.has(f.alias)) f.alias += ' built-in';
            state.flows.push(builtin);
          }
          // Keep the existing OTP challenge until the administrator opts into replacement.
          const legacy = resetFlow();
          legacy.alias = 'Previous password recovery';
          while (aliases.has(legacy.alias)) legacy.alias += ' (copy)';
          legacy.description = 'Verify existing authenticators after updating the password.';
          legacy.builtIn = false;
          legacy.steps.pop();
          const mail = legacy.steps[1]!;
          mail.configId = mail.id;
          let alias = 'Previous recovery email';
          while (state.configs.some((c) => c.alias === alias)) alias += ' (copy)';
          state.configs.push({
            id: mail.id,
            alias,
            config: { 'force-login': 'false', emailResendCooldownSeconds: '60' },
          });
          state.flows.push(legacy);
          await db('realm_authentication')
            .where({ realm })
            .update({ data: JSON.stringify(state) });
          await db('realms')
            .where({ id: realm })
            .update({ settings: JSON.stringify({ ...current, resetCredentialsFlow: legacy.alias }) });
        }
      },
      '064-client-authentication': (db) =>
        addBoundFlow(db, 'clientAuthenticationFlow', () => clientAuthFlow(federated)),
      '065-docker-authentication': (db) => addBoundFlow(db, 'dockerAuthenticationFlow', dockerFlow),
      '066-device-activity': async (db) => {
        if (!(await db.schema.hasColumn('sessions', 'device_info')))
          await db.schema.alterTable('sessions', (t) => t.text('device_info').nullable());
        const builtins = [
          'account',
          'account-console',
          'admin-cli',
          'security-admin-console',
          'broker',
          'realm-management',
        ];
        for (const row of await db('entities')
          .where({ kind: 'client' })
          .whereIn('name', builtins)
          .select('id', 'name', 'data')) {
          const app = JSON.parse(row.data);
          if (app.name === undefined && builtins.includes(row.name)) {
            app.name = '${client_' + row.name + '}';
            await db('entities')
              .where({ id: row.id })
              .update({ data: JSON.stringify(app) });
          }
        }
      },
      '067-admin-api-audience': async (db) => {
        for (const { name } of await db('realms').select('name')) {
          const realm = await realmByName(db, name);
          if (realm) await seedAdminClients(new Directory(db, realm));
        }
      },
      '068-application-scopes': async (db) => {
        for (const { name } of await db('realms').select('name')) {
          const realm = await realmByName(db, name);
          if (realm) await seedApplicationScopes(new Directory(db, realm));
        }
      },
      '069-transient-service-grants': async (db) => {
        await db.schema.alterTable('sessions', (t) =>
          t.boolean('transient_grant').notNullable().defaultTo(false),
        );
      },
      '070-parameterized-scopes': async (db) => {
        await db.schema.alterTable('sessions', (t) => t.text('scope_bindings', 'longtext').nullable());
        await db.schema.alterTable('consent_scopes', (t) => t.text('parameters', 'longtext').nullable());
      },
      '071-verifiable-credentials': async (db) => {
        await db.schema.createTable('vc_grants', (t) => {
          t.string('id', 64).primary();
          for (const col of ['user_id', 'scope_id'])
            t.string(col, 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
          t.unique(['user_id', 'scope_id']);
          t.index('scope_id');
          t.string('revision', 255).notNullable();
          t.bigInteger('created').notNullable();
          t.bigInteger('updated').notNullable();
          t.text('attributes', 'longtext').notNullable();
        });
        await db.schema.createTable('vc_issued', (t) => {
          t.string('id', 64).primary();
          t.string('grant_id', 64).notNullable().references('id').inTable('vc_grants').onDelete('CASCADE');
          t.index('grant_id');
          t.string('client_id', 64).references('id').inTable('entities').onDelete('SET NULL');
          t.string('revision', 255).notNullable();
          t.bigInteger('issued').notNullable();
          t.bigInteger('expires').nullable();
        });
      },
    };
    await db.migrate.latest({
      migrationSource: {
        async getMigrations() {
          return Object.keys(migrations);
        },
        getMigrationName(name: string) {
          return name;
        },
        async getMigration(name: string) {
          return {
            up: migrations[name]!,
            down: async () => {
              throw Error('Restore the previous database backup to roll back');
            },
          };
        },
      },
    });
    return db;
  } catch (error) {
    await db.destroy();
    throw error;
  }
}

async function schema(db: Knex) {
  await db.schema.createTable('realms', (t) => {
    t.string('id', 64).primary();
    t.string('name').notNullable().unique();
    t.text('settings', 'longtext').notNullable();
    t.text('signing', 'longtext').notNullable();
  });
  await db.schema.createTable('entities', (t) => {
    t.string('id', 64).primary();
    t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
    t.string('kind', 24).notNullable();
    t.string('container', 64).notNullable();
    t.string('name').notNullable();
    t.text('data', 'longtext').notNullable();
    t.text('credential').nullable();
    t.string('email').nullable();
    t.unique(['realm', 'email']);
    t.unique(['realm', 'kind', 'container', 'name']);
  });
  await db.schema.createTable('links', (t) => {
    for (const col of ['source', 'target'])
      t.string(col, 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
    t.primary(['source', 'target']);
    t.index('target');
  });
  await db.schema.createTable('sessions', (t) => {
    t.string('id', 64).primary();
    t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
    for (const key of ['user_id', 'client_id'])
      t.string(key, 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
    t.integer('started').notNullable();
    t.integer('expires').notNullable().index();
    t.string('scope', 2048).notNullable();
    t.string('refresh', 64).nullable().unique();
    t.string('sso', 64).nullable().index();
  });
  await db.schema.createTable('tickets', (t) => {
    t.string('hash', 64).primary();
    t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
    t.string('kind', 24).notNullable();
    t.integer('expires').notNullable().index();
    t.text('payload', 'longtext').notNullable();
  });
  await db.schema.createTable('revoked', (t) => {
    t.string('id', 64).primary();
    t.integer('expires').notNullable().index();
  });
}

async function exchanges(db: Knex) {
  await db.schema.createTable('exchanges', (t) => {
    t.string('session_id', 64).notNullable().references('id').inTable('sessions').onDelete('CASCADE');
    t.string('client_id', 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
    t.primary(['session_id', 'client_id']);
  });
}

async function seedScopes(db: Knex) {
  for (const { id } of await db('realms').select('id')) {
    for (const name of builtIns) {
      const model = scopeModel(builtinScope(name));
      await db('entities').insert({
        id: model.id,
        realm: id,
        kind: 'scope',
        container: id,
        name,
        data: JSON.stringify(model),
      });
    }
  }
}

async function seedDefaults(db: Knex) {
  for (const { name } of await db('realms').select('name')) {
    const realm = await realmByName(db, name);
    if (realm) await defaults(new Directory(db, realm));
  }
}

async function loginFailures(db: Knex) {
  await db.schema.createTable('login_failures', (t) => {
    t.string('user_id', 64).primary().references('id').inTable('entities').onDelete('CASCADE');
    t.integer('count').notNullable();
    t.string('ip', 64).notNullable();
    t.integer('last_failure').notNullable();
    t.integer('until_time').notNullable();
  });
}

async function credentialRecords(db: Knex) {
  await db.schema.createTable('credentials', (t) => {
    t.string('id', 64).primary();
    t.string('user_id', 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
    t.string('type', 64).notNullable();
    t.string('label').nullable();
    t.text('secret').notNullable();
    t.bigInteger('created').notNullable();
    t.integer('position').notNullable();
    t.index(['user_id', 'type']);
  });
  const users = await db('entities').where({ kind: 'user' }).whereNotNull('credential');
  for (const row of users) {
    await storePassword(db, row.id, row.credential, JSON.parse(row.data).createdTimestamp);
    await db('entities').where({ id: row.id }).update({ credential: null });
  }
}
async function realmAssignments(db: Knex) {
  await db.schema.createTable('realm_assignments', (t) => {
    t.string('target', 64).primary().references('id').inTable('entities').onDelete('CASCADE');
    t.string('assignment', 32).notNullable();
  });
  for (const row of await db('entities').where({ kind: 'scope' }).whereIn('name', builtIns).select('id')) {
    await db('realm_assignments').insert({ target: row.id, assignment: 'default' });
  }
}

async function refreshPolicy(db: Knex) {
  await db.schema.alterTable('sessions', (t) => {
    t.string('previous_refresh', 64).nullable();
    t.integer('refresh_uses').notNullable().defaultTo(0);
  });
}

async function devices(db: Knex) {
  await db.schema.createTable('devices', (t) => {
    t.string('id', 64).primary();
    t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
    t.string('user_code', 64).notNullable();
    t.unique(['realm', 'user_code']);
    t.string('client_id', 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
    t.string('user_id', 64).nullable().references('id').inTable('entities').onDelete('CASCADE');
    t.string('state', 24).notNullable();
    t.integer('expires').notNullable().index();
    t.integer('poll_seconds').notNullable();
    t.integer('available').notNullable();
    t.string('scope', 2048).notNullable();
    t.text('nonce').nullable();
  });
}

async function organizations(db: Knex) {
  if (!(await db.schema.hasTable('organizations')))
    await db.schema.createTable('organizations', (t) => {
      t.string('id', 64).primary();
      t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
      t.string('name').notNullable();
      t.string('alias').notNullable();
      t.text('data', 'longtext').notNullable();
      t.unique(['realm', 'name']);
      t.unique(['realm', 'alias']);
    });
  if (!(await db.schema.hasTable('organization_domains')))
    await db.schema.createTable('organization_domains', (t) => {
      t.string('organization_id', 64)
        .notNullable()
        .references('id')
        .inTable('organizations')
        .onDelete('CASCADE');
      t.string('realm', 64).notNullable();
      t.string('domain').notNullable();
      t.primary(['realm', 'domain']);
    });
  if (!(await db.schema.hasTable('organization_members')))
    await db.schema.createTable('organization_members', (t) => {
      t.string('organization_id', 64)
        .notNullable()
        .references('id')
        .inTable('organizations')
        .onDelete('CASCADE');
      t.string('user_id', 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
      t.string('membership_type', 16).notNullable();
      t.primary(['organization_id', 'user_id']);
      t.index('user_id');
    });
  if (!(await db.schema.hasTable('organization_group_members')))
    await db.schema.createTable('organization_group_members', (t) => {
      t.string('organization_id', 64).notNullable();
      t.string('user_id', 64).notNullable();
      t.foreign(['organization_id', 'user_id'])
        .references(['organization_id', 'user_id'])
        .inTable('organization_members')
        .onDelete('CASCADE');
      t.string('group_id', 64).notNullable().references('id').inTable('entities').onDelete('CASCADE');
      t.primary(['group_id', 'user_id']);
      t.index(['organization_id', 'user_id']);
    });
  for (const { name } of await db('realms').select('name')) {
    const realm = await realmByName(db, name);
    if (!realm) continue;
    const dir = new Directory(db, realm);
    const scope = await dir.byName('scope', 'organization');
    if (!scope) await seedOrganizationScope(dir);
    else if (
      !scope.protocolMappers.some((m) => m.protocolMapper === 'oidc-organization-membership-mapper') ||
      !(await db('realm_assignments').where({ target: scope.id, assignment: 'optional' }).first())
    )
      continue;
    for (const client of await dir.list('client')) {
      client.optionalClientScopes ??= [];
      if (
        client.optionalClientScopes.includes('organization') ||
        client.defaultClientScopes?.includes('organization')
      )
        continue;
      client.optionalClientScopes.push('organization');
      await dir.update('client', client, client.clientId);
    }
  }
}

async function localizations(db: Knex) {
  await db.schema.createTable('realm_messages', (t) => {
    t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
    t.string('locale', 64).notNullable();
    if (db.client.config.client === 'mysql')
      t.specificType('message_key', 'varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin').notNullable();
    else t.string('message_key').notNullable();
    t.text('value', 'longtext').notNullable();
    t.primary(['realm', 'locale', 'message_key']);
  });
}

async function eventLog(db: Knex) {
  await db.schema.createTable('event_log', (t) => {
    t.bigIncrements('sequence');
    t.string('realm', 64).notNullable().references('id').inTable('realms').onDelete('CASCADE');
    t.boolean('admin').notNullable();
    t.bigInteger('occurred').notNullable();
    t.string('event_type', 96).notNullable();
    t.string('actor_realm', 64);
    t.string('client_id');
    t.string('user_id', 64);
    t.string('ip', 64);
    t.string('resource_type', 96);
    t.text('resource_path');
    t.text('data', 'longtext').notNullable();
    t.index(['realm', 'admin', 'occurred']);
    t.index(['realm', 'admin', 'user_id', 'occurred']);
  });
}

async function webAuthnKeys(db: Knex) {
  await db.schema.createTable('webauthn_keys', (t) => {
    t.string('credential_id', 64).primary().references('id').inTable('credentials').onDelete('CASCADE');
    t.string('lookup', 64).notNullable().unique();
    t.string('rp_id').notNullable();
    t.text('external_id').notNullable();
    t.text('public_key').notNullable();
    t.string('aaguid', 36).notNullable();
    t.bigInteger('counter').notNullable();
    t.text('transports').notNullable();
    t.boolean('backed_up').notNullable();
    t.string('device_type', 24).notNullable();
  });
}

async function authenticationSettings(db: Knex, federated: boolean) {
  await db.schema.createTable('realm_authentication', (t) => {
    t.string('realm', 64).primary().references('id').inTable('realms').onDelete('CASCADE');
    t.text('data', 'longtext').notNullable();
  });
  for (const { id } of await db('realms').select('id')) await seedAuthentication(db, id, federated);
}
