import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeJwt } from 'jose';
import Database from 'better-sqlite3';
import { fixture } from './fixture.mjs';
import { claimsFixture, mapper, requested, requestedMappers } from './requested-claims-contract.mjs';

const custom = (name) =>
  mapper('claims-param-value-idtoken', { 'id.token.claim': 'true', 'claim.name': name }, 'request ' + name);
const fixed = (name, value) =>
  mapper(
    'hardcoded-claim',
    {
      'claim.name': name,
      'claim.value': value,
      'access.tokenResponse.claim': 'true',
      'id.token.claim': 'true',
    },
    'fixed ' + name,
  );
const value = (value) => ({ essential: true, value });

test('Custom request values preserve server claims and typed response fields', async (t) => {
  const { admin } = await fixture(t);
  const protectedNames = [
    'sub',
    'auth_time',
    'nonce',
    'c_hash',
    'amr',
    'email',
    'email_verified',
    'realm_access.roles',
    'roles',
    'groups',
    'app.source',
    'app.object.__proto__.name',
  ];
  const { alice, login, info } = await claimsFixture(admin, 'teams', [
    ...requestedMappers(),
    ...protectedNames.map(custom),
    custom('app.color'),
    fixed('app.source', 'server'),
    fixed('refresh_token', 'ignored'),
    fixed('scope', 'ignored'),
    mapper(
      'hardcoded-claim',
      {
        'claim.name': 'app.policy',
        'jsonType.label': 'JSON',
        'claim.value': '{"mode":"test"}',
        'access.tokenResponse.claim': 'true',
      },
      'policy',
    ),
  ]);
  const inputs = Object.fromEntries(protectedNames.map((name) => [name, value('supplied')]));
  const { tokens } = await login({
    id_token: { ...inputs, 'app.color': value('green'), 'request.label': value(['invalid']) },
    userinfo: { 'app.color': value('blue') },
  });
  const identity = decodeJwt(tokens.id_token);
  assert.equal(identity.sub, alice.id);
  assert.equal(identity.email, 'alice@example.org');
  assert.equal(typeof identity.auth_time, 'number');
  assert.deepEqual(identity.app, { color: 'green', source: 'server' });
  for (const name of [
    'amr',
    'email_verified',
    'realm_access',
    'roles',
    'groups',
    'request',
    'nonce',
    'c_hash',
  ])
    assert.equal(identity[name], undefined);
  assert.deepEqual(tokens.app, { source: 'server', lifetime: 17, policy: { mode: 'test' } });
  assert.equal(decodeJwt(tokens.refresh_token).sub, alice.id);
  assert.equal(tokens.scope, 'openid');
  assert.deepEqual((await info(tokens)).app, { source: 'server' });
});

test('Requested values follow the grant through silent sign-in, front-channel issuance and mapper removal', async (t) => {
  const { admin } = await fixture(t);
  const { login, renew, info, app, alice } = await claimsFixture(admin, 'teams');
  const first = await login(requested);
  const other = await login({ id_token: { 'request.label': value('blue') } }, app, first.cookie);
  const front = await login(requested, app, first.cookie, {
    nonce: 'browser',
    response_type: 'id_token token',
  });
  const id = decodeJwt(front.get('id_token'));
  assert.equal(id.nonce, 'browser');
  assert.deepEqual(id.request, { label: 'red' });
  assert.equal((await info({ access_token: front.get('access_token') })).name, 'A B');
  await admin.users.update({ id: alice.id }, { firstName: 'Alice' });
  const refreshed = await renew(first.tokens, {
    claims: JSON.stringify({ id_token: { 'request.label': value('changed') } }),
  });
  assert.equal(decodeJwt(refreshed.id_token).given_name, 'Alice');
  assert.equal(decodeJwt(refreshed.id_token).request.label, 'red');
  assert.equal((await info(first.tokens)).name, 'Alice B');
  assert.equal(decodeJwt((await renew(other.tokens)).id_token).request.label, 'blue');
  assert.equal((await info(other.tokens)).name, undefined);
  const { id: clientId } = app;
  for (const { id: mapperId } of await admin.clients.listProtocolMappers({ id: clientId }))
    await admin.clients.delProtocolMapper({ id: clientId, mapperId });
  const next = await renew(refreshed);
  assert.equal(next.app, undefined);
  assert.equal(decodeJwt(next.id_token).request, undefined);
  assert.equal(decodeJwt(next.id_token).email, undefined);
  assert.equal((await info(first.tokens)).name, undefined);
});

test('Existing grants migrate and approved requests survive restart', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'claims-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'realm.db') };
  const { admin, server, bootstrapAdmin, baseUrl } = await fixture(null, { storage });
  let api, original, current;
  try {
    api = await claimsFixture(admin, 'teams');
    original = (await api.login()).tokens;
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      "ALTER TABLE sessions DROP COLUMN requested_claims; ALTER TABLE sessions DROP COLUMN completed_executions; ALTER TABLE devices DROP COLUMN completed_executions; DELETE FROM knex_migrations WHERE name IN ('050-requested-claims','051-completed-executions')",
    );
  } finally {
    db.close();
  }
  const options = { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) };
  const migrated = await fixture(null, options);
  try {
    assert.equal(decodeJwt((await api.renew(original)).id_token).given_name, undefined);
    current = (
      await api.login({ ...requested, id_token: { ...requested.id_token, unmapped: value('discard-me') } })
    ).tokens;
  } finally {
    await migrated.server.close();
  }
  const stored = new Database(storage.filename, { readonly: true });
  try {
    const rows = stored
      .prepare('select requested_claims from sessions where requested_claims is not null')
      .all();
    assert.equal(rows.length, 1);
    assert.doesNotMatch(rows[0].requested_claims, /discard-me|unmapped|alice@example/);
  } finally {
    stored.close();
  }
  await fixture(t, options);
  assert.equal(decodeJwt((await api.renew(current)).id_token).request.label, 'red');
  assert.equal((await api.info(current)).preferred_username, 'alice');
});
