import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { decodeJwt } from 'jose';
import { fixture, post, tenant } from './fixture.mjs';
import { cookie, submit } from './forms.mjs';
import { configureNotes, noteMapper, noteMappers } from './broker-notes-contract.mjs';
import { reviewSetup } from './broker-review-contract.mjs';
import { noteClaims, noteValue } from '../dist/sessions/session-notes.js';
import { brokerNotes } from '../dist/broker/broker-notes.js';

test('note mappers require an individual string match and preserve the actual matched value', () => {
  const p = { providerId: 'keycloak-oidc', alias: 'clinic', config: { syncMode: 'IMPORT' } };
  const rule = (key, value) => ({ key, value });
  const mapper = {
    identityProviderMapper: 'oidc-user-session-note-idp-mapper',
    config: {
      'are.claim.values.regex': 'true',
      claims: JSON.stringify([
        rule('org.department', 'Study .+'),
        rule('number', '[0-9]+'),
        rule('names', '.*'),
        rule('user', 'u'),
        rule('user', 'user'),
        rule('other', 'art'),
      ]),
    },
  };
  const fixed = (attribute) => ({
    identityProviderMapper: 'hardcoded-user-session-attribute-idp-mapper',
    config: { attribute, 'attribute.value': 'main' },
  });
  const data = { number: 10, names: ['A'], user: 'user', other: 'cart', org: { department: 'Not in token' } };
  const tokens = { id: {}, access: { org: { department: 'Study group' } } };
  const maps = [mapper, fixed('branch'), fixed('FEDERATED_ID_TOKEN'), fixed('AUTH_TIME')];
  const expected = { identity_provider: 'clinic', identity_provider_identity: 'visitor', branch: 'main' };
  assert.deepEqual(
    { ...brokerNotes(p, maps, data, tokens, 'visitor', 'new') },
    { ...expected, 'org.department': 'Study group', user: 'user' },
  );
  assert.deepEqual({ ...brokerNotes(p, maps, data, tokens, 'visitor', 'returning') }, expected);
  assert.deepEqual(
    { ...brokerNotes({ ...p, providerId: 'saml' }, maps, data, undefined, 'visitor', 'new') },
    expected,
  );
});

test('note claim outputs support nested paths, escaped names, typed values and independent destinations', () => {
  const rules = [
    noteMapper('enabled', 'office.active', { 'jsonType.label': 'boolean' }),
    noteMapper('room', 'office.room\\.number', {
      'jsonType.label': 'int',
      'introspection.token.claim': 'false',
    }),
    noteMapper('info', 'location', { 'jsonType.label': 'JSON', 'access.token.claim': 'false' }),
    noteMapper('room', 'iss'),
    noteMapper('room', 'access_token', { 'access.tokenResponse.claim': 'true' }),
    noteMapper('room', 'realm_access.roles'),
  ];
  const notes = { enabled: 'true', room: '42', info: '{"country":"NL"}' };
  const access = noteClaims(rules, notes, 'access', { iss: 'example', office: { city: 'Delft' } });
  assert.deepEqual(access, { iss: 'example', office: { city: 'Delft', active: true, 'room.number': 42 } });
  const introspection = noteClaims(rules, notes, 'introspection', {
    iss: 'example',
    office: { city: 'Delft' },
  });
  assert.deepEqual(introspection, {
    iss: 'example',
    office: { city: 'Delft', active: true },
    location: { country: 'NL' },
  });
  assert.equal(access.office['room.number'], 42);
  assert.deepEqual(noteClaims(rules, notes, 'response'), {});
  assert.throws(() => noteClaims(rules, { room: '4.3' }, 'access'), { status: 400 });
  assert.throws(() => noteClaims(rules, { info: 'incomplete' }, 'id'), { status: 400 });
  const fallback = noteMapper('room', 'number');
  delete fallback.config['userinfo.token.claim'];
  delete fallback.config['introspection.token.claim'];
  for (const target of ['userinfo', 'introspection'])
    assert.deepEqual(noteClaims([fallback], notes, target), { number: '42' });
});

test('reserved note names are filtered at issuance and rejected during mapper creation and update', async (t) => {
  const { admin } = await fixture(t);
  await tenant(admin);
  const client = await admin.clients.create({ clientId: 'portal' });
  const normal = noteMapper('location', 'branch');
  await admin.clients.addProtocolMapper(client, normal);
  const [current] = await admin.clients.listProtocolMappers(client);
  const rejected = (e) => e.response?.status === 400;
  for (const name of [
    'keycloak.userModel',
    'federated_id_token:school',
    'FEDERATED_REFRESH_TOKEN',
    'FEDERATED_TOKEN_EXPIRATION',
    'FEDERATED_ACCESS_TOKEN:local',
  ]) {
    const mapper = noteMapper(name, 'internal');
    assert.equal(noteValue({ [name]: 'internal' }, name), undefined);
    assert.deepEqual(noteClaims([mapper], { [name]: 'internal' }, 'access'), {});
    await assert.rejects(admin.clients.addProtocolMapper(client, mapper), rejected);
    await assert.rejects(
      admin.clients.updateProtocolMapper(
        { ...client, mapperId: current.id },
        { ...current, config: mapper.config },
      ),
      rejected,
    );
  }
  assert.equal((await admin.clients.listProtocolMappers(client))[0].config['user.session.note'], 'location');
  await assert.rejects(
    admin.clients.create({
      clientId: 'campus',
      protocol: 'saml',
      protocolMappers: [
        {
          name: 'Internal',
          protocol: 'saml',
          protocolMapper: 'saml-user-session-note-mapper',
          config: { note: 'FEDERATED_ID_TOKEN', 'attribute.name': 'internal' },
        },
      ],
    }),
    rejected,
  );
});

test('broker notes survive profile review and offline renewal after restart, scoped to one login', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'notes-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'realm.db') };
  const first = await fixture(null, { storage });
  const redirect_uri = 'https://campus.example.org/finish',
    client_id = 'portal',
    client_secret = randomUUID();
  let grant, realm, issuer, userId;
  const token = async (fields) => {
    const response = await post(issuer + '/protocol/openid-connect/token', {
      client_id,
      client_secret,
      ...fields,
    });
    const json = await response.json();
    assert.equal(response.status, 200, json.error_description);
    return json;
  };
  try {
    const { admin } = first;
    const setup = await reviewSetup(admin, redirect_uri);
    ({ realm, issuer } = setup);
    await setup.mode('on');
    const [app] = await admin.clients.find({ clientId: client_id });
    await admin.clients.update(
      { id: app.id },
      { secret: client_secret, directAccessGrantsEnabled: true, protocolMappers: noteMappers },
    );
    await configureNotes(admin, setup.alias);
    const start = new URL(setup.start);
    start.searchParams.set('scope', 'openid profile email offline_access');
    const login = await fetch(start, { redirect: 'manual' });
    const upstream = await fetch(login.headers.get('location'));
    const callback = await submit(upstream, { username: 'river', password: setup.people.river.password });
    const review = await fetch(callback.headers.get('location'), {
      redirect: 'manual',
      headers: { cookie: cookie(login) },
    });
    assert.match(await review.clone().text(), /kc-idp-review-profile-form/);
    const approved = await submit(review, {
      username: 'river',
      email: 'river@example.org',
      firstName: 'Edited',
      lastName: 'Lane',
    });
    assert.equal(approved.status, 302);
    const code = new URL(approved.headers.get('location')).searchParams.get('code');
    grant = await token({ grant_type: 'authorization_code', redirect_uri, code });
    userId = decodeJwt(grant.access_token).sub;
    assert.equal(decodeJwt(grant.refresh_token).typ, 'Offline');
    assert.deepEqual(decodeJwt(grant.access_token).origin, {
      name: 'school',
      employee: 'river',
      given: 'River',
      code: 42,
    });
    assert.equal(decodeJwt(grant.access_token).given_name, 'Edited');
    const record = await admin.users.findOne({ id: userId });
    assert.equal(record.attributes?.['campus.code'], undefined);
    assert.equal((await admin.clients.listOfflineSessions({ id: app.id }))[0].notes, undefined);
  } finally {
    await first.server.close();
  }
  const db = new Database(storage.filename, { readonly: true });
  try {
    const data = JSON.parse(
      db.prepare('select notes from sessions where id=?').get(grant.session_state).notes,
    );
    assert.deepEqual(data, {
      identity_provider: 'school',
      identity_provider_identity: 'river',
      'campus.code': '42',
      preferred_username: 'river',
      given_name: 'River',
    });
  } finally {
    db.close();
  }
  const { admin } = await fixture(t, {
    storage,
    bootstrapAdmin: first.bootstrapAdmin,
    port: Number(new URL(first.baseUrl).port),
  });
  admin.setConfig({ realmName: realm });
  const renewed = await token({ grant_type: 'refresh_token', refresh_token: grant.refresh_token });
  assert.deepEqual(decodeJwt(renewed.id_token).origin, decodeJwt(grant.id_token).origin);
  const password = randomUUID();
  await admin.users.resetPassword({
    id: userId,
    credential: { type: 'password', value: password, temporary: false },
  });
  const separate = await token({ grant_type: 'password', username: 'river', password, scope: 'openid' });
  assert.equal(decodeJwt(separate.id_token).origin, undefined);
  assert.equal(separate.campus_response, undefined);
});
