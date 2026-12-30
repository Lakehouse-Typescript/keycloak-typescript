import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { decodeJwt } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';
import { audienceMapper } from './exchange.mjs';
import { privateMapper } from './pairwise-contract.mjs';
import { registrationRequest } from './registration-contract.mjs';
import { pairwiseSubject } from '../dist/oidc/pairwise.js';

const first = 'https://one.example.org/finish',
  second = 'https://two.example.org/finish';
const rejected = (e) => e.response?.status === 400;
function app(clientId, config) {
  return {
    clientId,
    publicClient: true,
    directAccessGrantsEnabled: true,
    redirectUris: [first],
    protocolMappers: config ? [privateMapper(config)] : [],
  };
}
function login(baseUrl, alice, client_id, scope = 'openid email') {
  return post(baseUrl + '/realms/teams/protocol/openid-connect/token', {
    grant_type: 'password',
    client_id,
    scope,
    username: 'alice',
    password: alice.password,
  }).then(async (r) => {
    assert.equal(r.status, 200);
    return r.json();
  });
}
test('Java 26.8.4 pairwise subject vector includes host, user ID and mapper salt', () => {
  const mapper = privateMapper({ pairwiseSubAlgorithmSalt: 'fcf7ddbc-1a6e-43a9-8a0d-8c4063771152' });
  const client = { redirectUris: ['https://app.example:5010', 'http://app.example:3000'] };
  const apply = () => pairwiseSubject(client, [mapper], 'cc22a00e-f654-427b-b477-eeee0658869c');
  assert.equal(apply(), '100465ac-3543-3c38-9b72-db9941f7e15f');
  client.redirectUris = ['/finish'];
  client.rootUrl = 'https://app.example';
  assert.equal(apply(), '100465ac-3543-3c38-9b72-db9941f7e15f');
});
async function documents(t) {
  const requests = [];
  const server = createServer((req, res) => {
    requests.push(req.url);
    res.setHeader('content-type', 'application/json');
    switch (req.url) {
      case '/sector':
        return res.end(JSON.stringify([first, second]));
      case '/partial':
        return res.end(JSON.stringify([first]));
      case '/redirect':
        return res.writeHead(302, { location: '/sector' }).end();
      case '/malformed':
        return res.end('{');
      case '/mixed':
        return res.end(JSON.stringify([first, second, null]));
      case '/large':
        return res.end(' '.repeat(262145) + JSON.stringify([first, second]));
      case '/wild':
        return res.end(JSON.stringify(['https://one.example.org/*', second]));
      default:
        return res.writeHead(404).end();
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return { origin: 'http://127.0.0.1:' + server.address().port, requests };
}
test('sector registration validates every redirect, limits outbound requests and rolls back rejected updates', async (t) => {
  const { origin, requests } = await documents(t);
  const { admin, baseUrl } = await fixture(t, { clientSectorOrigins: [origin] });
  const alice = await tenant(admin);
  const spec = (path) => ({
    ...app('multi', { sectorIdentifierUri: origin + path }),
    redirectUris: [first, second],
  });
  for (const path of [
    '/partial',
    '/mixed',
    '/large',
    '/malformed',
    '/missing',
    '/redirect',
    '/sector#fragment',
  ])
    await assert.rejects(admin.clients.create(spec(path)), rejected);
  assert.deepEqual(requests, ['/partial', '/mixed', '/large', '/malformed', '/missing', '/redirect']);
  const ref = await admin.clients.create(spec('/sector'));
  const stored = (await admin.clients.findOne(ref)).protocolMappers[0];
  const subject = decodeJwt((await login(baseUrl, alice, 'multi')).id_token).sub;
  assert.equal(requests.length, 7);
  await assert.rejects(
    admin.clients.update(ref, { redirectUris: [first, 'https://unlisted.example/'] }),
    rejected,
  );
  assert.deepEqual((await admin.clients.findOne(ref)).redirectUris, [first, second]);
  await admin.clients.updateProtocolMapper(
    { ...ref, mapperId: stored.id },
    { ...stored, config: { sectorIdentifierUri: origin + '/wild' } },
  );
  const saved = (await admin.clients.findOne(ref)).protocolMappers[0];
  assert.equal(saved.config.pairwiseSubAlgorithmSalt, stored.config.pairwiseSubAlgorithmSalt);
  assert.equal(decodeJwt((await login(baseUrl, alice, 'multi')).id_token).sub, subject);
  const initial = await admin.realms.createClientsInitialAccess(
    { realm: 'teams' },
    { count: 1, expiration: 300 },
  );
  const url = baseUrl + '/realms/teams/clients-registrations/openid-connect';
  const register = (path) =>
    registrationRequest('POST', url, initial.token, {
      redirect_uris: [first, second],
      subject_type: 'pairwise',
      sector_identifier_uri: origin + path,
    });
  assert.equal((await register('/partial')).data.error, 'invalid_client_metadata');
  const result = await register('/sector');
  assert.equal(result.status, 201);
  assert.equal(result.data.sector_identifier_uri, origin + '/sector');
  assert.equal(result.data.subject_type, 'pairwise');
  assert.ok(!JSON.stringify(result.data).includes('pairwiseSubAlgorithmSalt'));
  const target = await fixture(t, { clientSectorOrigins: [origin] });
  const exported = await admin.realms.export({ realm: 'teams', exportClients: true });
  await target.admin.realms.create(exported);
  target.admin.setConfig({ realmName: 'teams' });
  const [imported] = await target.admin.clients.find({ clientId: 'multi' });
  assert.deepEqual(imported.protocolMappers[0].config, saved.config);
});
test('request object and JWKS origins do not grant sector document access', async (t) => {
  const { origin, requests } = await documents(t);
  const { admin } = await fixture(t, { clientRequestOrigins: [origin], clientJwksOrigins: [origin] });
  await tenant(admin);
  await assert.rejects(
    admin.clients.create(app('one', { sectorIdentifierUri: origin + '/sector' })),
    rejected,
  );
  assert.deepEqual(requests, []);
});
test('optional scope subjects stay private after scope removal and reject conflicting mappers', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const alice = await tenant(admin);
  const scope = await admin.clientScopes.create({
    name: 'private',
    protocol: 'openid-connect',
    attributes: { 'include.in.token.scope': 'false' },
    protocolMappers: [privateMapper()],
  });
  const ref = await admin.clients.create(app('one'));
  await admin.clients.addOptionalClientScope({ ...ref, clientScopeId: scope.id });
  await assert.rejects(admin.clients.addProtocolMapper(ref, privateMapper()), rejected);
  assert.equal(decodeJwt((await login(baseUrl, alice, 'one')).id_token).sub, alice.id);
  const pair = await login(baseUrl, alice, 'one', 'openid private');
  const subject = decodeJwt(pair.id_token).sub;
  assert.notEqual(subject, alice.id);
  const root = baseUrl + '/realms/teams/protocol/openid-connect/';
  const info = async () =>
    (
      await (
        await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + pair.access_token } })
      ).json()
    ).sub;
  assert.equal(await info(), subject);
  await admin.clientScopes.del(scope);
  assert.equal(await info(), subject);
  const renewal = await post(root + 'token', {
    client_id: 'one',
    grant_type: 'refresh_token',
    refresh_token: pair.refresh_token,
  });
  assert.equal(renewal.status, 400);
  assert.equal((await renewal.json()).error, 'invalid_grant');
});
test('exchanged access tokens use the receiving client subject and the same user record', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const alice = await tenant(admin);
  const client_secret = randomUUID();
  await admin.clients.create({
    ...app('gateway', {}),
    publicClient: false,
    secret: client_secret,
    attributes: { 'standard.token.exchange.enabled': 'true' },
  });
  await admin.clients.create({
    ...app('one'),
    protocolMappers: [privateMapper(), audienceMapper('gateway')],
  });
  const source = await login(baseUrl, alice, 'one');
  const root = baseUrl + '/realms/teams/protocol/openid-connect/';
  const gateway = await post(root + 'token', {
    client_id: 'gateway',
    client_secret,
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    subject_token: source.access_token,
    subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    scope: 'openid email',
  });
  assert.equal(gateway.status, 200);
  const { access_token } = await gateway.json();
  const subject = decodeJwt(access_token).sub;
  assert.notEqual(subject, alice.id);
  assert.notEqual(subject, decodeJwt(source.access_token).sub);
  const info = await (
    await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + access_token } })
  ).json();
  assert.equal(info.sub, subject);
  assert.equal(info.email, 'alice@example.org');
});
test('existing public grants migrate and offline pairwise grants survive a restart', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'pairwise-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'sessions.db') };
  const { server, baseUrl, admin, bootstrapAdmin } = await fixture(null, { storage });
  let alice, grant;
  try {
    alice = await tenant(admin);
    await admin.clients.create(app('one'));
    await admin.clients.create(app('two', {}));
    grant = await login(baseUrl, alice, 'one');
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec(
      "ALTER TABLE sessions DROP COLUMN pairwise_sub; ALTER TABLE exchanges DROP COLUMN pairwise_sub; DELETE FROM knex_migrations WHERE name='047-pairwise-subjects'",
    );
  } finally {
    db.close();
  }
  const opts = { storage, bootstrapAdmin, port: Number(new URL(baseUrl).port) };
  const renew = async (client_id, refresh_token) => {
    const r = await post(baseUrl + '/realms/teams/protocol/openid-connect/token', {
      grant_type: 'refresh_token',
      client_id,
      refresh_token,
    });
    assert.equal(r.status, 200);
    return decodeJwt((await r.json()).id_token).sub;
  };
  const migrated = await fixture(null, opts);
  let offline;
  try {
    assert.equal(await renew('one', grant.refresh_token), alice.id);
    offline = await login(baseUrl, alice, 'two', 'openid offline_access');
    assert.equal(decodeJwt(offline.refresh_token).typ, 'Offline');
  } finally {
    await migrated.server.close();
  }
  await fixture(t, opts);
  const subject = decodeJwt(offline.id_token).sub;
  assert.notEqual(subject, alice.id);
  assert.equal(await renew('two', offline.refresh_token), subject);
  assert.equal(decodeJwt((await login(baseUrl, alice, 'two')).id_token).sub, subject);
});

test('native registration keeps generated salts under realm administration', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  await tenant(admin);
  const initial = await admin.realms.createClientsInitialAccess(
    { realm: 'teams' },
    { count: 1, expiration: 300 },
  );
  const url = baseUrl + '/realms/teams/clients-registrations/default';
  const proposed = randomUUID();
  const spec = app('registered', { pairwiseSubAlgorithmSalt: proposed });
  const registered = await registrationRequest('POST', url, initial.token, spec);
  assert.equal(registered.status, 201);
  const config = async () =>
    (await admin.clients.find({ clientId: 'registered' }))[0].protocolMappers[0].config;
  const stored = await config();
  assert.ok(stored.pairwiseSubAlgorithmSalt);
  assert.notEqual(stored.pairwiseSubAlgorithmSalt, proposed);
  assert.equal(registered.data.protocolMappers[0].config.pairwiseSubAlgorithmSalt, undefined);
  const updated = await registrationRequest(
    'PUT',
    registered.location,
    registered.data.registrationAccessToken,
    { ...spec, name: 'Edited' },
  );
  assert.equal(updated.status, 200);
  assert.deepEqual(await config(), stored);
  assert.equal(updated.data.protocolMappers[0].config.pairwiseSubAlgorithmSalt, undefined);
});

test('logout keeps the issued subject after an administrator rotates the mapper salt', async (t) => {
  let notice;
  const server = createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    notice = decodeJwt(new URLSearchParams(body).get('logout_token'));
    res.writeHead(204).end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const origin = 'http://127.0.0.1:' + server.address().port;
  const { admin, baseUrl } = await fixture(t, { clientAdminOrigins: [origin] });
  const alice = await tenant(admin);
  const ref = await admin.clients.create({
    ...app('one', {}),
    frontchannelLogout: false,
    attributes: { 'backchannel.logout.url': origin + '/logout' },
  });
  const pair = await login(baseUrl, alice, 'one');
  const original = decodeJwt(pair.id_token).sub;
  const m = (await admin.clients.findOne(ref)).protocolMappers[0];
  await admin.clients.updateProtocolMapper(
    { ...ref, mapperId: m.id },
    { ...m, config: { pairwiseSubAlgorithmSalt: randomUUID() } },
  );
  await admin.users.logout({ id: alice.id });
  assert.equal(notice.sub, original);
  assert.notEqual(decodeJwt((await login(baseUrl, alice, 'one')).id_token).sub, original);
});
