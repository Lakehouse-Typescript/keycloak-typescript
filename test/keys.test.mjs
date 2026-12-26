import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { X509Certificate, createPublicKey } from 'node:crypto';
import Database from 'better-sqlite3';
import Admin from '@keycloak/keycloak-admin-client';
import { jwtVerify, createLocalJWKSet, decodeProtectedHeader } from 'jose';
import { generate } from 'selfsigned';
import { fixture, post, tenant } from './fixture.mjs';
import { providerType } from './key-contract.mjs';
import { createKeycloakServer } from '../dist/index.js';

const realm = 'teams';
async function setup(t, options = {}) {
  const local = await fixture(t, options);
  const { admin, baseUrl } = local;
  const alice = await tenant(admin);
  const { id: parentId } = await admin.realms.findOne({ realm });
  const issuer = baseUrl + '/realms/' + realm,
    oidc = issuer + '/protocol/openid-connect';
  const client_id = 'reader';
  await admin.clients.create({ clientId: client_id, publicClient: true, directAccessGrantsEnabled: true });
  const grant = (fields) => post(oidc + '/token', { client_id, ...fields });
  const login = async () => {
    const r = await grant({
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid',
    });
    assert.equal(r.status, 200);
    return r.json();
  };
  const add = (providerId, config) =>
    admin.components.create({ providerId, providerType, name: 'next-' + providerId, parentId, config });
  const keys = () => admin.realms.getKeys({ realm });
  const jwks = async () => await (await fetch(oidc + '/certs')).json();
  return { ...local, alice, issuer, oidc, grant, login, add, parentId, keys, jwks };
}
test('Single-key database upgrade retains existing tokens, signing identity and SAML certificate', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'realm-keys-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'realm.sqlite') };
  const { server, login, baseUrl, jwks, oidc, parentId, issuer } = await setup(null, { storage });
  let before, session;
  try {
    before = (await jwks()).keys.find((k) => k.alg === 'RS256');
    session = await login();
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename);
  try {
    const { signing } = db.prepare('select signing from realms where id=?').get(parentId);
    const legacy = JSON.parse(signing).find((r) => r.key.alg === 'RS256');
    db.prepare('update realms set signing=? where id=?').run(JSON.stringify(legacy.key), parentId);
    db.prepare('insert into saml_certificates (realm,kid,certificate) values (?,?,?)').run(
      parentId,
      before.kid,
      before.x5c[0],
    );
    assert.equal(db.prepare('delete from knex_migrations where name=?').run('025-key-providers').changes, 1);
  } finally {
    db.close();
  }
  const upgraded = await createKeycloakServer({ storage, port: Number(new URL(baseUrl).port) });
  try {
    await upgraded.listen();
    const after = await jwks();
    assert.deepEqual(
      after.keys.find((k) => k.kid === before.kid),
      before,
    );
    assert.ok(after.keys.some((k) => k.use === 'enc'));
    assert.equal(
      (await fetch(oidc + '/userinfo', { headers: { authorization: 'Bearer ' + session.access_token } }))
        .status,
      200,
    );
    assert.ok((await (await fetch(issuer + '/protocol/saml/descriptor')).text()).includes(before.x5c[0]));
    assert.equal(decodeProtectedHeader((await login()).id_token).kid, before.kid);
  } finally {
    await upgraded.close();
  }
});
test('Passive HMAC keys continue existing sessions until explicitly disabled', async (t) => {
  const { admin, add, keys, login, grant, jwks } = await setup(t);
  const old = await login(),
    other = await login();
  const initial = await keys();
  const component = initial.keys.find((k) => k.kid === initial.active.HS512);
  const ref = { id: component.providerId };
  await add('hmac-generated', { priority: ['200'], algorithm: ['HS512'] });
  const current = (await keys()).active.HS512;
  assert.notEqual(current, component.kid);
  await admin.components.update(ref, { config: { active: ['false'] } });
  const refresh = (refresh_token) => grant({ grant_type: 'refresh_token', refresh_token });
  const result = await refresh(old.refresh_token);
  assert.equal(result.status, 200);
  const next = await result.json();
  assert.equal(decodeProtectedHeader(next.refresh_token).kid, current);
  await admin.components.update(ref, { config: { enabled: ['false'] } });
  assert.equal((await refresh(other.refresh_token)).status, 400);
  assert.equal((await refresh(next.refresh_token)).status, 200);
  assert.ok(!(await jwks()).keys.some((k) => k.kty === 'oct'));
  const small = await add('hmac-generated', { secretSize: ['32'], algorithm: ['HS256'] });
  await assert.rejects(
    admin.components.update(small, { config: { algorithm: ['HS512'] } }),
    (e) => e.response?.status === 400,
  );
});
test('Realm algorithm selection, concurrent fallback and EC certificate publication', async (t) => {
  const { admin, issuer, keys, jwks, login, add, oidc } = await setup(t);
  const rsa = (await keys()).keys.find((k) => k.algorithm === 'RS256');
  await admin.components.del({ id: rsa.providerId });
  const grants = await Promise.all([login(), login(), login()]);
  const ids = new Set(grants.map((g) => decodeProtectedHeader(g.access_token).kid));
  assert.equal(ids.size, 1);
  assert.ok(!ids.has(rsa.kid));
  assert.equal((await keys()).keys.filter((k) => k.algorithm === 'RS256').length, 1);
  for (const [alg, curve] of [['ES384', 'P-384'], ['ES512', 'P-521'], ['EdDSA'], ['PS256']]) {
    if (curve)
      await add('ecdsa-generated', { ecdsaEllipticCurveKey: [curve], ecGenerateCertificate: ['true'] });
    await admin.realms.update({ realm }, { defaultSignatureAlgorithm: alg });
    const { access_token, id_token } = await login();
    const published = await jwks();
    const resolve = createLocalJWKSet(published);
    for (const token of [access_token, id_token])
      assert.equal((await jwtVerify(token, resolve, { issuer, algorithms: [alg] })).protectedHeader.alg, alg);
    assert.equal(
      (await fetch(oidc + '/userinfo', { headers: { authorization: 'Bearer ' + access_token } })).status,
      200,
    );
    if (curve) {
      const pub = published.keys.find((k) => k.alg === alg);
      const certificate = new X509Certificate(Buffer.from(pub.x5c[0], 'base64'));
      assert.ok(certificate.publicKey.equals(createPublicKey({ key: pub, format: 'jwk' })));
      assert.ok(certificate.verify(certificate.publicKey));
    }
  }
  await add('ecdh-generated', {
    ecdhEllipticCurveKey: ['P-384'],
    ecdhAlgorithm: ['ECDH-ES+A256KW'],
    ecGenerateCertificate: ['true'],
  });
  const ecdh = (await jwks()).keys.find((k) => k.alg === 'ECDH-ES+A256KW');
  assert.equal(ecdh.crv, 'P-384');
  assert.equal(ecdh.use, 'enc');
  assert.ok(ecdh.x5c.length && !ecdh.d);
  await assert.rejects(
    admin.realms.update({ realm }, { defaultSignatureAlgorithm: 'none' }),
    (e) => e.response?.status === 400,
  );
});
test('Provider imports require matching keys and redact secrets from reads and audit events', async (t) => {
  const { admin, add, keys, jwks, parentId } = await setup(t);
  await admin.realms.updateConfigEvents(
    { realm },
    { adminEventsEnabled: true, adminEventsDetailsEnabled: true },
  );
  const pair = await generate([{ name: 'commonName', value: 'keys-test' }], {
    algorithm: 'sha256',
    keySize: 2048,
  });
  const existing = (await jwks()).keys.find((k) => k.alg === 'RS256');
  const invalid = (e) => e.response?.status === 400;
  await assert.rejects(add('rsa', { privateKey: [pair.private], certificate: existing.x5c }), invalid);
  await assert.rejects(add('rsa', { privateKey: ['**********'] }), invalid);
  await assert.rejects(add('rsa-generated', { privateKey: [pair.private] }), invalid);
  await assert.rejects(
    admin.components.create({
      providerType,
      providerId: 'aes-generated',
      name: 'other',
      parentId: parentId + 'x',
    }),
    invalid,
  );
  const config = {
    privateKey: [pair.private],
    certificate: [pair.cert + '\n' + pair.private],
    algorithm: ['PS512'],
  };
  const ref = await add('rsa', config);
  const shown = await admin.components.findOne(ref);
  assert.ok(shown.config.privateKey[0] === '**********');
  assert.ok(shown.config.certificate[0] === new X509Certificate(pair.cert).toString());
  await assert.rejects(add('rsa', config), (e) => e.response?.status === 409);
  const events = await admin.realms.findAdminEvents({ realm });
  assert.ok(events.some((e) => e.resourceType === 'COMPONENT' && e.operationType === 'CREATE'));
  const data = JSON.stringify([
    await admin.realms.findOne({ realm }),
    await keys(),
    await jwks(),
    await admin.components.find(),
    events,
  ]);
  assert.ok(!data.includes('PRIVATE KEY') && !data.includes(pair.private.split('\n')[1].trim()));
});
test('Provider reads and changes require the corresponding realm role', async (t) => {
  const { admin, baseUrl, alice, parentId } = await setup(t);
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const actor = new Admin({ baseUrl, realmName: realm });
  const forbidden = (e) => e.response?.status === 403;
  const write = () =>
    actor.components.create({ name: 'staged', providerType, providerId: 'aes-generated', parentId });
  for (const roleName of ['view-clients', 'view-realm', 'manage-realm']) {
    const role = await admin.clients.findRole({ id: management.id, roleName });
    await admin.users.addClientRoleMappings({ id: alice.id, clientUniqueId: management.id, roles: [role] });
    await actor.auth({
      clientId: 'admin-cli',
      grantType: 'password',
      username: 'alice',
      password: alice.password,
    });
    if (roleName === 'view-clients') {
      await assert.rejects(actor.components.find(), forbidden);
      await assert.rejects(actor.realms.getKeys({ realm }), forbidden);
    } else {
      assert.equal((await actor.components.find({ type: providerType })).length, 4);
      assert.ok((await actor.realms.getKeys({ realm })).active.RS256);
    }
    if (roleName === 'manage-realm') assert.ok((await write()).id);
    else await assert.rejects(write(), forbidden);
    await assert.rejects(actor.realms.getKeys({ realm: 'master' }), (e) => e.response?.status === 401);
  }
});
test('Saving provider defaults and changing certificate settings preserve key identity', async (t) => {
  const { admin, keys, add, jwks } = await setup(t);
  const old = await keys();
  const rsa = old.keys.find((k) => k.algorithm === 'RS256');
  await admin.components.update(
    { id: rsa.providerId },
    { config: { active: ['true'], priority: ['110'], keySize: [2048], algorithm: ['RS256'] } },
  );
  assert.equal((await keys()).active.RS256, old.active.RS256);
  const ec = await add('ecdsa-generated', {});
  const kid = (await keys()).active.ES256;
  for (const enabled of [true, false]) {
    await admin.components.update(ec, {
      config: { ecGenerateCertificate: [enabled], ecdsaEllipticCurveKey: ['P-256'] },
    });
    const current = (await jwks()).keys.find((k) => k.kid === kid);
    assert.equal(!!current.x5c, enabled);
  }
});
test('Generated certificates renew with the same key and expired external certificates leave publication', async (t) => {
  const { add, jwks } = await setup(t);
  const pair = await generate([{ name: 'commonName', value: 'external' }], {
    algorithm: 'sha256',
    keySize: 2048,
    notAfterDate: new Date(Date.now() + 86400000),
  });
  await add('rsa', { privateKey: [pair.private], certificate: [pair.cert], algorithm: ['RS384'] });
  const before = await jwks();
  const rsa = before.keys.find((k) => k.alg === 'RS256');
  assert.ok(before.keys.some((k) => k.alg === 'RS384'));
  const expiry = Date.parse(new X509Certificate(Buffer.from(rsa.x5c[0], 'base64')).validTo);
  t.mock.timers.enable({ apis: ['Date'], now: expiry - 86400000 });
  const after = await jwks();
  assert.ok(!after.keys.some((k) => k.alg === 'RS384'));
  const renewed = after.keys.find((k) => k.kid === rsa.kid);
  assert.equal(renewed.n, rsa.n);
  assert.notEqual(renewed.x5c[0], rsa.x5c[0]);
  assert.ok(Date.parse(new X509Certificate(Buffer.from(renewed.x5c[0], 'base64')).validTo) > expiry);
  assert.deepEqual(await jwks(), after);
});
