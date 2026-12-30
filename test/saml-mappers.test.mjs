import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { TOTP } from 'otpauth';
import { stepFlow } from './assurance-contract.mjs';
import { SAML } from '@node-saml/node-saml';
import { fixture, tenant } from './fixture.mjs';
import { submit } from './forms.mjs';
import { certificate, serviceProvider } from './saml-contract.mjs';
import { samlMap } from './saml-mapper-contract.mjs';
import { parse, verifyElement } from '../dist/saml/saml-xml.js';
import { bindLimit, evict, limits } from './session-count.mjs';

const entity = 'https://provider.example.org/sp',
  acs = 'https://provider.example.org/acs';
async function setup(t) {
  const { admin, baseUrl } = await fixture(t);
  const alice = await tenant(admin);
  const issuer = baseUrl + '/realms/teams',
    entryPoint = issuer + '/protocol/saml';
  const cert = certificate(await (await fetch(entryPoint + '/descriptor')).text(), issuer);
  const provider = serviceProvider(entity, acs);
  const app = await admin.clients.create(provider);
  const open = async (context = 'urn:context:ordinary') => {
    const sp = new SAML({
      issuer: entity,
      callbackUrl: acs,
      entryPoint,
      idpCert: cert.toString(),
      authnContext: [context],
    });
    return fetch(await sp.getAuthorizeUrlAsync('return', {}));
  };
  const confirm = (page) => submit(page, { username: 'alice', password: alice.password });
  const signed = async (response) => {
    const encoded = (await response.text()).match(/name="SAMLResponse" value="([^"]+)"/)?.[1];
    assert.ok(encoded);
    const xml = Buffer.from(encoded, 'base64').toString();
    return verifyElement(xml, parse(xml), [cert]).toString();
  };
  const sessions = () => admin.users.listSessions({ id: alice.id });
  return { admin, app, open, confirm, signed, sessions, provider };
}

test('An unavailable NameID returns a signed protocol error and preserves the previous login under a session cap', async (t) => {
  const { admin, app, open, confirm, signed, sessions } = await setup(t);
  await bindLimit(admin, 'teams', 'browser', limits(1, 0, evict));
  await signed(await confirm(await open()));
  const before = await sessions();
  assert.equal(before.length, 1);
  await admin.clients.addProtocolMapper(
    app,
    samlMap('user-attribute-nameid', {
      'user.attribute': 'absent',
      'mapper.nameid.format': 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    }),
  );
  const error = await signed(await confirm(await open()));
  assert.match(error, /status:InvalidNameIDPolicy/);
  assert.doesNotMatch(error, /<saml:Assertion /);
  assert.deepEqual(
    (await sessions()).map((s) => s.id),
    [before[0].id],
  );
});

test('Context requests use the current realm policy and reject unavailable assurance without creating a grant', async (t) => {
  const { admin, open, confirm, signed, sessions } = await setup(t);
  const page = await open();
  const settings = { 'acr.loa.map': '{"elevated":2}', 'acr.uri.map': '{"elevated":"urn:context:strong"}' };
  await admin.realms.update({ realm: 'teams' }, { attributes: settings });
  assert.equal((await confirm(page)).status, 400);
  assert.match(await signed(await open()), /status:NoAuthnContext/);
  assert.equal((await confirm(await open('urn:context:strong'))).status, 400);
  assert.deepEqual(await sessions(), []);
});

test('The SAML context mapper signs the selected URI after step-up and follows the assigned scopes', async (t) => {
  const { admin, app, confirm, open, signed } = await setup(t);
  await stepFlow(admin);
  const level = 'urn:context:strong';
  const alternate = 'urn:context:alternate';
  const basic = 'urn:context:ordinary';
  await admin.realms.update(
    { realm: 'teams' },
    {
      browserFlow: 'Step up',
      attributes: {
        'acr.loa.map': JSON.stringify({ basic: 1, otp: 2, other: 2 }),
        'acr.uri.map': JSON.stringify({ basic, otp: level, other: alternate }),
      },
    },
  );
  const enroll = await confirm(await open(level));
  const secret = (await enroll.clone().text()).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)?.[1];
  assert.ok(secret);
  const result = await submit(enroll, { otp: new TOTP({ secret }).generate(), userLabel: 'Phone' });
  assert.match(await signed(result), /AuthnContextClassRef>urn:context:strong</);
  assert.match(await signed(await confirm(await open())), /AuthnContextClassRef>urn:context:ordinary</);
  const scope = (await admin.clientScopes.find()).find((s) => s.name === 'AuthnContextClassRef');
  await admin.clients.delDefaultClientScope({ id: app.id, clientScopeId: scope.id });
  assert.match(await signed(await confirm(await open())), /ac:classes:unspecified</);
});

test('SAML scope upgrade keeps current assignments and preserves a custom scope with a built-in name', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'saml-scopes-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const storage = { type: 'sqlite', filename: join(folder, 'realm.db') };
  const { admin, server, bootstrapAdmin } = await fixture(null, { storage });
  let app, custom;
  try {
    await tenant(admin);
    const scopes = await admin.clientScopes.find();
    for (const name of ['saml_organization', 'AuthnContextClassRef'])
      await admin.clientScopes.del({ id: scopes.find((s) => s.name === name).id });
    custom = await admin.clientScopes.create({
      name: 'AuthnContextClassRef',
      protocol: 'saml',
      description: 'Company policy',
    });
    app = await admin.clients.create(serviceProvider(entity, acs));
  } finally {
    await server.close();
  }
  const db = new Database(storage.filename);
  try {
    db.exec("DELETE FROM knex_migrations WHERE name='052-saml-scopes'");
  } finally {
    db.close();
  }
  const upgraded = (await fixture(t, { storage, bootstrapAdmin })).admin;
  upgraded.setConfig({ realmName: 'teams' });
  assert.equal((await upgraded.clientScopes.findOne(custom)).description, 'Company policy');
  assert.deepEqual((await upgraded.clients.findOne(app)).defaultClientScopes, ['role_list']);
  const fresh = await upgraded.clients.create({ clientId: 'new-app', protocol: 'saml' });
  assert.deepEqual((await upgraded.clients.findOne(fresh)).defaultClientScopes.sort(), [
    'role_list',
    'saml_organization',
  ]);
});
