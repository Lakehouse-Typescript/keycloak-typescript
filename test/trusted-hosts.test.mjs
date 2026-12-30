import assert from 'node:assert/strict';
import { test } from 'node:test';
import { SourceHost, trustedName } from '../dist/providers/trusted-hosts.js';
import { fixture } from './fixture.mjs';
import { registrationRequest as request, spDescription } from './registration-contract.mjs';
import { policy, profile, auto } from './client-policy-contract.mjs';
import { configureHosts, loopback, sourceCondition } from './trusted-hosts-contract.mjs';

test('URI trust compares full labels, IDN names and IP literals without resolving them', () => {
  const names = ['*.example.test', 'only.test', '[2001:db8::1]', 'xn--bcher-kva.test'];
  for (const host of [
    'example.test',
    'a.example.test',
    'a.b.Example.test',
    'ONLY.test',
    '2001:0db8::1',
    'bücher.test',
  ])
    assert.equal(trustedName(host, names), true, host);
  for (const host of [
    'example.test.other',
    'otherexample.test',
    'sub.only.test',
    '2001:db8::2',
    'example.test:443',
    '*.example.test',
    'test',
    'bad..example.test',
    '',
  ])
    assert.equal(trustedName(host, names), false, host);
  assert.equal(trustedName('127.0.0.1', ['localhost']), false);
  assert.equal(trustedName('127.0.0.1', ['*.0.0.1']), false);
  assert.equal(trustedName('a.example.test', ['*', '*test', '.test', 'https://a.example.test']), false);
});

test('A wildcard uses a forward-confirmed reverse name and caches each answer for one request', async () => {
  const ip = '192.0.2.40',
    other = '192.0.2.41',
    events = [];
  let addresses = [other, ip];
  const resolver = {
    async reverse(value) {
      events.push(['reverse', value]);
      return 'node.example.test';
    },
    async forward(value) {
      events.push(['forward', value]);
      return addresses;
    },
  };
  const source = new SourceHost(ip, resolver);
  assert.equal(await source.matches(['*.example.test']), true);
  assert.equal(await source.matches(['*.elsewhere.test']), false);
  assert.equal(await source.matches(['node.example.test']), false);
  assert.equal(await source.matches(['node.example.test'], true), true);
  assert.deepEqual(events, [
    ['reverse', ip],
    ['forward', 'node.example.test'],
  ]);
  addresses = [other];
  assert.equal(await new SourceHost(ip, resolver).matches(['*.example.test']), false);
  assert.equal(await new SourceHost(ip, { ...resolver, reverse: async () => ip }).matches(['*.test']), false);
  const missing = async () => {
    throw Error('Name unavailable');
  };
  assert.equal(
    await new SourceHost(ip, { forward: missing, reverse: missing }).matches([
      'host.example.test',
      '*.example.test',
    ]),
    false,
  );
});

test('Literal addresses work on dual-stack listeners and empty lists have no match', async () => {
  const events = [];
  const offline = async (name) => {
    events.push(name);
    return [];
  };
  const resolver = { forward: offline, reverse: offline };
  const local = new SourceHost('::ffff:7f00:1', resolver);
  assert.equal(await local.matches(['other.test', '127.0.0.1']), true);
  assert.equal(await local.matches(['*.localhost'], true), true);
  assert.equal(await local.matches([]), false);
  assert.equal(await local.matches(['192.0.2.1']), false);
  assert.equal(await new SourceHost('::1', resolver).matches(['[0:0:0:0:0:0:0:1]']), true);
  assert.equal(await new SourceHost('unknown', resolver).matches(['unknown']), false);
  assert.deepEqual(events, []);
});

test('A stalled resolver stops a write instead of voting against a condition', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const stuck = new SourceHost('192.0.2.1', { forward: () => new Promise(() => {}) });
  const check = assert.rejects(
    stuck.matches(['node.example.test']),
    (e) => e.status === 503 && e.oauth === 'temporarily_unavailable',
  );
  t.mock.timers.tick(5001);
  await check;
});

async function setup(t) {
  const { admin, baseUrl } = await fixture(t);
  const realm = 'host-check';
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  const change = await configureHosts(admin, realm, [...loopback, '*.portal.test']);
  const initial = await admin.realms.createClientsInitialAccess({ realm }, { count: 1 });
  const endpoint = baseUrl + '/realms/' + realm + '/clients-registrations/';
  const remaining = async () => (await admin.realms.getClientsInitialAccess({ realm }))[0].remainingCount;
  const register = (data, format = 'default', type) =>
    request('POST', endpoint + format, initial.token, data, type);
  return { admin, realm, change, initial, endpoint, register, remaining };
}

test('Only the connection address selects the client policy and authorizes the registration', async (t) => {
  const { admin, change, initial, endpoint, remaining } = await setup(t);
  const elsewhere = '192.0.2.45';
  const rule = policy('Peer', ['Consent'], sourceCondition, { 'trusted-hosts': [elsewhere] });
  await admin.clientPolicies.createProfiles({ profiles: [profile('Consent', auto('consent-required'))] });
  await admin.clientPolicies.updatePolicy({ policies: [rule] });
  const submit = () =>
    fetch(endpoint + 'default', {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + initial.token,
        'content-type': 'application/json',
        forwarded: 'for=' + elsewhere,
        'x-forwarded-for': elsewhere,
        'x-real-ip': elsewhere,
      },
      body: JSON.stringify({ clientId: 'portal', redirectUris: ['https://portal.test/login'] }),
    });
  await change([elsewhere, '*.portal.test']);
  assert.equal((await submit()).status, 403);
  assert.equal(await remaining(), 1);
  await change([...loopback, '*.portal.test']);
  const created = await submit();
  assert.equal(created.status, 201);
  assert.equal((await created.json()).consentRequired, false);
  assert.equal(await remaining(), 0);
});

test('Every registered URL is checked before a single-use grant is committed', async (t) => {
  const { register, remaining, admin } = await setup(t);
  const outside = 'https://elsewhere.invalid/cb',
    good = 'https://portal.test/cb';
  const data = { clientId: 'checked', redirectUris: [good] };
  const reject = async (result) => {
    assert.equal(result.status, 403);
    assert.equal(result.data.error, 'insufficient_scope');
  };
  for (const key of [
    'logoUri',
    'policyUri',
    'tosUri',
    'clientUri',
    'frontchannel.logout.url',
    'backchannel.logout.url',
    'sectorIdentifierUri',
    'jwks.url',
    'ciba.backchannel.client.notification.endpoint',
    'saml.metadataDescriptorUrl',
  ]) {
    await reject(await register({ ...data, attributes: { [key]: outside } }));
  }
  await reject(await register({ ...data, baseUrl: '//elsewhere.invalid/home' }));
  await reject(await register({ ...data, webOrigins: ['portal.test:8443', 'elsewhere.invalid:9443'] }));
  await reject(await register({ ...data, attributes: { 'post.logout.redirect.uris': '+##-##' + outside } }));
  await reject(
    await register(
      { redirect_uris: [good], subject_type: 'pairwise', sector_identifier_uri: outside },
      'openid-connect',
    ),
  );
  await reject(await register({ redirect_uris: [good], request_uris: [good, outside] }, 'openid-connect'));
  await reject(await register(spDescription, 'saml2-entity-descriptor', 'application/xml'));
  assert.equal(await remaining(), 1);
  assert.deepEqual(await admin.clients.find({ clientId: 'checked' }), []);
  const ok = await register({
    ...data,
    webOrigins: ['+', 'null', '*', 'sub.portal.test:8443'],
    attributes: { 'post.logout.redirect.uris': '+##https://sub.portal.test/bye' },
  });
  assert.equal(ok.status, 201);
  assert.deepEqual(ok.data.webOrigins, ['https://portal.test']);
  assert.equal(await remaining(), 0);
});

test('Independent registration components must each accept every URI', async (t) => {
  const { admin, realm, register, remaining } = await setup(t);
  await configureHosts(admin, realm, ['service.portal.test'], false, true);
  assert.equal(
    (await register({ clientId: 'A', redirectUris: ['https://other.portal.test/app'] })).status,
    403,
  );
  assert.equal(await remaining(), 1);
  assert.equal(
    (await register({ clientId: 'A', redirectUris: ['https://service.portal.test/app'] })).status,
    201,
  );
});
