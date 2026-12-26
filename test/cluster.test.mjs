import { strict as assert } from 'node:assert';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { createLocalJWKSet, decodeJwt, jwtVerify } from 'jose';
import { fixture, tenant, post } from './fixture.mjs';

test('adapter messages carry signed resource, expiration and independent revocation policies', async (t) => {
  const deliveries = [];
  let status = 204;
  let verify;
  const remote = createServer(async (req, res) => {
    try {
      let body = '';
      for await (const chunk of req) body += chunk;
      const { payload, protectedHeader } = await jwtVerify(body, verify, { algorithms: ['RS256'] });
      assert.equal(req.method, 'POST');
      assert.match(req.headers['content-type'], /^text\/plain/);
      assert.equal(req.headers.authorization, undefined);
      assert.ok(protectedHeader.kid);
      assert.equal(payload.resource, 'reports');
      const ttl = payload.expiration - Math.floor(Date.now() / 1000);
      assert.ok(ttl > 0 && ttl <= 30);
      deliveries.push({ url: req.url, ...payload });
      if (status === 302) res.setHeader('location', '/next');
      res.writeHead(status).end();
    } catch (e) {
      deliveries.push(e);
      res.writeHead(400).end();
    }
  });
  remote.listen(0, '127.0.0.1');
  await once(remote, 'listening');
  t.after(() => new Promise((resolve) => remote.close(resolve)));
  const origin = 'http://127.0.0.1:' + remote.address().port;
  const adminUrl = origin + '/control/';
  const blocked = await fixture(t, { identityProviderOrigins: [origin], clientJwksOrigins: [origin] });
  const blockedId = await blocked.admin.clients.create({ clientId: 'reports', adminUrl });
  assert.deepEqual(await blocked.admin.clients.testNodesAvailable(blockedId), { failedRequests: [adminUrl] });
  assert.equal(deliveries.length, 0);
  const { admin, baseUrl } = await fixture(t, { clientAdminOrigins: [origin] });
  const realm = 'cluster';
  await admin.realms.create({ realm, enabled: true, notBefore: 23 });
  admin.setConfig({ realmName: realm });
  verify = createLocalJWKSet(
    await (await fetch(baseUrl + '/realms/' + realm + '/protocol/openid-connect/certs')).json(),
  );
  const api = admin.clients;
  const key = await api.create({
    clientId: 'reports',
    adminUrl,
    notBefore: 61,
    nodeReRegistrationTimeout: 40,
    registeredNodes: { 'expired.example.org': 55 },
  });
  await api.addClusterNode({ ...key, node: '127.0.0.1' });
  const ok = { successRequests: [adminUrl] };
  assert.deepEqual(await api.testNodesAvailable(key), ok);
  assert.deepEqual(Object.keys((await api.findOne(key)).registeredNodes), ['127.0.0.1']);
  assert.deepEqual(await api.pushRevocation(key), ok);
  assert.deepEqual(await admin.realms.pushRevocation({ realm }), ok);
  assert.deepEqual(
    deliveries.map((d) => [d.url, d.action, d.notBefore]),
    [
      ['/control/k_test_available', 'TEST_AVAILABILITY', undefined],
      ['/control/k_push_not_before', 'PUSH_NOT_BEFORE', 61],
      ['/control/k_push_not_before', 'PUSH_NOT_BEFORE', 23],
    ],
  );
  assert.equal(new Set(deliveries.map((d) => d.id)).size, 3);
  await api.addClusterNode({ ...key, node: 'unapproved.example.org' });
  const blockedUrl = adminUrl.replace('127.0.0.1', 'unapproved.example.org');
  assert.deepEqual(await api.testNodesAvailable(key), { ...ok, failedRequests: [blockedUrl] });
  await api.deleteClusterNode({ ...key, node: 'unapproved.example.org' });
  for (status of [302, 503]) assert.deepEqual(await api.pushRevocation(key), { failedRequests: [adminUrl] });
  assert.equal(deliveries.length, 6);
});

test('realm and client not-before cutoffs govern issued access and refresh tokens', async (t) => {
  const { admin, baseUrl } = await fixture(t);
  const realm = 'revocation';
  const { password } = await tenant(admin, realm);
  const api = baseUrl + '/realms/' + realm + '/protocol/openid-connect/';
  const key = await admin.clients.create({
    clientId: 'portal',
    publicClient: true,
    directAccessGrantsEnabled: true,
    notBefore: 21,
  });
  const login = async () => {
    const res = await post(api + 'token', {
      client_id: 'portal',
      username: 'alice',
      password,
      grant_type: 'password',
      scope: 'openid',
    });
    assert.equal(res.status, 200);
    return res.json();
  };
  const access = async (token) =>
    (await fetch(api + 'userinfo', { headers: { authorization: 'Bearer ' + token } })).status;
  const refresh = async (token) =>
    (await post(api + 'token', { client_id: 'portal', grant_type: 'refresh_token', refresh_token: token }))
      .status;
  const first = await login();
  assert.equal(first['not-before-policy'], 21);
  assert.equal(await access(first.access_token), 200);
  await admin.clients.update(key, { notBefore: decodeJwt(first.access_token).iat + 1 });
  assert.equal(await access(first.access_token), 401);
  assert.equal(await refresh(first.refresh_token), 400);
  await admin.clients.update(key, { notBefore: 0 });
  await admin.realms.update({ realm }, { notBefore: 31 });
  const second = await login();
  assert.equal(second['not-before-policy'], 31);
  assert.equal(await access(second.access_token), 200);
  await admin.realms.update({ realm }, { notBefore: decodeJwt(second.access_token).iat + 1 });
  assert.equal(await access(second.access_token), 401);
  assert.equal(await refresh(second.refresh_token), 400);
});
