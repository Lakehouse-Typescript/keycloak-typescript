import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import assert from 'node:assert/strict';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { policy, profile } from './client-policy-contract.mjs';

export async function intentEndpoint() {
  const calls = [];
  const server = createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : {};
    calls.push({ path: req.url, method: req.method, type: req.headers['content-type'], body });
    res.setHeader('content-type', 'application/json');
    switch (req.url) {
      case '/redirect':
        res.writeHead(307, { location: '/check' });
        return res.end();
      case '/invalid':
        return res.end('{"is_bound":"true"}');
      case '/large':
        return res.end(JSON.stringify({ is_bound: true, extra: 'x'.repeat(270000) }));
      case '/error':
        res.statusCode = 503;
        return res.end('{"is_bound":true}');
      case '/broken':
        return res.end('{');
    }
    res.end(JSON.stringify({ is_bound: body.intent_id === 'allow' }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'http://127.0.0.1:' + server.address().port;
  return {
    origin,
    calls,
    close: async () => {
      server.close();
      server.closeAllConnections();
      await once(server, 'close');
    },
  };
}
export const intentRule = (endpoint, name) => ({
  executor: 'intent-client-bind-checker',
  configuration: { 'intent-client-bind-check-endpoint': endpoint, 'intent-name': name },
});
export const intentClaim = (value = 'allow') =>
  JSON.stringify({ id_token: { transfer: { essential: true, value } } });
export async function intentFixture(admin, realm, service, attributes = {}) {
  const user = await tenant(admin, realm);
  const root = admin.baseUrl + '/realms/' + realm + '/protocol/openid-connect/',
    client_id = 'consumer',
    redirect_uri = 'https://portal.example.org/cb';
  const client_secret = randomUUID();
  const app = await admin.clients.create({
    clientId: client_id,
    secret: client_secret,
    redirectUris: [redirect_uri],
    attributes,
  });
  const configure = async (...rules) => {
    await admin.clientPolicies.createProfiles({ profiles: [profile('Intent', ...rules)] });
    await admin.clientPolicies.updatePolicy({ policies: [policy('Requests', ['Intent'])] });
  };
  const rule = intentRule(service.origin + '/check', 'transfer');
  const params = {
    client_id,
    redirect_uri,
    response_type: 'code',
    state: 's',
    scope: 'openid',
    prompt: 'none',
  };
  const visit = (q) => fetch(root + 'auth?' + new URLSearchParams(q), { redirect: 'manual' });
  const outcome = async (q, error, description = null) => {
    const res = await visit(q);
    await res.arrayBuffer();
    assert.equal(res.status, 302);
    const loc = new URL(res.headers.get('location'));
    assert.equal(loc.origin + loc.pathname, redirect_uri);
    assert.equal(loc.searchParams.get('state'), 's');
    assert.equal(loc.searchParams.get('error_description'), description);
    assert.equal(loc.searchParams.get('error'), error);
  };
  return { root, params, client_secret, configure, rule, visit, outcome, user, app };
}
export async function intentContract(baseUrl, username, password, service) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'intent-' + randomUUID();
  try {
    const { root, params, client_secret, configure, rule, outcome } = await intentFixture(
      admin,
      realm,
      service,
    );
    const { calls } = service;
    const allowed = { ...params, claims: intentClaim() };
    await configure(intentRule(undefined, 'transfer'));
    await outcome(allowed, 'server_error', 'invalid Intent Client Bind Check Endpoint setting');
    await configure(intentRule(service.origin + '/check'));
    await outcome(allowed, 'invalid_request', 'invalid intent name setting');
    await configure(rule);
    await outcome(params, 'invalid_request', 'no claim for an intent value in an authorization request');
    const missing = 'no claim for an intent value for ID token';
    const claim = (transfer) => JSON.stringify({ id_token: { transfer } });
    for (const [claims, description] of [
      ['{}', missing],
      [claim(null), missing],
      [JSON.stringify({ userinfo: { transfer: { essential: true, value: 'allow' } } }), missing],
      [claim({ value: 'allow' }), 'not specifying a claim for an intent as essential claim'],
      [claim({ essential: true, values: ['allow'] }), 'invalid intent value'],
      ['{', 'invalid claim for an intent value'],
    ])
      await outcome({ ...params, claims }, 'invalid_request', description);
    assert.equal(calls.length, 0);
    for (const mode of ['direct', 'pushed']) {
      for (const value of ['allow', 'deny']) {
        let input = { ...params, claims: intentClaim(value) };
        if (mode === 'pushed') {
          const result = await post(root + 'ext/par/request', { ...input, client_secret });
          assert.equal(result.status, 201);
          input = { client_id: params.client_id, request_uri: (await result.json()).request_uri };
          assert.equal(calls.length, 0);
        }
        if (value === 'allow') await outcome(input, 'login_required');
        else await outcome(input, 'invalid_request', 'The intent is not bound with the client');
        assert.equal(calls.length, 1);
        const call = calls.shift();
        assert.equal(call.method, 'POST');
        assert.equal(call.path, '/check');
        assert.match(call.type, /^application\/json/);
        assert.deepEqual(call.body, { client_id: params.client_id, intent_id: value });
      }
    }
    return 'Direct and pushed authorization checked essential intent claims and exact binding requests';
  } finally {
    await admin.realms.del({ realm });
  }
}
