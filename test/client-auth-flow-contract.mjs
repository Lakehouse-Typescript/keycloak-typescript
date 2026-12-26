import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { credential } from './client-assertion-contract.mjs';
import { post, tenant } from './fixture.mjs';

export async function clientAuthFlowContract(admin) {
  const realm = 'client-auth-' + randomUUID();
  const { password } = await tenant(admin, realm);
  try {
    const api = admin.authenticationManagement;
    const issuer = admin.baseUrl + '/realms/' + realm,
      root = issuer + '/protocol/openid-connect/';
    const source = (await admin.realms.findOne({ realm })).clientAuthenticationFlow;
    const builtin = (await api.getFlows()).find((f) => f.alias === source);
    const list = (flow) => api.getExecutions({ flow });
    const steps = await list(source);
    const ui = async (path) => {
      const response = await fetch(
        admin.baseUrl + '/admin/realms/' + realm + '/ui-ext/authentication-management/' + path,
        { headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
      );
      assert.equal(response.status, 200, path);
      return response.json();
    };
    const usage = async (name) => (await ui('flows')).find((f) => f.alias === name)?.usedBy;
    assert.deepEqual(await usage(source), { type: 'DEFAULT', values: [source] });
    const actions = await ui('required-actions');
    assert.equal(actions.find((a) => a.alias === 'delete_account').configurable, false);
    assert.ok(actions.filter((a) => a.alias !== 'delete_account').every((a) => a.configurable));
    const browserFlow = 'App login';
    await api.copyFlow({ flow: 'browser', newName: browserFlow });
    const browser = (await api.getFlows()).find((f) => f.alias === browserFlow);
    const app = await admin.clients.create({
      clientId: 'ui-portal',
      authenticationFlowBindingOverrides: { browser: browser.id },
    });
    const assigned = await usage(browserFlow);
    assert.deepEqual(assigned, {
      type: 'SPECIFIC_CLIENTS',
      values: ['ui-portal'],
      clientRefs: [{ id: app.id, clientId: 'ui-portal' }],
    });
    assert.deepEqual(await ui('clients/' + browser.id + '?search=portal&first=0&max=1'), [
      { id: app.id, label: 'ui-portal' },
    ]);
    assert.deepEqual(await ui('clients/' + browser.id + '?first=1'), []);
    assert.deepEqual(
      [source, builtin.providerId, builtin.builtIn, builtin.description],
      ['clients', 'client-flow', true, 'Base authentication for clients'],
    );
    const methods = [
      ['client-secret', 'Client Id and Secret'],
      ['client-jwt', 'Signed JWT'],
      ['client-secret-jwt', 'Signed JWT with Client Secret'],
      ['client-x509', 'X509 Certificate'],
      ['federated-jwt', 'Signed JWT - Federated'],
    ];
    assert.deepEqual(
      steps.map((s) => [
        s.providerId,
        s.displayName,
        s.requirement,
        s.priority,
        s.requirementChoices,
        s.configurable,
      ]),
      methods.map(([id, name], i) => [
        id,
        name,
        'ALTERNATIVE',
        10 * (i + 1),
        ['REQUIRED', 'ALTERNATIVE', 'DISABLED'],
        false,
      ]),
    );
    const metadata = async () =>
      (await (await fetch(issuer + '/.well-known/openid-configuration')).json())
        .token_endpoint_auth_methods_supported;
    const discovery = (await metadata()).sort();
    assert.deepEqual(
      discovery,
      [
        'private_key_jwt',
        'client_secret_basic',
        'client_secret_post',
        'tls_client_auth',
        'client_secret_jwt',
      ].sort(),
    );
    const flow = 'Workload methods';
    await api.copyFlow({ flow: source, newName: flow });
    const bind = (alias) => admin.realms.update({ realm }, { clientAuthenticationFlow: alias });
    const set = async (method, requirement) => {
      const step = (await list(flow)).find((s) => s.providerId === method);
      await api.updateExecution({ flow }, { ...step, requirement });
    };
    const secret = randomUUID();
    const clientId = 'service';
    await admin.clients.create({
      clientId,
      serviceAccountsEnabled: true,
      secret,
      attributes: { 'oauth2.device.authorization.grant.enabled': 'true' },
    });
    await admin.clients.create({
      clientId: 'public-app',
      directAccessGrantsEnabled: true,
      publicClient: true,
    });
    const jwt = await credential(false),
      shared = await credential(true);
    for (const method of [jwt, shared])
      await admin.clients.create({
        clientId: method.method,
        clientAuthenticatorType: method.provider,
        secret: method.secret,
        attributes: method.attributes,
        serviceAccountsEnabled: true,
      });
    const grant_type = 'client_credentials';
    const service = () => post(root + 'token', { grant_type, client_id: clientId, client_secret: secret });
    const basic = () =>
      post(
        root + 'token',
        { grant_type },
        { authorization: 'Basic ' + Buffer.from(clientId + ':' + secret).toString('base64') },
      );
    const interactive = () =>
      post(root + 'token', { grant_type: 'password', client_id: 'public-app', username: 'alice', password });
    const signed = async (method) =>
      post(root + 'token', { grant_type, ...(await method.assertion(issuer, method.method)) });
    const matrix = async (label, allowed) => {
      const responses = await Promise.all([service(), basic(), interactive(), signed(jwt), signed(shared)]);
      for (const [i, r] of responses.entries()) {
        const body = await r.json();
        const name =
          label + ' ' + ['form secret', 'Basic', 'public client', 'private key JWT', 'shared secret JWT'][i];
        if (allowed.includes(i)) {
          assert.equal(r.status, 200, name);
          assert.ok(body.access_token, name);
        } else assert.deepEqual([r.status, body.error], [401, 'invalid_client'], name);
      }
    };
    await matrix('Default', [0, 1, 2, 3, 4]);
    const token = (await (await service()).json()).access_token;
    await set('client-secret', 'DISABLED');
    await bind(flow);
    assert.deepEqual(await usage(flow), { type: 'DEFAULT', values: [flow] });
    assert.ok(!(await usage(source)));
    await matrix('Secret disabled', [3, 4]);
    assert.deepEqual((await metadata()).sort(), discovery);
    for (const [endpoint, fields] of [
      ['token/introspect', { token }],
      ['revoke', { token }],
      ['auth/device', { scope: 'openid' }],
      ['ext/par/request', { response_type: 'code', redirect_uri: 'https://app.example.org/auth' }],
    ]) {
      const response = await post(root + endpoint, { client_id: clientId, client_secret: secret, ...fields });
      assert.deepEqual(
        [response.status, (await response.json()).error],
        [401, endpoint === 'ext/par/request' ? 'invalid_request' : 'invalid_client'],
        endpoint,
      );
    }
    await set('client-jwt', 'REQUIRED');
    await matrix('Required private', [3]);
    await set('client-secret-jwt', 'REQUIRED');
    await matrix('Two required', [3]);
    const second = (await list(flow)).find((s) => s.providerId === 'client-secret-jwt');
    await api.raisePriorityExecution({ id: second.id });
    await matrix('Reordered', [4]);
    for (const step of await list(flow)) await set(step.providerId, 'DISABLED');
    await matrix('All disabled', []);
    await bind(source);
    const custom = 'Single method';
    const created = await api.createFlow({
      alias: custom,
      topLevel: true,
      builtIn: false,
      providerId: 'client-flow',
      description: 'Single authenticator',
    });
    await api.addExecutionToFlow({ flow: custom, provider: 'client-secret' });
    const [added] = await list(custom);
    assert.deepEqual(
      [added.requirement, added.priority, (await api.getFlow({ flowId: created.id })).providerId],
      ['DISABLED', 0, 'client-flow'],
    );
    await api.updateExecution({ flow: custom }, { ...added, requirement: 'REQUIRED' });
    await bind(custom);
    const alias = 'Renamed method';
    await api.updateFlow({ flowId: created.id }, { ...(await api.getFlow({ flowId: created.id })), alias });
    assert.equal((await admin.realms.findOne({ realm })).clientAuthenticationFlow, alias);
    await matrix('Created', [0, 1, 2]);
    await bind(source);
    await matrix('Restored', [0, 1, 2, 3, 4]);
    await api.deleteFlow({ flowId: created.id });
    console.log(
      'Realm client authentication passed for five credential presentations and eight flow configurations.',
    );
    assert.equal((await admin.realms.findOne({ realm })).clientAuthenticationFlow, source);
  } finally {
    await admin.realms.del({ realm });
  }
}
