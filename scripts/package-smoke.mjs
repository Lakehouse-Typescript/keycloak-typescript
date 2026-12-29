import { certificates, fingerprint, tlsRequest } from './mtls-fixture.mjs';
import { createKeycloakServer } from 'keycloak-protocol';
import { randomUUID, createPrivateKey } from 'node:crypto';
import { calculateJwkThumbprint, generateKeyPair, exportJWK, decodeJwt, SignJWT } from 'jose';
import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
for (const [type, driver] of [
  ['postgres', 'pg'],
  ['mysql', 'mysql2'],
]) {
  assert.throws(() => import.meta.resolve(driver), { code: 'ERR_MODULE_NOT_FOUND' });
  await assert.rejects(
    createKeycloakServer({ storage: { type, url: `${type}://127.0.0.1/local` } }),
    new RegExp(`npm install ${driver}`),
  );
}

const bootstrapAdmin = { username: 'admin', password: randomUUID() };
const server = await createKeycloakServer({
  port: 0,
  bootstrapAdmin,
  management: { port: 0, metrics: { userEvents: true } },
});
try {
  const base = await server.listen();
  const doc = await (await fetch(base + '/realms/master/.well-known/openid-configuration')).json();
  assert.equal(doc.issuer, base + '/realms/master');
  assert.ok(doc.subject_types_supported.includes('pairwise'));
  const descriptor = await (await fetch(doc.issuer + '/protocol/saml/descriptor')).text();
  assert.ok(descriptor.includes('X509Certificate'));
  assert.ok(doc.id_token_encryption_alg_values_supported.includes('RSA-OAEP-256'));
  const login = await fetch(doc.token_endpoint, {
    method: 'POST',
    body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', ...bootstrapAdmin }),
  });
  assert.equal(login.status, 200);
  assert.equal((await fetch(base + '/metrics')).status, 404);
  assert.equal((await fetch(server.managementAddress + '/health/ready')).status, 200);
  const monitoring = await (await fetch(server.managementAddress + '/metrics')).text();
  assert.match(monitoring, /^keycloak_user_events_total\{.*event="login".*\} 1$/m);
  assert.ok(!monitoring.includes(bootstrapAdmin.password));
  const headers = {
    authorization: 'Bearer ' + (await login.json()).access_token,
    'content-type': 'application/json',
  };
  const profile = base + '/admin/realms/master/users/profile';
  const config = await (await fetch(profile, { headers })).json();
  config.attributes.push({ name: 'office', permissions: { view: ['admin'], edit: ['admin'] } });
  assert.equal((await fetch(profile, { method: 'PUT', headers, body: JSON.stringify(config) })).status, 200);
  const metadata = await (await fetch(profile + '/metadata', { headers })).json();
  assert.equal(metadata.attributes.at(-1).name, 'office');
  const realmUrl = base + '/admin/realms/master';
  const client_id = 'signed-service';
  const service = await fetch(realmUrl + '/clients', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      clientId: client_id,
      serviceAccountsEnabled: true,
      clientAuthenticatorType: 'client-jwt',
      attributes: { 'token.endpoint.auth.signing.alg': 'RS256' },
    }),
  });
  assert.equal(service.status, 201);
  const generated = await fetch(service.headers.get('location') + '/certificates/jwt.credential/generate', {
    method: 'POST',
    headers,
    body: '{}',
  });
  assert.equal(generated.status, 200);
  const { privateKey } = await generated.json();
  const key = createPrivateKey({ key: Buffer.from(privateKey, 'base64'), format: 'der', type: 'pkcs1' });
  const assertion = await new SignJWT()
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuer(client_id)
    .setSubject(client_id)
    .setAudience(doc.issuer)
    .setJti(randomUUID())
    .setIssuedAt()
    .setExpirationTime('60s')
    .sign(key);
  const dpopKeys = await generateKeyPair('ES256');
  const jwk = await exportJWK(dpopKeys.publicKey);
  const proof = await new SignJWT({ htu: doc.token_endpoint, htm: 'POST' })
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk })
    .setIssuedAt()
    .setJti(randomUUID())
    .sign(dpopKeys.privateKey);
  const serviceGrant = () =>
    fetch(doc.token_endpoint, {
      method: 'POST',
      headers: { DPoP: proof },
      body: new URLSearchParams({
        client_id,
        grant_type: 'client_credentials',
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: assertion,
      }),
    });
  const issued = await serviceGrant();
  assert.equal(issued.status, 200);
  const signed = await issued.json();
  assert.equal(signed.token_type, 'DPoP');
  assert.equal(decodeJwt(signed.access_token).cnf.jkt, await calculateJwkThumbprint(jwk));
  assert.equal((await serviceGrant()).status, 400);
  const workflow = await fetch(realmUrl + '/workflows', {
    method: 'POST',
    headers: { ...headers, 'content-type': 'application/yaml' },
    body: 'name: Check package\nenabled: false\nsteps:\n  - uses: disable-client\n    after: 30d',
  });
  assert.equal(workflow.status, 201);
  const savedWorkflow = await (await fetch(workflow.headers.get('location'), { headers })).json();
  assert.equal(savedWorkflow.steps[0].after, '30d');
  assert.equal((await fetch(workflow.headers.get('location'), { method: 'DELETE', headers })).status, 204);
  assert.equal(await server.runWorkflows(), 0);
  const discovered = await fetch(realmUrl + '/identity-provider/import-config', {
    method: 'POST',
    headers,
    body: JSON.stringify({ providerId: 'oidc', fromUrl: doc.issuer + '/.well-known/openid-configuration' }),
  });
  assert.equal(discovered.status, 200);
  assert.equal((await discovered.json()).jwksUrl, doc.jwks_uri);
  const ticket = await fetch(realmUrl + '/clients-initial-access', {
    method: 'POST',
    headers,
    body: JSON.stringify({ count: 1, expiration: 60 }),
  });
  assert.equal(ticket.status, 201);
  const app = await fetch(doc.registration_endpoint, {
    method: 'POST',
    headers: { ...headers, authorization: 'Bearer ' + (await ticket.json()).token },
    body: JSON.stringify({
      client_name: 'Package registration',
      subject_type: 'pairwise',
      token_endpoint_auth_method: 'none',
      redirect_uris: ['https://app.example.org/callback'],
    }),
  });
  assert.equal(app.status, 201);
  const registration = await app.json();
  assert.equal(registration.subject_type, 'pairwise');
  assert.ok(!JSON.stringify(registration).includes('pairwiseSubAlgorithmSalt'));
  assert.equal(
    (
      await fetch(registration.registration_client_uri, {
        method: 'DELETE',
        headers: { authorization: 'Bearer ' + registration.registration_access_token },
      })
    ).status,
    204,
  );
  const profiles = realmUrl + '/client-policies/profiles';
  const policies = realmUrl + '/client-policies/policies';
  const savePolicy = async (url, data) =>
    assert.equal((await fetch(url, { method: 'PUT', headers, body: JSON.stringify(data) })).status, 204);
  await savePolicy(profiles, {
    profiles: [
      { name: 'Web', executors: [{ executor: 'pkce-enforcer', configuration: { 'auto-configure': true } }] },
    ],
  });
  await savePolicy(policies, {
    policies: [
      {
        name: 'Require PKCE',
        enabled: true,
        profiles: ['Web'],
        conditions: [{ condition: 'any-client', configuration: {} }],
      },
    ],
  });
  const imported = await fetch(realmUrl + '/partialImport', {
    headers,
    method: 'POST',
    body: JSON.stringify({ groups: [{ name: 'Visitors', path: '/Visitors' }] }),
  });
  assert.equal(imported.status, 200);
  assert.equal((await imported.json()).added, 1);
  const snapshot = await fetch(realmUrl + '/partial-export?exportGroupsAndRoles=true', {
    headers,
    method: 'POST',
    body: '{}',
  });
  assert.equal(snapshot.status, 200);
  const exported = await snapshot.json();
  assert.equal(exported.groups[0].path, '/Visitors');
  assert.equal(exported.users, undefined);
  const clients = base + '/admin/realms/master/clients';
  const created = await fetch(clients, {
    method: 'POST',
    headers,
    body: JSON.stringify({ clientId: 'package-test', consentRequired: true }),
  });
  assert.equal(created.status, 201);
  const provisioned = await (await fetch(created.headers.get('location'), { headers })).json();
  assert.equal(provisioned.attributes['pkce.code.challenge.method'], 'S256');
  const scopes = await (
    await fetch(created.headers.get('location') + '/default-client-scopes', { headers })
  ).json();
  const email = scopes.find((s) => s.name === 'email');
  const [subject] = await (
    await fetch(base + '/admin/realms/master/users?username=admin&exact=true', { headers })
  ).json();
  const evaluation = created.headers.get('location') + '/evaluate-scopes/';
  const mappers = await (await fetch(evaluation + 'protocol-mappers', { headers })).json();
  assert.ok(mappers.some((m) => m.containerId === email.id && m.mapperName === 'email'));
  const preview = await fetch(
    evaluation + 'generate-example-access-token?scope=openid&userId=' + subject.id,
    { headers },
  );
  assert.equal(preview.status, 200);
  const example = await preview.json();
  assert.equal(example.sub, subject.id);
  assert.equal(example.preferred_username, bootstrapAdmin.username);
  assert.equal(example.azp, 'package-test');
  assert.equal(example.typ, 'Bearer');
  const count = await fetch(created.headers.get('location') + '/session-count', { headers });
  assert.equal((await count.json()).count, 0);
  const consent = doc.issuer + '/account/applications/package-test/consent';
  const saved = await fetch(consent, {
    method: 'POST',
    headers,
    body: JSON.stringify({ grantedScopes: [{ id: email.id }] }),
  });
  assert.equal(saved.status, 200);
  assert.equal((await saved.json()).grantedScopes[0].displayText, 'Email address');
  const revoked = await fetch(consent, {
    method: 'DELETE',
    headers: { authorization: headers.authorization },
  });
  assert.equal(revoked.status, 204);
  const grant = (fields) =>
    fetch(doc.token_endpoint, {
      method: 'POST',
      body: new URLSearchParams({ client_id: 'admin-cli', ...fields }),
    });
  const offline = await grant({ grant_type: 'password', ...bootstrapAdmin, scope: 'openid offline_access' });
  assert.equal(offline.status, 200);
  const { refresh_token } = await offline.json();
  const renewal = await grant({ grant_type: 'refresh_token', refresh_token });
  assert.equal(renewal.status, 200);
  assert.ok((await renewal.json()).scope.split(' ').includes('offline_access'));
  const download = await fetch(
    created.headers.get('location') + '/certificates/jwt.credential/generate-and-download',
    {
      method: 'POST',
      headers,
      body: JSON.stringify({
        format: 'PKCS12',
        keySize: 2048,
        storePassword: randomUUID(),
        keyPassword: randomUUID(),
      }),
    },
  );
  assert.equal(download.status, 200);
  assert.equal(download.headers.get('content-type'), 'application/octet-stream');
  assert.ok((await download.arrayBuffer()).byteLength > 1024);
} finally {
  await server.close();
}
const certs = await certificates();
try {
  const app = await createKeycloakServer({
    port: 0,
    bootstrapAdmin,
    https: { ...certs.server, ca: certs.ca },
  });
  try {
    const base = await app.listen();
    const token = base + '/realms/master/protocol/openid-connect/token';
    const login = await tlsRequest(certs.ca, token, undefined, {
      ...bootstrapAdmin,
      client_id: 'admin-cli',
      grant_type: 'password',
    });
    assert.equal(login.status, 200);
    const client_id = 'packaged-worker';
    const registered = await tlsRequest(
      certs.ca,
      base + '/admin/realms/master/clients',
      undefined,
      JSON.stringify({
        clientId: client_id,
        clientAuthenticatorType: 'client-x509',
        serviceAccountsEnabled: true,
        redirectUris: ['https://worker.example.org/finish'],
        protocolMappers: [
          {
            name: 'private subject',
            protocol: 'openid-connect',
            protocolMapper: 'oidc-sha256-pairwise-sub-mapper',
            config: {},
          },

          {
            name: 'worker audience',
            protocol: 'openid-connect',
            protocolMapper: 'oidc-audience-mapper',
            config: { 'included.client.audience': client_id, 'introspection.token.claim': 'true' },
          },
        ],
        attributes: {
          'x509.subjectdn': 'CN=Worker,OU=Services,O=Example',
          'x509.casubjectdn': 'CN=Test CA,O=Example',
          'x509.allow.regex.pattern.comparison': 'false',
          'tls.client.certificate.bound.access.tokens': 'true',
          'client.use.lightweight.access.token.enabled': 'true',
          'client.introspection.response.allow.jwt.claim.enabled': 'true',
        },
      }),
      { 'content-type': 'application/json', authorization: 'Bearer ' + login.json().access_token },
    );
    assert.equal(registered.status, 201);
    const grant = await tlsRequest(certs.ca, token, certs.chain, {
      client_id,
      grant_type: 'client_credentials',
    });
    assert.equal(grant.status, 200);
    const access = decodeJwt(grant.json().access_token);
    assert.equal(access.cnf['x5t#S256'], fingerprint(certs.chain));
    assert.equal(access.sid, undefined);
    assert.equal(access.aud, undefined);
    const info = await tlsRequest(
      certs.ca,
      token + '/introspect',
      certs.chain,
      { client_id, token: grant.json().access_token },
      { accept: 'application/jwt' },
    );
    assert.equal(info.status, 200);
    assert.equal(info.json().active, true);
    const expanded = decodeJwt(info.json().jwt);
    assert.match(access.sub, /^[0-9a-f]{8}-[0-9a-f]{4}-3/);
    assert.equal(expanded.sub, access.sub);
    assert.equal(expanded.jti, access.jti);
    assert.deepEqual(expanded.cnf, access.cnf);
    assert.ok([expanded.aud].flat().includes(client_id));
  } finally {
    await app.close();
  }
} finally {
  await certs.cleanup();
}
for (let i = 0; i < 2; i++) {
  const child = spawn('./node_modules/.bin/keycloak-typescript', [], {
    env: {
      ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('KC_'))),
      KC_HTTP_PORT: '0',
      KC_FEATURES: i ? 'client-types:v1,admin-fine-grained-authz:v1' : '',
      ...(i
        ? {}
        : {
            KC_BOOTSTRAP_ADMIN_USERNAME: bootstrapAdmin.username,
            KC_BOOTSTRAP_ADMIN_PASSWORD: bootstrapAdmin.password,
          }),
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  try {
    const [line] = await once(createInterface({ input: child.stdout }), 'line', {
      signal: AbortSignal.timeout(15000),
    });
    const base = line.replace('Listening on ', '');
    assert.equal((await fetch(base + '/health/ready')).status, 200);
    const r = await fetch(base + '/realms/master/protocol/openid-connect/token', {
      method: 'POST',
      body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', ...bootstrapAdmin }),
    });
    assert.equal(r.status, 200);
    const access = (await r.json()).access_token;
    assert.ok(access);
    const catalog = await fetch(base + '/admin/realms/master/client-types', {
      headers: { authorization: 'Bearer ' + access },
    });
    assert.equal(catalog.status, i ? 200 : 501);
    const permissions = await fetch(base + '/admin/realms/master/users-management-permissions', {
      headers: { authorization: 'Bearer ' + access },
    });
    assert.equal(permissions.status, i ? 200 : 501);
    if (i) assert.deepEqual(await permissions.json(), { enabled: false });
    if (i) assert.ok((await catalog.json())['global-client-types'].some((t) => t.name === 'service-account'));
  } finally {
    if (child.exitCode === null) {
      child.kill('SIGTERM');
      await once(child, 'exit');
    }
  }
}
console.log(
  'Clean npm install, embedded discovery, management probes, event metrics, signed service authentication, mutual TLS, pairwise subjects, lightweight tokens, signed introspection, DPoP, scope evaluation, application consent, offline renewal, PKCS12 export, CLI feature selection, bootstrap and restart passed',
);
