import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { randomUUID, X509Certificate, createPrivateKey, createHash } from 'node:crypto';
import { importX509, jwtVerify } from 'jose';
import { Secret } from 'otpauth';
import { unzipSync } from 'fflate';
import { parse } from 'yaml';
import { tenant } from './fixture.mjs';
import { checkRegistry } from './docker-registry.mjs';

export async function dockerContract(admin, java = false) {
  const realm = 'registry-' + randomUUID();
  const { password, id } = await tenant(admin, realm);
  try {
    const issuer = admin.baseUrl + '/realms/' + realm;
    const protocol = 'docker-v2',
      service = 'registry.example.org:5000',
      mapper = 'docker-v2-allow-all-mapper';
    const source = (await admin.realms.findOne({ realm })).dockerAuthenticationFlow;
    const info = await admin.serverInfo.find();
    assert.equal(source, 'docker auth');
    assert.equal(info.features.find((f) => f.name === 'DOCKER').enabled, true);
    assert.equal(info.protocolMapperTypes[protocol][0].id, mapper);
    assert.equal(info.builtinProtocolMappers[protocol][0].protocolMapper, mapper);
    const steps = await admin.authenticationManagement.getExecutions({ flow: source });
    assert.deepEqual(
      steps.map((s) => [s.providerId, s.requirement, s.priority, s.configurable]),
      [['docker-http-basic-authenticator', 'REQUIRED', 10, false]],
    );
    const ref = await admin.clients.create({ clientId: service, protocol });
    const client = await admin.clients.findOne(ref);
    assert.equal(client.protocolMappers[0].protocolMapper, mapper);
    assert.deepEqual(client.defaultClientScopes, []);
    const installation = async (provider) => {
      const r = await fetch(
        admin.baseUrl +
          '/admin/realms/' +
          realm +
          '/clients/' +
          ref.id +
          '/installation/providers/' +
          provider,
        { headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
      );
      assert.equal(r.status, 200);
      return r;
    };
    assert.equal(info.clientInstallations[protocol].length, 3);
    const yaml = parse(await (await installation('docker-v2-registry-config-file')).text());
    const normalize = (s) => s.replace('//realms/', '/realms/');
    assert.equal(normalize(yaml.auth.token.realm), issuer + '/protocol/docker-v2/auth');
    assert.equal(normalize(yaml.auth.token.issuer), issuer);
    assert.equal(yaml.auth.token.service, service);
    const vars = await (await installation('docker-v2-variable-override')).text();
    assert.ok(vars.includes('REGISTRY_AUTH_TOKEN_SERVICE=' + service));
    const bundle = await installation('docker-v2-compose-yaml');
    const files = unzipSync(new Uint8Array(await bundle.arrayBuffer()));
    const read = (path) => Buffer.from(files['keycloak-docker-compose-yaml/' + path]).toString();
    const { environment } = parse(read('docker-compose.yaml')).registry;
    assert.equal(environment.REGISTRY_AUTH_TOKEN_ISSUER, issuer);
    assert.equal(environment.REGISTRY_AUTH_TOKEN_SERVICE, service);
    if (!java) {
      const compose = read('compose.yaml');
      assert.deepEqual(parse(compose).services, parse(read('docker-compose.yaml')));
      if (process.env.TEST_COMPOSE_BINARY) {
        execFileSync(process.env.TEST_COMPOSE_BINARY, ['-f', '-', 'config', '-q'], {
          input: compose,
          env: { PATH: process.env.PATH },
        });
        console.log('Compose validated the development manifest.');
      }
    }
    const trust = read('certs/localhost_trust_chain.pem');
    const cert = new X509Certificate(trust);
    const tls = new X509Certificate(read('certs/localhost.crt'));
    const key = createPrivateKey(read('certs/localhost.key'));
    assert.ok(tls.checkPrivateKey(key));
    assert.ok(!cert.checkPrivateKey(key));
    const spki = cert.publicKey.export({ format: 'der', type: 'spki' });
    const kid = Secret.fromHex(createHash('sha256').update(spki).digest('hex').slice(0, 60))
      .base32.match(/.{4}/g)
      .join(':');
    const publicKey = await importX509(cert.toString(), 'RS256');
    const basic = (value) => 'Basic ' + Buffer.from(value).toString('base64');
    const auth = basic('alice:' + password);
    const scope = 'repository:tools/api:pull,push',
      repo = { type: 'repository', name: 'tools/api', actions: ['pull', 'push'] },
      catalog = { type: 'registry', name: 'catalog', actions: ['*'] };
    const send = async (params, status = 200, authorization = auth) => {
      const res = await fetch(issuer + '/protocol/docker-v2/auth?' + new URLSearchParams(params), {
        headers: authorization ? { authorization } : {},
        redirect: 'manual',
      });
      assert.equal(res.status, status);
      const body = await res.json().catch(() => ({}));
      if (status !== 200) assert.equal(body.token, undefined);
      return body;
    };
    const grant = async (params, expected) => {
      const body = await send(params);
      assert.deepEqual(Object.keys(body).sort(), ['expires_in', 'issued_at', 'token']);
      const { payload: p, protectedHeader: h } = await jwtVerify(body.token, publicKey, {
        algorithms: ['RS256'],
        issuer,
        audience: service,
      });
      assert.deepEqual(
        [h.kid, h.typ, p.sub, p.azp, p.typ, p.nbf, p.exp - p.iat, body.expires_in],
        [kid, 'JWT', 'alice', service, 'Bearer', p.iat, 300, 300],
      );
      assert.ok(Number.isFinite(Date.parse(body.issued_at)));
      assert.deepEqual(p.access, expected);
      return body.token;
    };
    await grant({ service, scope }, [repo]);
    await grant({ service, account: 'other' }, []);
    await send({ service, scope }, 400, '');
    for (const [credentials, detail] of [
      ['alice:wrong', [repo]],
      ['unknown:wrong', [{}]],
      ['alice@example.org:' + password, [repo]],
    ]) {
      const body = await send(detail[0].name ? { service, scope } : { service }, 401, basic(credentials));
      assert.deepEqual(body.errors, [
        { code: 'UNAUTHORIZED', message: 'Invalid username or password.', detail },
      ]);
    }
    for (const [params, error] of [
      [{ service, scope: 'broken' }, 'invalid_request'],
      [{ service: 'missing' }, 'invalid_client'],
      [{}, 'invalid_request'],
    ])
      assert.equal((await send(params, 400)).error, error);
    await grant({ service, scope: scope + ' registry:catalog:*' }, [repo, catalog]);
    await grant(
      [
        ['service', service],
        ['scope', scope],
        ['scope', 'registry:catalog:*'],
      ],
      [repo, catalog],
    );
    if (process.env.TEST_REGISTRY_BINARY)
      await checkRegistry(
        process.env.TEST_REGISTRY_BINARY,
        issuer,
        service,
        trust,
        async (scope) => (await send({ service, scope })).token,
        java ? undefined : { cert: read('certs/localhost.crt'), key: read('certs/localhost.key') },
      );
    await admin.clients.delProtocolMapper({ ...ref, mapperId: client.protocolMappers[0].id });
    await grant({ service, scope }, []);
    await admin.clients.addProtocolMapper(ref, {
      protocol,
      protocolMapper: mapper,
      name: 'Allow All',
      config: {},
    });
    await grant({ service, scope }, [repo]);
    assert.equal((await admin.users.listSessions({ id })).length, 0);
    await admin.users.update({ id }, { requiredActions: ['UPDATE_PASSWORD'] });
    await send({ service, scope }, java ? 302 : 401);
    console.log('Docker Registry v2 protocol, installations, authentication and mapper checks passed.');
  } finally {
    await admin.realms.del({ realm });
  }
}
