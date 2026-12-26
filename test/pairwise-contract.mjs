import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createRemoteJWKSet, decodeJwt, jwtVerify } from 'jose';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { registrationRequest } from './registration-contract.mjs';
import { light, allowInfo, supportJwt } from './lightweight-contract.mjs';
import { audienceMapper } from './exchange.mjs';

export function privateMapper(config = {}) {
  return {
    name: 'private subject',
    protocol: 'openid-connect',
    protocolMapper: 'oidc-sha256-pairwise-sub-mapper',
    config,
  };
}

export async function pairwiseContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'pair-' + randomUUID(),
    alice = await tenant(admin, realm);
  const issuer = base + '/realms/' + realm,
    root = issuer + '/protocol/openid-connect/';
  const keys = createRemoteJWKSet(new URL(root + 'certs'));
  const verify = async (token) => (await jwtVerify(token, keys, { issuer })).payload;
  const client_secret = randomUUID();
  const issue = async (client_id, fields = {}) => {
    const res = await post(root + 'token', {
      client_id,
      client_secret,
      ...(fields.refresh_token
        ? { grant_type: 'refresh_token' }
        : { grant_type: 'password', username: 'alice', password: alice.password, scope: 'openid email' }),
      ...fields,
    });
    assert.equal(res.status, 200);
    return res.json();
  };
  try {
    const discovery = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
    assert.ok(discovery.subject_types_supported.includes('pairwise'));
    const create = (clientId, redirectUris, config, attributes = {}) =>
      admin.clients.create({
        clientId,
        secret: client_secret,
        redirectUris,
        directAccessGrantsEnabled: true,
        attributes,
        protocolMappers: [privateMapper(config), audienceMapper('api')],
      });
    await admin.clients.create({
      clientId: 'api',
      secret: client_secret,
      attributes: { [supportJwt]: 'true' },
    });
    const redirect = 'https://app.example.org/finish',
      other = 'https://other.example.org/finish';
    for (const uris of [[], [redirect, other]])
      await assert.rejects(create('invalid', uris), (e) => e.response?.status === 400);
    const config = { pairwiseSubAlgorithmSalt: randomUUID() };
    const ref = await create('one', [redirect, 'https://app.example.org:4443/callback'], config);
    const pair = await issue('one');
    const subject = (await verify(pair.id_token)).sub;
    assert.match(subject, /^[0-9a-f]{8}-[0-9a-f]{4}-3[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    assert.notEqual(subject, alice.id);
    for (const grant of [pair, await issue('one', { refresh_token: pair.refresh_token })]) {
      assert.equal((await verify(grant.access_token)).sub, subject);
      assert.equal((await verify(grant.id_token)).sub, subject);
      assert.equal(decodeJwt(grant.refresh_token).sub, subject);
      const info = await (
        await fetch(root + 'userinfo', { headers: { authorization: 'Bearer ' + grant.access_token } })
      ).json();
      assert.equal(info.sub, subject);
      assert.equal(info.email, 'alice@example.org');
      const meta = await (
        await post(
          root + 'token/introspect',
          { client_id: 'api', client_secret, token: grant.access_token },
          { accept: 'application/jwt' },
        )
      ).json();
      assert.equal(meta.active, true);
      assert.equal(meta.sub, subject);
      assert.equal((await verify(meta.jwt)).sub, subject);
    }
    const input = { id: ref.id, userId: alice.id, scope: 'openid email' };
    assert.equal((await admin.clients.evaluateGenerateAccessToken(input)).sub, subject);
    assert.equal((await admin.clients.evaluateGenerateIdToken(input)).sub, subject);
    assert.equal((await admin.clients.evaluateGenerateUserInfo(input)).sub, subject);
    await create('two', ['https://app.example.org:9999/return'], config, {
      [light]: 'true',
      [allowInfo]: 'true',
    });
    const compact = await issue('two');
    assert.equal((await verify(compact.access_token)).sub, subject);
    assert.equal((await verify(compact.id_token)).sub, subject);
    await create('case', ['https://APP.example.org/finish'], config);
    assert.notEqual((await verify((await issue('case')).id_token)).sub, subject);
    await create('three', [other], config);
    assert.notEqual((await verify((await issue('three')).id_token)).sub, subject);
    const ref4 = await create('four', [redirect]);
    const mapper = (await admin.clients.findOne(ref4)).protocolMappers.find(
      (m) => m.name === 'private subject',
    );
    assert.ok(mapper.config.pairwiseSubAlgorithmSalt);
    const generated = (await verify((await issue('four')).id_token)).sub;
    assert.notEqual(generated, subject);
    assert.equal((await verify((await issue('four')).id_token)).sub, generated);

    const initial = await admin.realms.createClientsInitialAccess({ realm }, { count: 3, expiration: 300 });
    const url = issuer + '/clients-registrations/openid-connect';
    const register = (redirect_uris) =>
      registrationRequest('POST', url, initial.token, { redirect_uris, subject_type: 'pairwise' });
    const invalid = await register([redirect, other]);
    assert.equal(invalid.status, 400);
    assert.equal(invalid.data.error, 'invalid_client_metadata');
    const response = await register([redirect]);
    assert.equal(response.status, 201);
    let data = response.data;
    const id = data.client_id;
    const readMapper = async () =>
      (await admin.clients.findOne({ id })).protocolMappers?.find(
        (m) => m.protocolMapper === privateMapper().protocolMapper,
      );
    const original = await readMapper();
    assert.ok(original.config.pairwiseSubAlgorithmSalt);
    assert.equal(data.subject_type, 'pairwise');
    for (const subject_type of ['pairwise', 'public']) {
      const changed = await registrationRequest(
        'PUT',
        data.registration_client_uri,
        data.registration_access_token,
        { client_id: id, subject_type, redirect_uris: [redirect], client_name: 'Updated' },
      );
      assert.equal(changed.status, 200);
      data = changed.data;
      assert.equal(data.subject_type, subject_type);
      assert.deepEqual(await readMapper(), subject_type === 'public' ? undefined : original);
    }
    return 'Pairwise subjects, token previews, signed introspection and dynamic registration passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
