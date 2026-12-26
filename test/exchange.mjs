import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { post } from './fixture.mjs';
const prefix = 'urn:ietf:params:oauth:token-type:';
const access = prefix + 'access_token';
export function audienceMapper(clientId) {
  return {
    name: 'aud-' + clientId,
    protocol: 'openid-connect',
    protocolMapper: 'oidc-audience-mapper',
    config: { 'included.client.audience': clientId, 'access.token.claim': 'true' },
  };
}
export async function exchangeContract(admin, issuer, id, password) {
  const endpoint = issuer + '/protocol/openid-connect/token';
  const keys = createRemoteJWKSet(new URL(issuer + '/protocol/openid-connect/certs'));
  const verify = async (value) => (await jwtVerify(value, keys, { issuer, algorithms: ['RS256'] })).payload;
  const secret = randomUUID();
  for (const clientId of ['warehouse', 'catalog']) await admin.clients.create({ clientId, enabled: true });
  await admin.clients.create({
    clientId: 'gateway',
    enabled: true,
    publicClient: false,
    secret,
    attributes: { 'standard.token.exchange.enabled': 'true' },
    protocolMappers: ['warehouse', 'catalog'].map(audienceMapper),
  });
  await admin.clients.create({
    clientId: 'terminal',
    enabled: true,
    publicClient: true,
    directAccessGrantsEnabled: true,
    protocolMappers: [audienceMapper('gateway')],
  });
  const initial = await post(endpoint, {
    client_id: 'terminal',
    grant_type: 'password',
    username: 'alice',
    password,
    scope: 'openid',
  });
  assert.equal(initial.status, 200);
  const { access_token: subject_token } = await initial.json();
  const subject = await verify(subject_token);
  const request = async (targets, type = access) => {
    const body = new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      client_id: 'gateway',
      client_secret: secret,
      subject_token,
      subject_token_type: access,
      requested_token_type: type,
      scope: 'openid',
    });
    for (const target of targets) body.append('audience', target);
    const result = await post(endpoint, body);
    const data = await result.json();
    assert.equal(result.status, 200, data.error_description);
    assert.equal(data.issued_token_type, type);
    assert.equal(data.refresh_token, undefined);
    const token = await verify(data.access_token);
    assert.equal(token.sub, id);
    assert.equal(token.azp, 'gateway');
    assert.equal(token.sid, subject.sid);
    return token;
  };
  assert.equal((await request(['warehouse'])).aud, 'warehouse');
  assert.deepEqual([...(await request(['warehouse', 'catalog'])).aud].sort(), ['catalog', 'warehouse']);
  const identity = await request(['warehouse'], prefix + 'id_token');
  assert.equal(identity.aud, 'gateway');
  assert.equal(identity.typ, 'ID');
}
