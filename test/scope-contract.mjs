import { strict as assert } from 'node:assert';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { post } from './fixture.mjs';
import { audienceMapper } from './exchange.mjs';
export async function scopeContract(admin, issuer, password) {
  const endpoint = issuer + '/protocol/openid-connect/';
  const keys = createRemoteJWKSet(new URL(endpoint + 'certs'));
  const { id } = await admin.clients.create({
    clientId: 'viewer',
    enabled: true,
    directAccessGrantsEnabled: true,
    publicClient: true,
  });
  await admin.clients.create({ clientId: 'invoices', enabled: true });
  const { id: clientScopeId } = await admin.clientScopes.create({
    name: 'billing',
    protocol: 'openid-connect',
    attributes: { 'include.in.token.scope': 'true' },
  });
  await admin.clientScopes.addProtocolMapper({ id: clientScopeId }, audienceMapper('invoices'));
  await admin.clientScopes.addProtocolMapper(
    { id: clientScopeId },
    {
      name: 'department',
      protocol: 'openid-connect',
      protocolMapper: 'oidc-hardcoded-claim-mapper',
      config: {
        'claim.name': 'department',
        'claim.value': 'sales',
        'jsonType.label': 'String',
        'access.token.claim': 'true',
        'id.token.claim': 'true',
        'userinfo.token.claim': 'true',
      },
    },
  );
  const mappers = await admin.clientScopes.listProtocolMappers({ id: clientScopeId });
  assert.equal(mappers.length, 2);
  await admin.clients.addOptionalClientScope({ id, clientScopeId });
  assert.ok((await admin.clients.listOptionalClientScopes({ id })).some((s) => s.name === 'billing'));
  const grant = async (scope) => {
    const result = await post(endpoint + 'token', {
      client_id: 'viewer',
      grant_type: 'password',
      username: 'alice',
      password,
      scope,
    });
    assert.equal(result.status, 200);
    const data = await result.json();
    const { payload } = await jwtVerify(data.access_token, keys, { issuer });
    return { payload, data };
  };
  const basic = await grant('openid');
  assert.equal(basic.payload.department, undefined);
  const { payload, data } = await grant('openid billing');
  assert.ok(data.scope.split(' ').includes('billing'));
  assert.ok([payload.aud].flat().includes('invoices'));
  assert.equal(payload.department, 'sales');
  assert.equal((await jwtVerify(data.id_token, keys, { issuer })).payload.department, 'sales');
  const info = await fetch(endpoint + 'userinfo', {
    headers: { authorization: 'Bearer ' + data.access_token },
  });
  assert.equal((await info.json()).department, 'sales');
  await admin.clients.delOptionalClientScope({ id, clientScopeId });
  await admin.clientScopes.del({ id: clientScopeId });
}
