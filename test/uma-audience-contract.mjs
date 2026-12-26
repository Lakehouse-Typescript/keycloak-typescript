import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { decodeJwt, createRemoteJWKSet, jwtVerify } from 'jose';
import { masterAdmin, post } from './fixture.mjs';
import { rotationFixture } from './refresh-rotation-contract.mjs';
import { audienceMapper } from './exchange.mjs';
import { fixedClaim } from './lightweight-contract.mjs';

const names = (value) => [value ?? []].flat().sort();
export async function umaAudienceContract(base, username, password) {
  const admin = await masterAdmin(base, username, password),
    realm = 'audience-' + randomUUID();
  try {
    const { login, grant, renew, share, issuer, root, client_id, client_secret, c, resource } =
      await rotationFixture(admin, realm);
    const [portal] = await admin.clients.find({ clientId: 'portal' });
    const add = (client, mapper) => admin.clients.addProtocolMapper({ id: client.id }, mapper);
    const inspect = async (g) => {
      const res = await post(root + 'token/introspect', {
        client_id,
        client_secret,
        token: g.access_token,
        token_type_hint: 'requesting_party_token',
      });
      assert.equal(res.status, 200);
      return res.json();
    };
    const keys = createRemoteJWKSet(new URL(root + 'certs'));
    const verify = async (g) => (await jwtVerify(g.access_token, keys, { issuer })).payload;
    const claim = (name) => fixedClaim(name, { 'access.token.claim': 'true' });
    await add(portal, claim('application_only'));
    await add(c, claim('resource_only'));
    const original = await login(),
      first = await grant(original),
      next = await renew(first);
    const initial = await verify(first),
      renewed = await verify(next);
    assert.equal(initial.azp, 'portal');
    assert.equal(initial.aud, 'reports');
    assert.equal(initial.resource_only, 'resource_only-value');
    assert.equal(initial.application_only, undefined);
    assert.equal(initial.scope.split(' ').includes('openid'), false);
    assert.equal(renewed.azp, 'portal');
    assert.equal(renewed.resource_only, undefined);
    assert.equal(renewed.application_only, 'application_only-value');
    assert.deepEqual(renewed.authorization, initial.authorization);
    assert.deepEqual(names(renewed.aud), ['account']);
    assert.equal(renewed.scope.split(' ').includes('openid'), false);
    assert.deepEqual(names(decodeJwt(first.refresh_token).aud_x), ['account']);
    assert.deepEqual(names(decodeJwt(next.refresh_token).aud_x), ['account']);
    assert.equal((await inspect(first)).permissions[0].resource_id, resource);
    assert.deepEqual(await inspect(next), { active: false });
    const upgraded = await grant(original, 'edit', { rpt: next.access_token });
    assert.equal(upgraded.upgraded, true);
    assert.deepEqual((await verify(upgraded)).authorization.permissions[0].scopes.sort(), ['edit', 'view']);
    await share(['edit']);
    const narrowed = await grant(original, 'edit', { rpt: first.access_token });
    assert.equal(narrowed.upgraded, false);
    assert.deepEqual((await verify(narrowed)).authorization.permissions[0].scopes, ['edit']);
    await share(['view', 'edit']);
    await add(portal, audienceMapper('reports'));
    const mapped = await renew(next);
    const clients = ['account', 'reports'];
    assert.deepEqual(names((await verify(mapped)).aud), clients);
    assert.deepEqual(names(decodeJwt(mapped.refresh_token).aud_x), clients);
    const meta = await inspect(mapped);
    assert.equal(meta.active, true);
    assert.deepEqual(names(meta.aud), clients);
    assert.deepEqual(meta.permissions[0].resource_scopes, ['view']);
    assert.equal(meta.application_only, undefined);
    const plain = await inspect(await login());
    assert.equal(plain.active, true);
    assert.equal(plain.permissions, undefined);
    await admin.clients.create({ clientId: 'billing' });
    await add(c, audienceMapper('billing'));
    const without = await grant(original);
    assert.equal((await verify(without)).aud, 'reports');
    assert.deepEqual(names(decodeJwt(without.refresh_token).aud_x), ['account', 'billing']);
    await add(c, audienceMapper('reports'));
    const multi = await grant(original);
    assert.deepEqual(names((await verify(multi)).aud), ['account', 'billing', 'reports']);
    assert.deepEqual(names((await inspect(multi)).aud), ['account', 'billing', 'reports']);
    assert.equal((await grant(original, 'edit', { rpt: multi.access_token })).upgraded, true);
    return 'Resource and application mappers, renewed audiences, introspection and incremental permissions passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
