import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { mapperTypes } from '../dist/claims/mapper-metadata.js';
import { masterAdmin } from './fixture.mjs';
import { claimsFixture, mapper } from './requested-claims-contract.mjs';

function catalog(providers) {
  return Object.fromEntries(
    providers.map(({ id, name, priority, properties }) => [
      id,
      {
        name,
        priority,
        fields: Object.fromEntries(
          properties.map((p) => [
            p.name,
            { type: p.type, defaultValue: p.defaultValue ?? null, options: p.options ?? [] },
          ]),
        ),
      },
    ]),
  );
}
const attribute = (source, name, aggregate = false) =>
  mapper(
    'usermodel-attribute',
    {
      'user.attribute': source,
      'claim.name': name,
      'jsonType.label': 'String',
      'id.token.claim': 'true',
      'access.token.claim': 'true',
      'userinfo.token.claim': 'true',
      'aggregate.attrs': String(aggregate),
      multivalued: 'true',
    },
    name,
  );
export async function catalogContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const providers = (await admin.serverInfo.find()).protocolMapperTypes['openid-connect'];
  assert.equal(providers.length, 25);
  assert.deepEqual(catalog(providers), catalog(mapperTypes['openid-connect']));
  const realm = 'catalog-' + randomUUID();
  try {
    const { alice, login, renew, info, app } = await claimsFixture(admin, realm, [
      attribute('region', 'regions', true),
      attribute('region', 'nearest'),
      attribute('team', 'inherited'),
    ]);
    const parent = await admin.groups.create({
      name: 'parent',
      attributes: { region: ['north', 'west'], team: ['support'] },
    });
    const child = await admin.groups.createChildGroup(
      { id: parent.id },
      { name: 'child', attributes: { region: ['east', 'north'] } },
    );
    await admin.users.addToGroup({ id: alice.id, groupId: child.id });
    const preview = () =>
      admin.clients.evaluateGenerateAccessToken({ id: app.id, userId: alice.id, scope: 'openid' });
    const before = await preview();
    assert.deepEqual(new Set(before.regions), new Set(['north', 'west', 'east']));
    assert.deepEqual(new Set(before.nearest), new Set(['north', 'east']));
    assert.deepEqual(before.inherited, ['support']);
    await admin.users.updateProfile({
      ...(await admin.users.getProfile()),
      unmanagedAttributePolicy: 'ENABLED',
    });
    await admin.users.update(
      { id: alice.id },
      { firstName: 'A', lastName: 'B', email: 'alice@example.org', attributes: { region: ['south'] } },
    );
    const { tokens } = await login();
    for (const claims of [
      decodeJwt(tokens.access_token),
      decodeJwt(tokens.id_token),
      await info(tokens),
      await preview(),
    ]) {
      assert.deepEqual(claims.nearest, ['south']);
      assert.deepEqual(claims.inherited, ['support']);
      assert.deepEqual(claims.regions.sort(), ['east', 'north', 'south', 'west']);
    }
    await admin.users.delFromGroup({ id: alice.id, groupId: child.id });
    const refreshed = await renew(tokens);
    for (const claims of [decodeJwt(refreshed.id_token), await info(tokens)]) {
      assert.equal(claims.inherited, undefined);
      assert.deepEqual(claims.regions, ['south']);
    }
    return 'OIDC provider catalog, user attribute precedence and group inheritance passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
