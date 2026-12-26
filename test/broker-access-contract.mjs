import { strict as assert } from 'node:assert';

export async function accessSetup(admin, alias, saml = false) {
  const { id } = await admin.clients.create({ clientId: 'office.app' });
  await admin.clients.createRole({ id, name: 'reader' });
  const parent = await admin.groups.create({ name: 'Staff' });
  await admin.groups.createChildGroup({ id: parent.id }, { name: 'West' });
  await admin.groups.create({ name: 'Everyone' });
  const roles = [
    'visitor',
    'current',
    'alumni',
    'shared',
    ...(saml ? [] : ['upstream', 'upstream-client', 'from-claims']),
  ];
  for (const name of roles) await admin.roles.create({ name });
  let index = 0;
  const add = (identityProviderMapper, config) =>
    admin.identityProviders.createMapper({
      alias,
      identityProviderMapper: {
        identityProviderAlias: alias,
        identityProviderMapper,
        name: 'Membership ' + ++index,
        config: { syncMode: 'FORCE', ...config },
      },
    });
  await add('oidc-hardcoded-role-idp-mapper', { role: 'visitor' });
  await add('oidc-hardcoded-group-idp-mapper', { group: '/Everyone' });
  const simple = saml ? 'saml-role-idp-mapper' : 'oidc-role-idp-mapper';
  const advanced = saml ? 'saml-advanced-' : 'oidc-advanced-';
  const first = saml ? 'A' : 'River';
  const condition = saml
    ? { 'attribute.name': 'given', 'attribute.friendly.name': 'first', 'attribute.value': first }
    : { claim: 'given_name', 'claim.value': first };
  const multiple = {
    [saml ? 'attributes' : 'claims']: JSON.stringify([
      { key: saml ? 'first' : 'given_name', value: first },
      { key: saml ? 'mail' : 'email', value: '.+@example[.]org' },
    ]),
    [saml ? 'are.attribute.values.regex' : 'are.claim.values.regex']: 'true',
  };
  await add(simple, { role: 'current', ...condition });
  await add(simple, { role: 'alumni', ...condition, syncMode: 'IMPORT' });
  await add(simple, { role: 'shared', ...condition });
  await add(simple, {
    role: 'shared',
    ...(saml
      ? { 'attribute.name': 'mail', 'attribute.value': 'alice@example.org' }
      : { claim: 'email', 'claim.value': 'river@example.org' }),
  });
  await add(advanced + 'role-idp-mapper', { role: 'office.app.reader', ...multiple });
  await add(advanced + 'group-idp-mapper', { group: '/Staff/West', ...multiple });
  if (!saml) {
    await add(simple, { role: 'from-claims', claim: 'realm_access.roles', 'claim.value': 'member' });
    await add('keycloak-oidc-role-to-role-idp-mapper', { role: 'upstream', 'external.role': 'member' });
    await add('keycloak-oidc-role-to-role-idp-mapper', {
      role: 'upstream-client',
      'external.role': 'broker-client.editor',
    });
  }
  return async (user, returning) => {
    const realms = (await admin.users.listRealmRoleMappings({ id: user }))
      .map((r) => r.name)
      .filter((name) => roles.includes(name));
    assert.deepEqual(
      realms.sort(),
      roles
        .filter(
          (name) => !returning || !['current', 'upstream', 'upstream-client', 'from-claims'].includes(name),
        )
        .sort(),
    );
    const clients = await admin.users.listClientRoleMappings({ id: user, clientUniqueId: id });
    assert.deepEqual(
      clients.map((r) => r.name),
      returning ? [] : ['reader'],
    );
    assert.deepEqual(
      (await admin.users.listGroups({ id: user })).map((g) => g.path).sort(),
      returning ? ['/Everyone'] : ['/Everyone', '/Staff/West'],
    );
  };
}
