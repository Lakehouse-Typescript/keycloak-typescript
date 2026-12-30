import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { usesAccessToken } from '../dist/broker/broker-conditions.js';
import { mappedAccess } from '../dist/broker/broker-access.js';

const p = { providerId: 'keycloak-oidc', config: { syncMode: 'FORCE' } };
const mapper = (identityProviderMapper, config) => ({ identityProviderMapper, config });
const claim = (name, value, syncMode) =>
  mapper('oidc-role-idp-mapper', { role: 'staff', claim: name, 'claim.value': value, syncMode });
const advanced = (items, regex = false) =>
  mapper('oidc-advanced-group-idp-mapper', {
    group: '/Staff',
    claims: JSON.stringify(items),
    'are.claim.values.regex': String(regex),
  });
test('access rules use each verified source in order and limit external roles to Keycloak access tokens', () => {
  const external = mapper('keycloak-oidc-role-to-role-idp-mapper', {
    role: 'reader',
    'external.role': 'office.app.reader',
  });
  const role = { resource_access: { 'office.app': { roles: ['reader'] } } };
  const mappers = [
    claim('office.city', 'Leeds'),
    claim('office.region', 'West'),
    claim('office.local', 'true'),
    external,
  ];
  const data = { office: { city: 'York', region: 'North', local: true }, ...role };
  const id = { office: { city: 'York', region: 'West' }, ...role };
  const access = { office: { city: 'Leeds' } };
  assert.equal(usesAccessToken(p), true);
  assert.equal(usesAccessToken({ ...p, providerId: 'oidc' }), false);
  assert.deepEqual(
    mappedAccess(p, mappers, data, { id, access }).map((d) => d.matches),
    [true, true, true, false],
  );
  assert.equal(mappedAccess(p, [external], data, { id, access: role })[0].matches, true);
  assert.deepEqual(mappedAccess(p, [external], data), []);
  assert.deepEqual(mappedAccess({ ...p, providerId: 'oidc' }, [external], data, { id, access: role }), []);
});
test('advanced conditions require every pair, support repeated keys, and match entire values', () => {
  const data = { staff: { 'site.codes': ['uk-17', 'uk-18'], level: 5, verified: true } };
  const key = 'staff.site\\.codes';
  const conditions = [
    { key, value: 'uk-17' },
    { key, value: 'uk-18' },
    { key: 'staff.level', value: '5' },
    { key: 'staff.verified', value: 'TRUE' },
  ];
  const rules = [
    advanced(conditions),
    advanced([...conditions, { key, value: 'us-19' }]),
    advanced([{ key, value: 'uk-1[78]' }], true),
    advanced([{ key, value: 'uk' }], true),
    advanced([]),
    advanced([{ key: 'missing', value: '.*' }], true),
  ];
  assert.deepEqual(
    mappedAccess(p, rules, data).map((d) => d.matches),
    [true, false, true, false, false, false],
  );
  assert.throws(() => mappedAccess(p, [advanced([{ key, value: '[' }], true)], data), { status: 400 });
});
test('legacy OIDC claims only remove stale roles and explicit overrides supersede inherited mode', () => {
  const rules = ['LEGACY', 'IMPORT', 'INHERIT', undefined, 'FORCE'].map((mode) =>
    claim('active', 'true', mode),
  );
  assert.deepEqual(
    mappedAccess(p, rules, { active: true }).map((d) => d.update),
    [false, false, true, true, true],
  );
  assert.deepEqual(
    mappedAccess(p, rules, { active: false }).map((d) => d.update),
    [true, false, true, true, true],
  );
  assert.deepEqual(
    mappedAccess({ ...p, config: {} }, rules, { active: true }).map((d) => d.update),
    [false, false, false, false, true],
  );
});
test('SAML attribute name and friendly name must refer to the same attribute', () => {
  const attrs = {
    samlAttributes: [
      { name: 'team', friendly: 'department', values: ['east', 'west'] },
      { name: 'site', friendly: 'location', values: ['west'] },
    ],
  };
  const rules = ['department', 'location'].map((friendly) =>
    mapper('saml-role-idp-mapper', {
      role: 'staff',
      'attribute.name': 'team',
      'attribute.friendly.name': friendly,
      'attribute.value': 'west',
    }),
  );
  assert.deepEqual(
    mappedAccess({ ...p, providerId: 'saml' }, rules, attrs).map((d) => d.matches),
    [true, false],
  );
  assert.deepEqual(mappedAccess(p, rules, attrs), []);
});
