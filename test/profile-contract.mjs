import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { masterAdmin, tenant, post } from './fixture.mjs';

const both = ['admin', 'user'];
const permissions = { view: both, edit: both };
export function profileConfiguration(defaults) {
  return {
    ...defaults,
    groups: [
      ...defaults.groups,
      { name: 'office', displayHeader: 'Office details', displayDescription: 'Where you work' },
    ],
    unmanagedAttributePolicy: 'ADMIN_EDIT',
    attributes: [
      ...defaults.attributes,
      {
        name: 'region',
        displayName: 'Region',
        group: 'office',
        permissions,
        required: { roles: ['user'] },
        annotations: { inputType: 'select' },
        validations: { options: { options: ['east', 'west'] } },
      },
      {
        name: 'badge',
        displayName: 'Badge',
        permissions,
        validations: { pattern: { pattern: '[A-Z]{2}[0-9]{3}' } },
      },
      { name: 'years', permissions, validations: { integer: { min: '0', max: '55' } } },
      {
        name: 'skills',
        permissions,
        multivalued: true,
        validations: { multivalued: { min: '1', max: '2' }, length: { max: 32 } },
      },
      { name: 'officeId', permissions: { view: both, edit: ['admin'] } },
      { name: 'internalNote', permissions: { view: ['admin'], edit: ['admin'] } },
    ],
  };
}
export async function profileContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'profile-' + randomUUID();
  const alice = await tenant(admin, realm);
  const { id } = alice;
  const api = admin.users;
  const issuer = baseUrl + '/realms/' + realm;
  const grant = () =>
    post(issuer + '/protocol/openid-connect/token', {
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      client_id: 'admin-cli',
      scope: 'openid',
    });
  const base = { username: 'alice', firstName: 'A', lastName: 'B', email: 'alice@example.org' };
  const bad = (operation, code) =>
    assert.rejects(
      operation,
      (error) =>
        error.response?.status === 400 &&
        (!code ||
          error.responseData?.errorMessage === code ||
          error.responseData?.errors?.some((e) => e.errorMessage === code)),
    );
  const me = () => api.findOne({ id, userProfileMetadata: true });
  try {
    const defaults = await api.getProfile();
    assert.deepEqual(
      defaults.attributes.map((a) => a.name),
      ['username', 'email', 'firstName', 'lastName'],
    );
    assert.deepEqual(defaults.attributes[1].required.roles, ['user']);
    await api.update({ id }, { ...base, attributes: { unknown: ['ignored'] } });
    assert.equal((await me()).attributes?.unknown, undefined);
    const config = profileConfiguration(defaults);
    const saved = await api.updateProfile(config);
    assert.equal(saved.unmanagedAttributePolicy, 'ADMIN_EDIT');
    assert.equal(saved.attributes.find((a) => a.name === 'skills').multivalued, true);
    assert.equal((await api.getProfile()).groups.at(-1).displayHeader, 'Office details');
    const getField = (meta, name) => meta.attributes.find((a) => a.name === name);
    const metadata = await api.getProfileMetadata();
    const region = getField(metadata, 'region');
    assert.equal(region.required, false);
    assert.equal(region.group, 'office');
    assert.equal(region.annotations.inputType, 'select');
    assert.deepEqual(region.validators.options.options, ['east', 'west']);
    assert.equal(getField(metadata, 'username').readOnly, false);
    assert.equal(getField((await me()).userProfileMetadata, 'username').readOnly, true);
    assert.equal((await grant()).status, 400);
    for (const change of [
      { attributes: config.attributes.slice(1) },
      { attributes: [...config.attributes, config.attributes.at(-1)] },
      { attributes: [...config.attributes, { name: 'other', permissions, group: 'absent' }] },
      {
        attributes: [
          ...config.attributes,
          { name: 'other', permissions, validations: { pattern: { pattern: '[' } } },
        ],
      },
      { attributes: [...config.attributes, { name: 'other', permissions, validations: { unknown: {} } }] },
    ])
      await bad(api.updateProfile({ ...config, ...change }));
    assert.deepEqual(await api.getProfile(), saved);
    const attributes = {
      region: ['east'],
      badge: ['AB123'],
      skills: ['SQL', 'Rust'],
      years: ['5'],
      internalNote: ['onboarded'],
      officeId: ['29'],
      source: ['archive'],
    };
    const update = (attrs) => api.update({ id }, { ...base, attributes: { ...attributes, ...attrs } });
    for (const [invalid, code] of [
      [{ region: ['north'] }, 'error-invalid-value'],
      [{ badge: ['wrong'] }, 'error-pattern-no-match'],
      [{ skills: [] }, 'error-invalid-multivalued-size'],
      [{ skills: ['one', 'two', 'three'] }, 'error-invalid-multivalued-size'],
      [{ years: ['75'] }, 'error-number-out-of-range'],
      [{ years: ['many'] }, 'error-invalid-number'],
    ])
      await bad(update(invalid), code);
    await bad(api.update({ id }, { username: 'another' }), 'error-user-attribute-read-only');
    assert.equal((await me()).attributes?.region, undefined);
    await update({});
    assert.deepEqual(await api.getUnmanagedAttributes({ id }), { source: ['archive'] });
    const login = await grant();
    assert.equal(login.status, 200);
    const access = (await login.json()).access_token;
    async function account(body, status = body ? 204 : 200) {
      const result = await fetch(issuer + '/account/', {
        method: body ? 'POST' : 'GET',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer ' + access,
          accept: 'application/json',
        },
        body: JSON.stringify(body),
      });
      assert.equal(result.status, status);
      return status === 204 ? null : result.json();
    }
    const user = await account();
    assert.equal(user.attributes.source, undefined);
    assert.equal(user.attributes.internalNote, undefined);
    assert.equal(getField(user.userProfileMetadata, 'internalNote'), undefined);
    assert.equal(getField(user.userProfileMetadata, 'region').required, true);
    assert.equal(getField(user.userProfileMetadata, 'officeId').readOnly, true);
    assert.deepEqual(user.attributes.officeId, ['29']);
    const body = {
      ...base,
      attributes: { region: ['west'], skills: ['Java'], badge: ['CD456'], years: ['7'] },
    };
    for (const [change, code] of [
      [{ region: [] }, 'error-user-attribute-required'],
      [{ region: ['north'] }, 'error-invalid-value'],
      [{ officeId: ['31'] }, 'error-user-attribute-read-only'],
      [{ internalNote: ['modified'] }, 'error-user-attribute-read-only'],
    ]) {
      const error = await account({ ...body, attributes: { ...body.attributes, ...change } }, 400);
      assert.ok(error.errors.some((e) => e.errorMessage === code));
    }
    assert.deepEqual((await me()).attributes.region, ['east']);
    await account(body);
    const after = (await me()).attributes;
    assert.deepEqual(after.region, ['west']);
    assert.deepEqual(after.skills, ['Java']);
    assert.deepEqual(after.internalNote, ['onboarded']);
    assert.deepEqual(after.officeId, ['29']);
    await api.updateProfile({ ...saved, unmanagedAttributePolicy: 'ADMIN_VIEW' });
    await update({ source: ['changed'] });
    assert.deepEqual(await api.getUnmanagedAttributes({ id }), { source: ['archive'] });
    await api.updateProfile(defaults);
    assert.deepEqual(await api.getUnmanagedAttributes({ id }), {});
    assert.equal((await me()).attributes?.badge, undefined);
    await api.updateProfile(saved);
    assert.deepEqual((await me()).attributes.badge, ['AB123']);
    await api.updateProfile(defaults);
    await admin.realms.update({ realm }, { registrationEmailAsUsername: true });
    const emailMeta = await api.getProfileMetadata();
    assert.equal(getField(emailMeta, 'username').required, false);
    assert.equal(getField(emailMeta, 'username').readOnly, true);
    assert.equal(getField(emailMeta, 'email').required, true);
    await bad(api.create({ username: 'missing' }), 'error-user-attribute-required');
    const byEmail = await api.create({ email: 'first@example.org', username: 'ignored', enabled: true });
    assert.equal((await api.findOne(byEmail)).username, 'first@example.org');
    await api.update(byEmail, { email: 'Next@example.org' });
    assert.equal((await api.findOne(byEmail)).username, 'next@example.org');
    return 'Profile settings, validators, attribute permissions, account editing and unmanaged fields passed';
  } finally {
    admin.setConfig({ realmName: 'master' });
    await admin.realms.del({ realm });
  }
}
