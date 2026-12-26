import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { post, tenant } from './fixture.mjs';
import { profileConfiguration } from './profile-contract.mjs';

export async function accountProfileContract(admin) {
  const realm = 'account-edit-' + randomUUID();
  const { id, password } = await tenant(admin, realm);
  try {
    const issuer = admin.baseUrl + '/realms/' + realm;
    const auth = await post(issuer + '/protocol/openid-connect/token', {
      username: 'alice',
      password,
      grant_type: 'password',
      client_id: 'admin-cli',
    });
    assert.equal(auth.status, 200);
    const { access_token, session_state } = await auth.json();
    const headers = {
      accept: 'application/json',
      'content-type': 'application/json',
      authorization: 'Bearer ' + access_token,
    };
    const edit = async (body, status = 204) => {
      const r = await fetch(issuer + '/account/v1alpha1/', {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
      });
      assert.equal(r.status, status);
      if (status !== 204) return r.json();
    };
    const profile = async () =>
      (await fetch(issuer + '/account/?userProfileMetadata=false', { headers })).json();
    const events = () => admin.realms.findEvents({ realm });
    await admin.users.create({
      username: 'bob',
      email: 'bob@example.org',
      enabled: true,
      firstName: 'B',
      lastName: 'C',
    });
    const config = profileConfiguration(await admin.users.getProfile());
    const both = ['user', 'admin'];
    const permissions = { view: both, edit: both };
    config.attributes.push(
      {
        name: 'unit',
        displayName: 'Unit',
        permissions,
        validations: { length: { min: '3' }, pattern: { pattern: '[A-Z]+' } },
      },
      { name: 'price', displayName: 'Price', permissions, validations: { double: { min: '3' } } },
      { name: 'cost', displayName: 'Cost', permissions, validations: { integer: { max: '7' } } },
    );
    await admin.users.updateProfile(config);
    const attributes = { region: ['east'], years: ['3'], skills: ['Cooking', 'Writing'], badge: ['AD012'] };
    const body = { username: 'alice', firstName: 'A', lastName: 'B', email: 'alice@example.org', attributes };
    await admin.users.update(
      { id },
      { ...body, attributes: { ...attributes, internalNote: ['private'], officeId: ['29'] } },
    );
    await admin.realms.updateConfigEvents(
      { realm },
      { eventsEnabled: true, enabledEventTypes: ['UPDATE_PROFILE', 'UPDATE_PROFILE_ERROR'] },
    );
    const field = (name, errorMessage, ...params) => ({ field: name, errorMessage, params });
    for (const [change, expected, status = 400] of [
      [{ email: 'bob@example.org' }, field('email', 'emailExistsMessage', '${email}'), 409],
      [{ email: 'bad' }, field('email', 'error-invalid-email', '${email}', 'bad')],
      [
        { firstName: 'x'.repeat(256) },
        field('firstName', 'error-invalid-length-too-long', '${firstName}', null, '255'),
      ],
      [{ attributes: { years: ['78'] } }, field('years', 'error-number-out-of-range', 'years', '0', '55')],
      [
        { attributes: { price: ['1'] } },
        field('price', 'error-number-out-of-range-too-small', 'Price', '3.0', null),
      ],
      [
        { attributes: { cost: ['10'] } },
        field('cost', 'error-number-out-of-range-too-big', 'Cost', null, '7'),
      ],
      [
        { attributes: { skills: ['a', 'b', 'c'] } },
        field('skills', 'error-invalid-multivalued-size', 'skills', '1', '2'),
      ],
      [{ attributes: { region: ['north'] } }, field('region', 'error-invalid-value', 'Region')],
      [{ attributes: { unit: ['AB'] } }, field('unit', 'error-invalid-length-too-short', 'Unit', '3', null)],
      [
        { attributes: { internalNote: ['visible'] } },
        field('internalNote', 'error-user-attribute-read-only', 'internalNote'),
      ],
    ]) {
      const result = await edit(
        { ...body, ...change, attributes: { ...attributes, ...change.attributes } },
        status,
      );
      assert.deepEqual(result, { ...expected, errors: [expected] });
    }
    const multi = async (patch, errors) => {
      const result = await edit({ ...body, ...patch }, 400);
      const order = (a, b) => a.errorMessage.localeCompare(b.errorMessage);
      assert.deepEqual(Object.keys(result), ['errors']);
      assert.deepEqual(result.errors.sort(order), errors.sort(order));
    };
    await multi({ attributes: { ...attributes, unit: ['a'] } }, [
      field('unit', 'error-pattern-no-match', 'Unit', '[A-Z]+'),
      field('unit', 'error-invalid-length-too-short', 'Unit', '3', null),
    ]);
    await multi({ username: 'alicia' }, [
      field('username', 'readOnlyUsernameMessage', '${username}'),
      field('username', 'error-user-attribute-read-only', '${username}'),
    ]);
    await multi({ email: '' }, [
      field('email', 'missingEmailMessage', '${email}'),
      field('email', 'error-user-attribute-required', '${email}'),
    ]);
    assert.deepEqual(await events(), []);
    assert.equal((await profile()).firstName, 'A');
    await edit({ ...body, attributes: { ...attributes, skills: ['Writing', 'Cooking'] } });
    assert.deepEqual((await profile()).attributes.skills, attributes.skills);
    const [same] = await events();
    assert.deepEqual(same.details, { context: 'ACCOUNT' });
    const next = {
      ...body,
      firstName: 'Ada',
      lastName: 'Hill',
      email: 'Ada@example.org',
      attributes: { region: ['west'], skills: ['Music', 'Art'] },
    };
    await edit(next);
    const saved = await profile();
    assert.equal(saved.emailVerified, false);
    assert.equal(saved.email, 'ada@example.org');
    assert.equal(saved.attributes.internalNote, undefined);
    assert.equal((await admin.users.findOne({ id })).attributes.internalNote[0], 'private');
    const history = await events();
    assert.equal(history.length, 2);
    const event = history.find((e) => e.details.updated_first_name === 'Ada');
    assert.equal(event.type, 'UPDATE_PROFILE');
    assert.equal(event.clientId, 'account');
    assert.equal(event.userId, id);
    assert.equal(event.sessionId, session_state);
    assert.deepEqual(event.details, {
      context: 'ACCOUNT',
      previous_first_name: 'A',
      updated_first_name: 'Ada',
      previous_last_name: 'B',
      updated_last_name: 'Hill',
      previous_email: 'alice@example.org',
      updated_email: 'ada@example.org',
      previous_region: 'east',
      updated_region: 'west',
      previous_skills: 'Cooking::Writing',
      updated_skills: 'Music::Art',
      previous_years: '3',
      previous_badge: 'AD012',
    });
    await admin.realms.update({ realm }, { editUsernameAllowed: true });
    const conflict = await edit({ ...next, username: 'bob' }, 409);
    assert.equal(conflict.errorMessage, 'usernameExistsMessage');
    await edit({ ...next, username: 'Ada', firstName: ' Ada ', email: saved.email });
    assert.equal((await profile()).firstName, ' Ada ');
    const renamed = (await events()).find((e) => e.details.updated_username);
    assert.equal(renamed.details.previous_username, 'alice');
    assert.equal(renamed.details.updated_username, 'ada');
    const metadata = async () => {
      const r = await fetch(issuer + '/account/', { headers });
      assert.equal(r.status, 200);
      return (await r.json()).userProfileMetadata.attributes.find((a) => a.name === 'email');
    };
    await admin.realms.update({ realm }, { verifyEmail: true });
    await admin.users.update({ id }, { emailVerified: true });
    assert.equal((await profile()).emailVerified, true);
    assert.equal((await metadata()).readOnly, false);
    const verifiedEdit = { ...next, username: 'ada', email: 'changed@example.org' };
    await edit(verifiedEdit);
    assert.equal((await profile()).emailVerified, false);
    const again = await post(issuer + '/protocol/openid-connect/token', {
      username: 'ada',
      password,
      grant_type: 'password',
      client_id: 'admin-cli',
    });
    assert.equal(again.status, 400);
    const alias = 'UPDATE_EMAIL';
    const action = await admin.authenticationManagement.getRequiredActionForAlias({ alias });
    await admin.authenticationManagement.updateRequiredAction({ alias }, { ...action, enabled: true });
    const email = await metadata();
    assert.equal(email.readOnly, true);
    assert.equal(email.annotations['kc.required.action.supported'], true);
    const denied = await edit({ ...verifiedEdit, email: 'direct@example.org' }, 400);
    assert.equal(denied.errorMessage, 'error-user-attribute-read-only');
    assert.equal(denied.field, 'email');
    assert.equal((await profile()).email, verifiedEdit.email);
    await profileValidators(admin, realm, config, verifiedEdit, edit);
    console.log(
      'Account validation, conflicts, field visibility, multivalued edits and profile event history passed',
    );
  } finally {
    admin.setConfig({ realmName: 'master' });
    await admin.realms.del({ realm });
  }
}

async function profileValidators(admin, realm, config, body, edit) {
  const both = ['user', 'admin'];
  const validate = async (id) => {
    const field = {
      name: 'appointment',
      displayName: 'Appointment',
      permissions: { view: both, edit: both },
      validations: { [id]: {} },
    };
    await admin.users.updateProfile({ ...config, attributes: [...config.attributes, field] });
  };
  const check = async (appointment, errorMessage, ...args) => {
    const result = await edit(
      { ...body, attributes: { ...body.attributes, appointment } },
      errorMessage ? 400 : 204,
    );
    if (errorMessage) {
      const error = { field: 'appointment', errorMessage, params: ['Appointment', ...args] };
      assert.deepEqual(result, { ...error, errors: [error] });
    }
  };
  await validate('iso-date');
  await check([]);
  await check(['']);
  await check(['2024-02-29']);
  for (const value of ['2025-02-29', '2024-2-1', '2/29/24', '  '])
    await check([value], 'error-invalid-date', value);
  await validate('local-date');
  await check(['2/29/24']);
  await check(['2/29/2023'], 'error-invalid-date');
  await check(['2024-02-29'], 'error-invalid-date');
  await admin.realms.update(
    { realm },
    {
      internationalizationEnabled: true,
      supportedLocales: ['de', 'en'],
      defaultLocale: 'de',
    },
  );
  await check(['29.02.2024']);
  await check(['29.02.2023'], 'error-invalid-date');
  await check(['2/29/24'], 'error-invalid-date');
  await validate('not-empty');
  await check(undefined, 'error-empty', '[]');
  await check([], 'error-empty', '[]');
  await check(['']);
  await check(['  ']);
  await validate('not-blank');
  await check([], 'error-invalid-blank', '[]');
  await check([''], 'error-invalid-blank', '');
  await check(['  '], 'error-invalid-blank', '  ');
  await check(['scheduled']);
  console.log('ISO dates, regional dates, empty lists and blank strings passed');
}
