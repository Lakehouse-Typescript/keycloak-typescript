import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import Admin from '@keycloak/keycloak-admin-client';
import { fixture, tenant, post } from './fixture.mjs';
import { invitationForm } from './invitation-contract.mjs';
import { cookie, submit } from './forms.mjs';

const realm = 'teams',
  email = 'sam@example.org';
async function example(t, settings = {}) {
  const mail = [];
  const { admin, baseUrl } = await fixture(t, {
    sendEmail(message) {
      mail.push(message);
      if (mail.fail) throw new Error('Transport offline');
    },
  });
  const { id, password } = await tenant(admin, realm);
  await admin.realms.update(
    { realm },
    { organizationsEnabled: true, registrationAllowed: false, eventsEnabled: true, ...settings },
  );
  const api = admin.organizations;
  const org = await api.create({ name: 'North', alias: 'north' });
  const args = { orgId: org.id };
  const invite = () => api.invite(args, invitationForm({ email }));
  const link = () => mail.shift().text.split('\n\n')[1];
  const issuer = baseUrl + '/realms/' + realm;
  const list = () => api.listInvitations(args);
  return { admin, baseUrl, id, password, api, args, issuer, invite, list, link, mail };
}
function profile() {
  const password = randomUUID();
  return {
    username: 'sam',
    email,
    firstName: 'Sam',
    lastName: 'Winter',
    password,
    'password-confirm': password,
  };
}
test('invitation delivery rollback preserves the previous invitation and expiry allows reissue', async (t) => {
  const { api, args, invite, list, mail, link } = await example(t, {
    actionTokenGeneratedByAdminLifespan: 20,
  });
  const deliveryError = (e) => e.response?.status === 500;
  mail.fail = true;
  await assert.rejects(invite(), deliveryError);
  assert.deepEqual(await list(), []);
  assert.equal((await fetch(link())).status, 400);
  mail.fail = false;
  await invite();
  const original = link(),
    [record] = await list();
  mail.fail = true;
  await assert.rejects(api.resendInvitation({ ...args, invitationId: record.id }), deliveryError);
  assert.deepEqual(await list(), [record]);
  assert.equal((await fetch(link())).status, 400);
  assert.equal((await fetch(original)).status, 200);
  t.mock.method(Date, 'now', () => 1000 * (record.expiresAt + 1));
  assert.deepEqual(await api.listInvitations({ ...args, status: 'PENDING' }), []);
  assert.deepEqual(await api.listInvitations({ ...args, status: 'EXPIRED' }), [
    { ...record, status: 'EXPIRED' },
  ]);
  assert.equal((await fetch(original)).status, 400);
  mail.fail = false;
  await invite();
  const [fresh] = await list();
  assert.notEqual(fresh.id, record.id);
  assert.equal(fresh.status, 'PENDING');
  assert.equal((await fetch(link())).status, 200);
});
test('invited registration enforces the recipient and rechecks cancellation before creating the account', async (t) => {
  const { admin, api, args, invite, list, link, issuer } = await example(t);
  await invite();
  const url = link();
  const fields = profile();
  const retry = await submit(await fetch(url), { ...fields, email: 'other@example.org' });
  assert.match(await retry.clone().text(), /role="alert"/);
  assert.deepEqual(await admin.users.find({ username: 'sam' }), []);
  const [record] = await list();
  await api.deleteInvitation({ ...args, invitationId: record.id });
  assert.equal((await submit(retry, fields)).status, 400);
  assert.deepEqual(await admin.users.find({ username: 'sam' }), []);
  await invite();
  const fresh = link();
  const result = await submit(await fetch(fresh), fields);
  assert.equal(result.status, 302);
  assert.equal(result.headers.get('location'), issuer + '/account/');
  assert.ok(cookie(result).includes('KEYCLOAK_IDENTITY='));
  assert.equal((await fetch(fresh)).status, 400);
  assert.deepEqual(await list(), []);
  const [member] = await api.listMembers(args);
  assert.equal(member.membershipType, 'MANAGED');
  assert.equal(member.email, email);
});
test('existing members confirm in the original browser and the organization must still be active', async (t) => {
  const { api, args, link, id } = await example(t);
  await api.inviteExistingUser(args, invitationForm({ id }));
  const url = link(),
    page = await fetch(url);
  const confirmation = (await page.clone().text()).match(/name="confirmation" value="([^"]+)"/)[1];
  assert.equal((await post(url, { confirmation })).status, 400);
  const org = await api.findOne({ id: args.orgId });
  await api.updateById({ id: args.orgId }, { ...org, enabled: false });
  assert.equal((await submit(page, {})).status, 400);
  assert.deepEqual(await api.listMembers(args), []);
  await api.updateById({ id: args.orgId }, { ...org, enabled: true });
  const joined = await submit(page, {});
  assert.equal(joined.status, 302);
  assert.ok(!cookie(joined).includes('KEYCLOAK_IDENTITY='));
  assert.equal((await submit(page, {})).status, 400);
  assert.equal((await api.listMembers(args))[0].membershipType, 'UNMANAGED');
});
test('organization invitations require management rights including for listing recipients', async (t) => {
  const { admin, args, id, password, baseUrl, invite } = await example(t);
  await invite();
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const user = new Admin({ baseUrl, realmName: realm });
  for (const roleName of ['view-organizations', 'manage-organizations']) {
    const role = await admin.clients.findRole({ id: management.id, roleName });
    await admin.users.addClientRoleMappings({ id, clientUniqueId: management.id, roles: [role] });
    await user.auth({ clientId: 'admin-cli', grantType: 'password', username: 'alice', password });
    const api = user.organizations;
    if (roleName === 'view-organizations') {
      assert.equal((await api.findOne({ id: args.orgId })).name, 'North');
      await assert.rejects(api.listInvitations(args), (e) => e.response?.status === 403);
      await assert.rejects(
        api.inviteExistingUser(args, invitationForm({ id })),
        (e) => e.response?.status === 403,
      );
    } else {
      assert.equal((await api.listInvitations(args))[0].email, email);
      await api.inviteExistingUser(args, invitationForm({ id }));
      assert.equal((await api.listInvitations(args)).length, 2);
    }
  }
});
