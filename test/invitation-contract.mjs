import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { masterAdmin, tenant, post } from './fixture.mjs';
import { inbox } from './inbox.mjs';

export function invitationForm(data) {
  const form = new FormData();
  for (const [key, value] of Object.entries(data)) form.set(key, value);
  return form;
}
export async function invitedLink(mail, email, issuer, existing = false) {
  const message = await mail.next(email);
  const value = message.text.match(/https?:\/\/[^\s<>]+/)?.[0];
  const expected = existing ? '/login-actions/action-token' : '/protocol/openid-connect/registrations';
  assert.ok(value?.startsWith(issuer + expected + '?'), 'Expected an invitation from the test issuer');
  assert.ok(message.html.includes(expected));
  const url = new URL(value);
  assert.ok(url.searchParams.has(existing ? 'key' : 'token'));
  return url;
}
export async function invitationContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'invites-' + randomUUID(),
    issuer = baseUrl + '/realms/' + realm;
  const { id } = await tenant(admin, realm);
  const mail = await inbox();
  try {
    await admin.realms.update(
      { realm },
      {
        organizationsEnabled: true,
        registrationAllowed: false,
        smtpServer: mail.smtpServer,
        actionTokenGeneratedByAdminLifespan: 1800,
      },
    );
    const api = admin.organizations,
      { id: orgId } = await api.create({ name: 'North', alias: 'north' });
    const { id: other } = await api.create({ name: 'South', alias: 'south' });
    const clientId = 'portal',
      home = 'https://app.example.org/home';
    await admin.clients.create({
      clientId,
      rootUrl: 'https://app.example.org',
      baseUrl: '/home',
      redirectUris: [home, 'https://app.example.org/callback'],
    });
    const email = 'cora@example.org',
      profile = { email, firstName: 'Cora', lastName: 'River' };
    await api.invite({ orgId, clientId }, invitationForm({ ...profile, email: 'Cora@Example.org' }));
    const first = await invitedLink(mail, email, issuer);
    assert.equal(first.searchParams.get('client_id'), clientId);
    assert.equal(first.searchParams.get('redirect_uri'), home);
    const [record] = await api.listInvitations({ orgId });
    const { id: invitationId, sentDate, expiresAt, ...fields } = record;
    assert.ok(invitationId);
    assert.equal(expiresAt - sentDate, 1800);
    assert.deepEqual(fields, { organizationId: orgId, ...profile, status: 'PENDING' });
    assert.deepEqual(await api.findInvitation({ orgId, invitationId }), record);
    assert.deepEqual(await api.listInvitations({ orgId: other }), []);
    await assert.rejects(api.invite({ orgId }, invitationForm(profile)), (e) => e.response?.status === 409);
    await api.inviteExistingUser({ orgId }, invitationForm({ id }));
    await invitedLink(mail, 'alice@example.org', issuer, true);
    const list = (values = {}) => api.listInvitations({ orgId, ...values });
    assert.equal((await list({ status: 'PENDING' })).length, 2);
    assert.deepEqual(await list({ status: 'EXPIRED' }), []);
    for (const filter of [
      { email: 'CORA@example.org' },
      { firstName: 'cora', lastName: 'RIVER' },
      { search: 'R*ver' },
      { search: 'ora@ex' },
    ])
      assert.deepEqual(await list(filter), [record]);
    for (const search of ['_', '%', '!']) assert.deepEqual(await list({ search }), []);
    const rows = await list();
    assert.deepEqual(await list({ first: 1, max: 1 }), rows.slice(1));
    await api.resendInvitation({ orgId, invitationId });
    const next = await invitedLink(mail, email, issuer);
    assert.equal(next.searchParams.get('client_id'), clientId);
    assert.equal(next.searchParams.get('redirect_uri'), home);
    assert.ok(first.href !== next.href);
    const [renewed] = await list({ email });
    assert.notEqual(renewed.id, invitationId);
    assert.equal(renewed.firstName, profile.firstName);
    assert.equal((await admin.users.find({ email })).length, 0);
    assert.deepEqual(await api.listMembers({ orgId }), []);
    for (const entry of await list()) await api.deleteInvitation({ orgId, invitationId: entry.id });
    assert.deepEqual(await list(), []);
    const endpoint = baseUrl + '/admin/realms/' + realm + '/organizations/' + orgId + '/members/invite-user';
    const formResponse = await post(
      endpoint,
      { email: 'alice@example.org' },
      { authorization: 'Bearer ' + (await admin.getAccessToken()) },
    );
    assert.equal(formResponse.status, 204);
    await invitedLink(mail, 'alice@example.org', issuer, true);
    return 'Invitation forms, delivery, pending records, filters, pagination, resend and cancellation passed';
  } finally {
    await mail.close();
    await admin.realms.del({ realm });
  }
}
