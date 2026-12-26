import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import Admin from '@keycloak/keycloak-admin-client';
import { masterAdmin, tenant } from './fixture.mjs';
import { inbox } from './inbox.mjs';

export async function emailContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'mail-' + randomUUID();
  const { password: localPassword, id } = await tenant(admin, realm);
  const mail = await inbox();
  try {
    const settings = await admin.realms.findOne({ realm });
    assert.equal(settings.actionTokenGeneratedByAdminLifespan, 43200);
    assert.equal(settings.actionTokenGeneratedByUserLifespan, 300);
    assert.equal(settings.resetPasswordAllowed, false);
    await admin.realms.update(
      { realm },
      { smtpServer: mail.smtpServer, resetPasswordAllowed: true, actionTokenGeneratedByUserLifespan: 600 },
    );
    const saved = await admin.realms.findOne({ realm });
    assert.equal(saved.smtpServer.password, '**********');
    assert.equal(saved.resetPasswordAllowed, true);
    assert.equal(saved.actionTokenGeneratedByUserLifespan, 600);
    await admin.realms.update({ realm }, { smtpServer: saved.smtpServer });
    const [management] = await admin.clients.find({ clientId: 'realm-management' });
    const role = await admin.clients.findRole({ id: management.id, roleName: 'manage-realm' });
    await admin.users.addClientRoleMappings({ id, clientUniqueId: management.id, roles: [role] });
    const manager = new Admin({ baseUrl, realmName: realm });
    await manager.auth({
      username: 'alice',
      password: localPassword,
      clientId: 'admin-cli',
      grantType: 'password',
    });
    await manager.realms.testSMTPConnection({ realm }, saved.smtpServer);
    assert.ok((await mail.next('alice@example.org')).subject);
    const email = 'bob@example.org',
      issuer = baseUrl + '/realms/' + realm;
    const created = await admin.users.create({
      username: 'bob',
      enabled: true,
      firstName: 'Bob',
      lastName: 'Example',
      email,
    });
    const clientId = 'portal',
      redirectUri = 'https://portal.example.org/profile';
    await admin.clients.create({ clientId, publicClient: true, redirectUris: [redirectUri] });
    const options = { id: created.id, clientId, redirectUri };
    await admin.users.sendVerifyEmail(options);
    await mail.link(email, issuer);
    await admin.users.executeActionsEmail({
      ...options,
      actions: ['VERIFY_EMAIL', 'UPDATE_PASSWORD'],
      lifespan: 120,
    });
    await mail.link(email, issuer);
    const res = await fetch(
      baseUrl + '/admin/realms/' + realm + '/users/' + created.id + '/reset-password-email',
      { method: 'PUT', headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) } },
    );
    assert.equal(res.status, 204);
    await mail.link(email, issuer);
    assert.equal((await admin.users.findOne({ id: created.id })).emailVerified, false);
    assert.equal(mail.messages.length, 0);
    return 'Realm SMTP, masked settings, connection test, verification, execute-actions and password reset messages passed';
  } finally {
    await mail.close();
    await admin.realms.del({ realm });
  }
}
