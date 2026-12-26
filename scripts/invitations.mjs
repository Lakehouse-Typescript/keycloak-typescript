import { createRemoteJWKSet, jwtVerify } from 'jose';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { invitationForm, invitedLink } from '../test/invitation-contract.mjs';
import { post } from '../test/fixture.mjs';

export async function verifyInvitations({
  page,
  admin,
  realm,
  issuer,
  mail,
  id,
  address,
  redirect_uri,
  publicClient,
}) {
  const api = admin.organizations;
  const jwks = createRemoteJWKSet(new URL(issuer + '/protocol/openid-connect/certs'));
  await admin.realms.update(
    { realm },
    { registrationAllowed: false, organizationsEnabled: true, verifyEmail: false },
  );
  const { id: orgId } = await api.create({ name: 'North', alias: 'north' });
  const clientId = 'membership',
    secret = randomUUID();
  await admin.clients.create({
    clientId,
    secret,
    baseUrl: redirect_uri,
    redirectUris: [redirect_uri],
    directAccessGrantsEnabled: true,
  });
  await page.context().clearCookies();
  await api.inviteExistingUser({ orgId, clientId }, invitationForm({ id }));
  const url = await invitedLink(mail, address, issuer, true);
  await page.goto(url.href);
  assert.ok((await page.locator('body').innerText()).includes('North'));
  assert.deepEqual(await api.listMembers({ orgId }), []);
  await page.locator('#kc-info-message a[href*="action-token"],#kc-invitation-form button').first().click();
  await page.waitForURL(redirect_uri);
  const [existing] = await api.listMembers({ orgId });
  assert.equal(existing.id, id);
  assert.equal(existing.membershipType, 'UNMANAGED');
  assert.deepEqual(await api.listInvitations({ orgId }), []);
  await api.delMember({ orgId, userId: id });
  assert.equal((await admin.users.findOne({ id })).email, address);
  console.log('Confirmed existing-user invitation and preserved the account after membership removal');
  const cases = [
    { username: 'jules', verified: false },
    { username: 'paula', verified: true },
  ];
  if (publicClient) cases.push({ username: 'morgan', verified: true, publicApp: true });
  for (const { username, verified, publicApp } of cases) {
    if (verified) await admin.realms.update({ realm }, { verifyEmail: true });
    await page.context().clearCookies();
    const password = randomUUID();
    const email = username + '@example.org';
    await api.invite(
      { orgId, clientId: publicApp ? publicClient.clientId : clientId },
      invitationForm({ email, firstName: 'Example', lastName: 'Member' }),
    );
    const link = await invitedLink(mail, email, issuer);
    await page.goto(link.href);
    assert.equal(await page.locator('#email').inputValue(), email);
    await page.locator('#username').fill(username);
    await page.locator('#firstName').fill('Example');
    await page.locator('#lastName').fill('Member');
    if (!verified) {
      await page.locator('#password').fill(password);
      await page.locator('#password-confirm').fill(password);
    }
    await page.locator('#kc-register-form [type=submit]').click();
    if (verified) {
      await page.goto(await mail.link(email, issuer));
      await page.locator('#password-new').fill(password);
      await page.locator('#password-confirm').fill(password);
      await page.locator('#kc-passwd-update-form #kc-submit').click();
    }
    await page.waitForURL(redirect_uri + '*');
    if (publicApp) {
      assert.equal(page.url(), redirect_uri);
      const [member] = await api.listMembers({ orgId });
      const redeem = await publicClient.resume();
      assert.equal(await redeem(email), member.id);
      await api.delMember({ orgId, userId: member.id });
      console.log('Public client resumed SSO and completed a fresh authorization request with PKCE');
      continue;
    }
    const code = new URL(page.url()).searchParams.get('code');
    assert.ok(code);
    const redemption = await post(issuer + '/protocol/openid-connect/token', {
      client_id: clientId,
      client_secret: secret,
      grant_type: 'authorization_code',
      code,
      redirect_uri,
    });
    assert.equal(redemption.status, 200);
    const [member] = await api.listMembers({ orgId });
    assert.equal(member.email, email);
    assert.equal(member.membershipType, 'MANAGED');
    assert.equal(member.emailVerified, verified);
    assert.deepEqual(await api.listInvitations({ orgId }), []);
    const signIn = await post(issuer + '/protocol/openid-connect/token', {
      client_id: clientId,
      client_secret: secret,
      username,
      password,
      grant_type: 'password',
      scope: 'openid organization:north',
    });
    assert.equal(signIn.status, 200);
    const { payload: claims } = await jwtVerify((await signIn.json()).id_token, jwks, {
      issuer,
      audience: clientId,
    });
    assert.equal(claims.sub, member.id);
    assert.deepEqual(claims.organization, ['north']);
    await api.delMember({ orgId, userId: member.id });
    assert.equal(await admin.users.findOne({ id: member.id }), null);
    console.log(
      'Invited registration with public sign-up disabled, managed membership, code redemption and scoped token passed (verifyEmail=' +
        verified +
        ')',
    );
  }
}
