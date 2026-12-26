import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { logoutFixture } from './logout-browser-fixture.mjs';
export function brokerLogoutFixture(run, receive) {
  return logoutFixture(
    async (context) => {
      const {
        admin,
        sourceAdmin,
        realm,
        browser,
        root,
        origin,
        client_secret,
        redirect_uri,
        visit,
        exchange,
      } = context;
      const issuer = root.split('/protocol/')[0],
        other = 'source-' + randomUUID();
      const source = new URL(sourceAdmin.baseUrl).origin + '/realms/' + other;
      const password = randomUUID(),
        alias = 'campus',
        secret = randomUUID();
      const callback = issuer + '/broker/' + alias + '/endpoint/logout_response';
      await sourceAdmin.realms.create({ realm: other, enabled: true });
      try {
        sourceAdmin.setConfig({ realmName: other });
        const { id } = await sourceAdmin.users.create({
          username: 'river',
          email: 'river@example.org',
          emailVerified: true,
          firstName: 'River',
          lastName: 'Dale',
          enabled: true,
          credentials: [{ type: 'password', value: password, temporary: false }],
        });
        const providerClient = {
          clientId: 'bridge',
          secret,
          redirectUris: [issuer + '/broker/' + alias + '/endpoint'],
          frontchannelLogout: false,
          attributes: {
            'post.logout.redirect.uris': callback,
            'backchannel.logout.url': origin + '/upstream',
            'backchannel.logout.session.required': 'true',
          },
        };
        const ref = await sourceAdmin.clients.create(providerClient);
        admin.setConfig({ realmName: realm });
        for (const clientId of ['one', 'two'])
          await admin.clients.create({
            clientId,
            secret: client_secret,
            directAccessGrantsEnabled: true,
            redirectUris: [redirect_uri],
            frontchannelLogout: false,
            attributes: {
              'backchannel.logout.url': origin + '/' + clientId,
              'backchannel.logout.session.required': 'true',
            },
          });
        const metadata = await admin.identityProviders.importFromUrl({
          providerId: 'oidc',
          fromUrl: source + '/.well-known/openid-configuration',
        });
        const provider = {
          providerId: 'oidc',
          alias,
          enabled: true,
          trustEmail: true,
          config: {
            ...metadata,
            clientId: 'bridge',
            clientSecret: secret,
            clientAuthMethod: 'client_secret_post',
            pkceEnabled: 'true',
            pkceMethod: 'S256',
            defaultScope: 'openid email profile',
          },
        };
        await admin.identityProviders.create(provider);
        const remoteSessions = async () => {
          sourceAdmin.setConfig({ realmName: other });
          try {
            return (await sourceAdmin.users.listSessions({ id })).map((s) => s.id);
          } finally {
            admin.setConfig({ realmName: realm });
          }
        };
        const open = async () => {
          const prior = await remoteSessions(),
            page = await browser.newPage();
          await visit(page, { kc_idp_hint: alias });
          await page.locator('#username').fill('river');
          await page.locator('#password').fill(password);
          await page.locator('#kc-login').click();
          const result = await exchange(page);
          const sid = (await remoteSessions()).find((x) => !prior.includes(x));
          assert.ok(sid);
          return { page, result, sid };
        };
        await run({
          ...context,
          other,
          source,
          provider,
          callback,
          providerClient,
          ref,
          open,
          remoteSessions,
        });
      } finally {
        admin.setConfig({ realmName: realm });
        await sourceAdmin.realms.del({ realm: other });
      }
    },
    receive,
    process.argv.includes('--external'),
  );
}
