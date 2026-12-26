import assert from 'node:assert/strict';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { logoutFixture } from './logout-browser-fixture.mjs';
import { privateMapper } from '../test/pairwise-contract.mjs';
import { registrationRequest } from '../test/registration-contract.mjs';
const redirects = ['https://one.example.org/finish', 'https://two.example.org/finish'];
const received = new Map();
await logoutFixture(
  async ({
    admin,
    realm,
    root,
    browser,
    redirect_uri,
    origin,
    visit,
    submit,
    exchange,
    logout,
    sessions,
    id,
    client_secret,
  }) => {
    const keys = createRemoteJWKSet(new URL(root + 'certs'));
    const issuer = root.split('/protocol/')[0];
    const initial = await admin.realms.createClientsInitialAccess({ realm }, { count: 2, expiration: 300 });
    for (const path of ['/partial.json', '/sector.json']) {
      const sector_identifier_uri = origin + path;
      const result = await registrationRequest(
        'POST',
        issuer + '/clients-registrations/openid-connect',
        initial.token,
        { redirect_uris: redirects, subject_type: 'pairwise', sector_identifier_uri },
      );
      if (path === '/partial.json') {
        assert.equal(result.status, 400);
        assert.equal(result.data.error, 'invalid_client_metadata');
      } else {
        assert.equal(result.status, 201);
        assert.equal(result.data.sector_identifier_uri, sector_identifier_uri);
        assert.equal(result.data.subject_type, 'pairwise');
      }
    }
    const subjects = new Set();
    for (const clientId of ['one', 'two']) {
      await admin.clients.create({
        clientId,
        secret: client_secret,
        redirectUris: [redirect_uri],
        protocolMappers: [privateMapper()],
        frontchannelLogout: false,
        attributes: {
          'backchannel.logout.url': origin + '/' + clientId,
          'backchannel.logout.session.required': 'true',
        },
      });
    }
    const page = await browser.newPage();
    await visit(page);
    const first = await submit(page);
    await visit(page, { prompt: 'none' }, 'two');
    const second = await exchange(page, 'two');
    assert.equal((await sessions()).length, 1);
    await logout(page, { id_token_hint: second.id_token });
    assert.deepEqual(await sessions(), []);
    for (const [client, grant] of [
      ['one', first],
      ['two', second],
    ]) {
      const options = { issuer, audience: client };
      const { payload: login } = await jwtVerify(grant.id_token, keys, options);
      subjects.add(login.sub);
      assert.notEqual(login.sub, id);
      assert.ok(received.has('/' + client));
      const { payload: notice } = await jwtVerify(received.get('/' + client), keys, options);
      assert.equal(notice.sid, login.sid);
      assert.equal(notice.sub, login.sub);
    }
    assert.equal(subjects.size, 2);
    console.log(
      'Pairwise subjects verified for two clients sharing a browser sign-in and backchannel logout.',
    );
  },
  async (req, res) => {
    if (req.method === 'GET' && req.url.endsWith('.json')) {
      res.setHeader('content-type', 'application/json');
      return res.end(JSON.stringify(req.url === '/sector.json' ? redirects : redirects.slice(0, 1)));
    }
    if (req.method === 'GET') return res.end('Signed in');
    let body = '';
    for await (const chunk of req) body += chunk;
    received.set(req.url, new URLSearchParams(body).get('logout_token'));
    res.writeHead(204).end();
  },
);
