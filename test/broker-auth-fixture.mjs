import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { exportJWK, exportSPKI, generateKeyPair, SignJWT } from 'jose';
import { fixture } from './fixture.mjs';
import { cookie } from './forms.mjs';

export const alias = 'work',
  clientId = 'bridge',
  redirect = 'https://app.example.org/callback';
export async function example(t, providerId = 'oidc') {
  const keys = await Promise.all(
    ['a', 'b'].map(async (kid) => {
      const pair = await generateKeyPair('RS256');
      const jwk = { ...(await exportJWK(pair.publicKey)), kid, alg: 'RS256', use: 'sig' };
      return { ...pair, kid, jwk, pem: await exportSPKI(pair.publicKey) };
    }),
  );
  const [first] = keys;
  const mock = { paths: [], calls: [], identity: first, profile: first };
  const failures = [];
  const server = createServer(async (req, res) => {
    try {
      mock.paths.push(req.url);
      const issue = (key, extra) =>
        new SignJWT({ sub: 'member', iss: origin, aud: clientId, ...extra })
          .setProtectedHeader({ alg: 'RS256', kid: key.kid })
          .setIssuedAt()
          .setExpirationTime('2m')
          .sign(key.privateKey);
      if (req.url === '/token') {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const body = new URLSearchParams(Buffer.concat(chunks).toString());
        assert.equal(body.get('grant_type'), 'authorization_code');
        assert.ok(body.has('code_verifier'));
        mock.calls.push({ body, header: req.headers.authorization });
        const token = await issue(mock.identity, { ...mock.idFields, nonce: mock.nonce });
        mock.accessToken = mock.accessFields
          ? await issue(mock.accessKey ?? mock.identity, mock.accessFields)
          : 'example';
        return res.writeHead(200, { 'content-type': 'application/json' }).end(
          JSON.stringify({
            token_type: 'Bearer',
            access_token: mock.accessToken,
            id_token: token,
          }),
        );
      }
      if (req.url === '/info') {
        assert.ok(req.headers.authorization === 'Bearer ' + mock.accessToken);
        const profile = await issue(mock.profile, {
          preferred_username: 'river',
          given_name: 'River',
          family_name: 'Dale',
          email: 'river@example.org',
          email_verified: true,
          ...mock.profileFields,
        });
        return res.writeHead(200, { 'content-type': 'application/jwt; charset=utf-8' }).end(profile);
      }
      assert.equal(req.url, '/certs');
      assert.equal(req.headers.authorization, undefined);
      return res
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ keys: keys.map((k) => k.jwk) }));
    } catch (error) {
      failures.push(error);
      res.writeHead(500).end();
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'http://127.0.0.1:' + server.address().port;
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    assert.deepEqual(failures, []);
  });
  const { admin, baseUrl } = await fixture(t, { identityProviderOrigins: [origin] });
  const realm = 'office',
    issuer = baseUrl + '/realms/' + realm;
  const { realmName } = await admin.realms.create({ realm, enabled: true, accessCodeLifespan: 43 });
  admin.setConfig({ realmName });
  await admin.clients.create({ clientId: 'portal', redirectUris: [redirect] });
  const config = {
    issuer: origin,
    clientId,
    clientAuthMethod: 'private_key_jwt',
    jwtX509HeadersEnabled: 'true',
    authorizationUrl: origin + '/auth',
    tokenUrl: origin + '/token',
    userInfoUrl: origin + '/info',
    jwksUrl: origin + '/certs',
    validateSignature: 'true',
    publicKeySignatureVerifier: first.pem,
  };
  const api = admin.identityProviders;
  const model = { alias, enabled: true, providerId, trustEmail: true, config };
  await api.create(model);
  const set = (changes, trustEmail = true) =>
    api.update({ alias }, { ...model, trustEmail, config: { ...config, ...changes } });
  async function start(parameters = {}) {
    const page = await fetch(
      issuer +
        '/protocol/openid-connect/auth?' +
        new URLSearchParams({
          client_id: 'portal',
          scope: 'openid',
          redirect_uri: redirect,
          response_type: 'code',
          kc_idp_hint: alias,
          ...parameters,
        }),
      { redirect: 'manual' },
    );
    assert.equal(page.status, 302);
    const next = new URL(page.headers.get('location'));
    assert.equal(next.origin + next.pathname, origin + '/auth');
    mock.request = next.searchParams;
    mock.nonce = next.searchParams.get('nonce');
    const action = new URL(next.searchParams.get('redirect_uri'));
    action.searchParams.set('code', randomUUID());
    action.searchParams.set('state', next.searchParams.get('state'));
    return () => fetch(action, { headers: { cookie: cookie(page) }, redirect: 'manual' });
  }
  const login = async (status = 302) => {
    const response = await (await start())();
    assert.equal(response.status, status);
    if (status === 302) assert.ok(response.headers.get('location').startsWith(redirect + '?'));
    return response;
  };
  return { admin, issuer, realm, origin, keys, config, mock, start, login, set };
}
