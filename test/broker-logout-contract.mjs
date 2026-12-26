import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { generateKeyPair, exportJWK, exportSPKI, SignJWT } from 'jose';
import { masterAdmin, post } from './fixture.mjs';

export const logoutEvent = 'http://schemas.openid.net/event/backchannel-logout';
export async function testProvider(admin, realm) {
  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const issuer = 'https://identity.example.org/' + realm;
  const alias = 'source';
  const provider = {
    alias,
    providerId: 'oidc',
    enabled: true,
    trustEmail: true,
    config: {
      issuer,
      clientId: 'bridge',
      clientSecret: randomUUID(),
      authorizationUrl: issuer + '/authorize',
      tokenUrl: issuer + '/token',
      validateSignature: 'true',
      useJwksUrl: 'false',
      publicKeySignatureVerifier: (await exportSPKI(publicKey))
        .split('\n')
        .filter((l) => !l.startsWith('---'))
        .join(''),
      publicKeySignatureVerifierKeyId: 'source-key',
    },
  };
  await admin.identityProviders.create(provider);
  const sign = (changes = {}) => {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({
      iss: issuer,
      aud: 'bridge',
      iat: now,
      exp: now + 120,
      jti: randomUUID(),
      sub: 'member',
      sid: 'upstream',
      events: { [logoutEvent]: {} },
      ...changes,
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'logout+jwt', kid: 'source-key' })
      .sign(privateKey);
  };
  return {
    sign,
    provider,
    jwk: { ...(await exportJWK(publicKey)), kid: 'source-key', use: 'sig', alg: 'RS256' },
  };
}

export async function brokerLogoutContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'broker-logout-' + randomUUID();
  await admin.realms.create({ realm, enabled: true });
  admin.setConfig({ realmName: realm });
  try {
    const url = baseUrl + '/realms/' + realm + '/protocol/openid-connect/logout/backchannel-logout';
    const { sign, provider, jwk } = await testProvider(admin, realm);
    const check = async (token, expected) => {
      const result = await post(url, token === undefined ? {} : { logout_token: token });
      const data = await result.text();
      if (expected) {
        assert.equal(result.status, 400, expected);
        const body = JSON.parse(data);
        assert.equal(body.error, 'invalid_request');
        assert.equal(body.error_description, expected);
      } else {
        assert.equal(result.status, 200, data.slice(0, 100));
        assert.equal(data, '');
      }
    };
    await check(undefined, 'No logout token');
    await check('malformed', 'The decode of the logoutToken failed');
    const good = await sign();
    await check(good);
    await check(good);
    await check(await sign({ sid: undefined }));
    await check(await sign({ sub: undefined }));
    await check(await sign({ exp: undefined, aud: ['another', 'bridge'] }));
    const invalid = 'LogoutToken verification with identity provider failed';
    for (const [claims, error] of [
      [{ iss: 'https://other.example.org' }, 'No Identity Provider has been found'],
      [{ aud: 'other' }, invalid],
      [{ azp: 'other' }, invalid],
      [{ exp: 1 }, invalid],
      [{ sub: undefined, sid: undefined }, 'Missing sid or sub claim'],
      [{ events: {} }, 'The LogoutToken event claim is not as expected'],
      [{ nonce: 'unexpected' }, 'The LogoutToken contains a nonce claim which is not allowed'],
      [{ jti: undefined }, 'The logoutToken jti is missing'],
      [{ iat: undefined }, "The LogoutToken doesn't contain an iat claim"],
    ])
      await check(await sign(claims), error);
    await admin.identityProviders.update(
      { alias: provider.alias },
      { ...provider, config: { ...provider.config, validateSignature: 'false' } },
    );
    await check(await sign());
    await admin.identityProviders.update(
      { alias: provider.alias },
      {
        ...provider,
        config: { ...provider.config, publicKeySignatureVerifier: JSON.stringify({ keys: [jwk] }) },
      },
    );
    await admin.cache.clearKeysCache();
    await check(await sign());
    return 'Inbound broker logout token validation, fixed SPKI and JWKS, and idempotent responses passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
