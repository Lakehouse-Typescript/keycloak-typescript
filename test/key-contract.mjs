import { strict as assert } from 'node:assert';
import { randomUUID, X509Certificate, createPublicKey, createHash } from 'node:crypto';
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from 'jose';
import { generate } from 'selfsigned';
import { masterAdmin, tenant, post } from './fixture.mjs';

export const providerType = 'org.keycloak.keys.KeyProvider';
export async function keyContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'key-' + randomUUID(),
    issuer = baseUrl + '/realms/' + realm,
    oidc = issuer + '/protocol/openid-connect';
  const alice = await tenant(admin, realm);
  try {
    const { id: parentId } = await admin.realms.findOne({ realm });
    const components = admin.components,
      keys = () => admin.realms.getKeys({ realm }),
      jwks = async () => await (await fetch(oidc + '/certs')).json();
    const list = await components.find({ parent: parentId, type: providerType });
    for (const providerId of ['rsa-generated', 'rsa-enc-generated', 'hmac-generated', 'aes-generated'])
      assert.ok(list.some((c) => c.providerId === providerId));
    const original = list.find((c) => c.providerId === 'rsa-generated');
    const sub = await components.listSubComponents({ id: original.id, type: providerType });
    assert.ok(sub.find((p) => p.id === 'rsa-generated').properties.some((p) => p.name === 'priority'));
    const initial = await keys(),
      first = initial.active.RS256;
    assert.equal(initial.keys.find((k) => k.kid === first).providerId, original.id);
    assert.ok(initial.active.HS512 && initial.active.AES && initial.active['RSA-OAEP']);
    const clientId = 'reader';
    const { id } = await admin.clients.create({
      clientId,
      publicClient: true,
      directAccessGrantsEnabled: true,
    });
    const login = async () => {
      const r = await post(oidc + '/token', {
        grant_type: 'password',
        client_id: clientId,
        scope: 'openid',
        username: 'alice',
        password: alice.password,
      });
      assert.equal(r.status, 200);
      return r.json();
    };
    const userinfo = async (token) =>
      (await fetch(oidc + '/userinfo', { headers: { authorization: 'Bearer ' + token } })).status;
    const old = await login();
    assert.equal(decodeProtectedHeader(old.access_token).kid, first);
    assert.equal(decodeProtectedHeader(old.refresh_token).alg, 'HS512');
    const add = (providerId, name, config) =>
      components.create({ providerId, providerType, parentId, name, config });
    const update = (c, settings) =>
      components.update({ id: c.id }, { ...c, config: { ...c.config, ...settings } });
    const ref = await add('rsa-generated', 'Next', {
      priority: ['210'],
      keySize: ['2048'],
      algorithm: ['RS256'],
      active: ['false'],
    });
    const next = await components.findOne(ref);
    assert.equal(next.config.privateKey, undefined);
    assert.equal(next.providerType, providerType);
    assert.equal((await components.find({ type: providerType, name: 'Next' }))[0].id, next.id);
    const staged = await keys();
    const second = staged.keys.find((k) => k.providerId === next.id);
    assert.equal(staged.active.RS256, first);
    assert.equal(second.status, 'PASSIVE');
    assert.equal(second.providerPriority, 210);
    const published = (await jwks()).keys;
    assert.ok(!published.some((k) => k.kty === 'oct' || k.d || k.k));
    const publicKey = published.find((k) => k.kid === second.kid);
    assert.equal(publicKey.x5c[0], second.certificate);
    const cert = new X509Certificate(Buffer.from(second.certificate, 'base64'));
    assert.ok(cert.publicKey.equals(createPublicKey({ key: publicKey, format: 'jwk' })));
    assert.equal(cert.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), second.publicKey);
    assert.equal(Date.parse(cert.validTo), second.validTo);
    await update(next, { active: ['true'] });
    await update(original, { active: ['false'] });
    assert.equal((await keys()).active.RS256, second.kid);
    const publishedRealm = await (await fetch(issuer)).json();
    assert.equal(publishedRealm.public_key, second.publicKey);
    assert.equal(publishedRealm['tokens-not-before'], 0);
    assert.ok(!('signing' in publishedRealm));
    const current = await login();
    assert.equal(decodeProtectedHeader(current.id_token).kid, second.kid);
    const verify = createLocalJWKSet(await jwks());
    for (const token of [old.access_token, current.access_token]) {
      assert.equal((await jwtVerify(token, verify, { issuer })).payload.sub, alice.id);
      assert.equal(await userinfo(token), 200);
    }
    const xml = await (await fetch(issuer + '/protocol/saml/descriptor')).text();
    assert.ok(xml.includes(second.certificate));
    const refreshed = await post(oidc + '/token', {
      client_id: clientId,
      grant_type: 'refresh_token',
      refresh_token: old.refresh_token,
    });
    assert.equal(refreshed.status, 200);
    assert.equal(decodeProtectedHeader((await refreshed.json()).access_token).kid, second.kid);
    await update(original, { active: ['false'], enabled: ['false'] });
    assert.equal((await keys()).keys.find((k) => k.kid === first).status, 'DISABLED');
    assert.ok(!(await jwks()).keys.some((k) => k.kid === first));
    assert.equal(await userinfo(old.access_token), 401);
    assert.equal(await userinfo(current.access_token), 200);
    await update(original, { enabled: ['true'], active: ['true'] });
    await components.del(ref);
    assert.equal((await keys()).active.RS256, first);
    assert.equal(await userinfo(current.access_token), 401);
    const pair = await generate([{ name: 'commonName', value: 'Imported' }], {
      algorithm: 'sha256',
      keySize: 2048,
    });
    const imported = await add('rsa', 'Imported', {
      algorithm: ['PS384'],
      priority: ['170'],
      privateKey: [pair.private],
      certificate: [pair.cert],
    });
    const shown = await components.findOne(imported);
    assert.ok(shown.config.privateKey[0] === '**********');
    assert.equal(
      (await keys()).keys.find((k) => k.providerId === imported.id).certificate,
      new X509Certificate(pair.cert).raw.toString('base64'),
    );
    await update(shown, { priority: ['180'] });
    await add('ecdsa-generated', 'EC', { priority: ['200'], ecdsaEllipticCurveKey: ['P-256'] });
    const algorithms = {
      'access.token.signed.response.alg': 'PS384',
      'id.token.signed.response.alg': 'ES256',
    };
    await admin.clients.update({ id }, { ...(await admin.clients.findOne({ id })), attributes: algorithms });
    const signed = await login();
    const resolver = createLocalJWKSet(await jwks());
    assert.equal(
      (await jwtVerify(signed.access_token, resolver, { issuer, algorithms: ['PS384'] })).payload.sub,
      alice.id,
    );
    const identity = await jwtVerify(signed.id_token, resolver, {
      issuer,
      audience: clientId,
      algorithms: ['ES256'],
    });
    assert.equal(identity.payload.sub, alice.id);
    if (identity.payload.at_hash)
      assert.equal(
        identity.payload.at_hash,
        createHash('sha256').update(signed.access_token).digest().subarray(0, 16).toString('base64url'),
      );
    assert.equal(await userinfo(signed.access_token), 200);
    return 'Signing provider creation, staging, rotation, retirement, certificate import and mixed token algorithms passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
