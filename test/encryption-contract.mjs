import { strict as assert } from 'node:assert';
import { randomUUID, createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { compactDecrypt, createLocalJWKSet, jwtVerify, exportJWK } from 'jose';
import { generate } from 'selfsigned';
import { masterAdmin, post, tenant } from './fixture.mjs';
import { readCertificate } from '../dist/certificates/keystore.js';

export function uploadForm(keystoreFormat, data, settings = {}) {
  const form = new FormData();
  form.set('keystoreFormat', keystoreFormat);
  form.set('file', new Blob([data]), 'public');
  for (const [name, value] of Object.entries(settings)) form.set(name, value);
  return form;
}
export async function encryptionContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'encryption-' + randomUUID(),
    issuer = baseUrl + '/realms/' + realm,
    oidc = issuer + '/protocol/openid-connect';
  const alice = await tenant(admin, realm);
  try {
    const discovery = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
    for (const prefix of ['id_token', 'userinfo']) {
      assert.ok(discovery[prefix + '_encryption_alg_values_supported'].includes('RSA-OAEP-256'));
      assert.ok(discovery[prefix + '_encryption_enc_values_supported'].includes('A256GCM'));
    }
    const api = admin.clients,
      clientId = 'reader',
      secret = randomUUID();
    const { id } = await api.create({
      clientId,
      secret,
      directAccessGrantsEnabled: true,
      publicClient: false,
    });
    const ref = { id, attr: 'jwt.credential' },
      client = () => api.findOne({ id });
    assert.deepEqual(await api.getKeyInfo(ref), {});
    const generated = await api.generateKey(ref);
    const cert = new X509Certificate(Buffer.from(generated.certificate, 'base64'));
    assert.ok(
      cert.checkPrivateKey(
        createPrivateKey({ key: Buffer.from(generated.privateKey, 'base64'), format: 'der', type: 'pkcs1' }),
      ),
    );
    const stored = await api.getKeyInfo(ref);
    assert.equal(stored.certificate, generated.certificate);
    assert.ok(!stored.privateKey && !JSON.stringify(await client()).includes(generated.privateKey));
    const storePassword = randomUUID(),
      keyAlias = 'application',
      realmAlias = 'issuer';
    const config = { format: 'PKCS12', keyAlias, realmAlias, storePassword, realmCertificate: true };
    const downloaded = await api.downloadKey(ref, config);
    assert.equal(
      await readCertificate(Buffer.from(downloaded), keyAlias, storePassword),
      generated.certificate,
    );
    const realmKeys = await admin.realms.getKeys({ realm });
    assert.equal(
      await readCertificate(Buffer.from(downloaded), realmAlias, storePassword),
      realmKeys.keys.find((k) => k.kid === realmKeys.active.RS256).certificate,
    );
    const fresh = await api.generateAndDownloadKey(ref, {
      ...config,
      keySize: 2048,
      validity: 2,
      keyPassword: storePassword,
      realmCertificate: false,
    });
    const next = await api.getKeyInfo(ref);
    assert.ok(!next.privateKey && next.certificate !== stored.certificate);
    assert.equal(await readCertificate(Buffer.from(fresh), keyAlias, storePassword), next.certificate);
    const returned = await api.uploadCertificate(
      ref,
      uploadForm('PKCS12', downloaded, { keyAlias, storePassword }),
    );
    assert.equal(returned.certificate, stored.certificate);
    const pair = await generate([{ name: 'commonName', value: clientId }], {
      algorithm: 'sha256',
      keySize: 2048,
    });
    const key = createPrivateKey(pair.private),
      pub = createPublicKey(key);
    const imported = await api.uploadCertificate(ref, uploadForm('Certificate PEM', pair.cert));
    assert.equal(imported.certificate, new X509Certificate(pair.cert).raw.toString('base64'));
    const publicPem = pub.export({ format: 'pem', type: 'spki' });
    const publicInfo = await api.uploadKey(ref, uploadForm('Public Key PEM', publicPem));
    assert.ok(createPublicKey(publicInfo.publicKey).equals(pub));
    assert.ok(!(await api.getKeyInfo(ref)).certificate);
    const signer = await generate([{ name: 'commonName', value: 'signer' }], {
      algorithm: 'sha256',
      keySize: 2048,
    });
    const sig = {
      ...(await exportJWK(createPublicKey(signer.public))),
      use: 'sig',
      alg: 'RS256',
      kid: 'signer',
    };
    const enc = { ...(await exportJWK(pub)), use: 'enc', alg: 'RSA-OAEP-256', kid: 'recipient' };
    const jwks = JSON.stringify({ keys: [sig, enc] });
    const info = await api.uploadCertificate(ref, uploadForm('JSON Web Key Set', jwks));
    assert.equal(info.kid, 'signer');
    assert.equal(JSON.parse((await api.getKeyInfo(ref)).jwks).keys.length, 2);
    const a = (await client()).attributes;
    assert.equal(a['use.jwks.string'], 'true');
    assert.ok(!a['jwt.credential.public.key']);
    const settings = {
      ...a,
      'id.token.encrypted.response.alg': enc.alg,
      'user.info.encrypted.response.alg': enc.alg,
      'user.info.encrypted.response.enc': 'A256GCM',
    };
    const update = async (attributes) => api.update({ id }, { ...(await client()), attributes });
    await update(settings);
    const grant = async (fields) => {
      const res = await post(oidc + '/token', { client_id: clientId, client_secret: secret, ...fields });
      assert.equal(res.status, 200);
      return res.json();
    };
    const login = () =>
      grant({ grant_type: 'password', scope: 'openid email', username: 'alice', password: alice.password });
    const userinfo = async (token) => {
      const res = await fetch(oidc + '/userinfo', { headers: { authorization: 'Bearer ' + token } });
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type'), /^application\/jwt/);
      return res.text();
    };
    const open = async (jwt, algorithm, nested = true) => {
      const { plaintext, protectedHeader: h } = await compactDecrypt(jwt, key, {
        keyManagementAlgorithms: [enc.alg],
        contentEncryptionAlgorithms: [algorithm],
      });
      assert.equal(h.cty, nested ? 'JWT' : undefined);
      assert.equal(h.kid, enc.kid);
      return new TextDecoder().decode(plaintext);
    };
    const verify = async (jwt, alg) => {
      const resolve = createLocalJWKSet(await (await fetch(discovery.jwks_uri)).json());
      const { payload } = await jwtVerify(jwt, resolve, { issuer, audience: clientId, algorithms: [alg] });
      assert.equal(payload.sub, alice.id);
      return payload;
    };
    const first = await login();
    await verify(await open(first.id_token, 'A128CBC-HS256'), 'RS256');
    const profile = JSON.parse(await open(await userinfo(first.access_token), 'A256GCM', false));
    assert.equal(profile.sub, alice.id);
    assert.equal(profile.email, 'alice@example.org');
    const refreshed = await grant({ grant_type: 'refresh_token', refresh_token: first.refresh_token });
    await verify(await open(refreshed.id_token, 'A128CBC-HS256'), 'RS256');
    await update({
      ...settings,
      'id.token.encrypted.response.enc': 'A128GCM',
      'user.info.response.signature.alg': 'ES256',
    });
    const second = await login();
    await verify(await open(second.id_token, 'A128GCM'), 'RS256');
    const signed = await verify(await open(await userinfo(second.access_token), 'A256GCM'), 'ES256');
    assert.equal(signed.email, profile.email);
    await update({ 'user.info.response.signature.alg': 'PS384' });
    const preserved = (await client()).attributes;
    assert.equal(preserved['id.token.encrypted.response.alg'], enc.alg);
    assert.equal(preserved['user.info.encrypted.response.enc'], 'A256GCM');
    await update({
      'id.token.encrypted.response.alg': '',
      'id.token.encrypted.response.enc': '',
      'user.info.encrypted.response.alg': '',
      'user.info.encrypted.response.enc': '',
    });
    const third = await login();
    await verify(third.id_token, 'RS256');
    assert.equal((await verify(await userinfo(third.access_token), 'PS384')).email, profile.email);
    return 'Client certificate management, PKCS12, encrypted ID tokens, refresh and signed or encrypted UserInfo passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
