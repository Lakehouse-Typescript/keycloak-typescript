import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { randomUUID, X509Certificate } from 'node:crypto';
import { post } from './fixture.mjs';
import { uploadForm } from './encryption-contract.mjs';

function inspect(data, { format, storePassword, keyPassword, keyAlias, realmAlias }, provider, input = '') {
  const path = fileURLToPath(new URL('./fixtures/KeyStoreCheck.java', import.meta.url));
  const cp = format === 'BCFKS' ? ['-cp', provider] : [];
  const output = execFileSync('java', [...cp, path, format, keyAlias, realmAlias ?? '', input], {
    input: Buffer.from(data),
    timeout: 30000,
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      LANG: 'C.UTF-8',
      TEST_STORE_PASSWORD: storePassword,
      ...(keyPassword ? { TEST_KEY_PASSWORD: keyPassword } : {}),
    },
  });
  return output.trim().split(/\r?\n/);
}

export async function keystoreContract(admin, provider, source) {
  const realm = 'archive-' + randomUUID();
  await admin.realms.create({
    realm,
    enabled: true,
    adminEventsEnabled: true,
    adminEventsDetailsEnabled: true,
  });
  admin.setConfig({ realmName: realm });
  const exports = new Map();
  try {
    const { cryptoInfo } = await admin.serverInfo.find();
    assert.ok(cryptoInfo.supportedKeystoreTypes.includes('PKCS12'));
    assert.ok(cryptoInfo.clientSignatureAsymmetricAlgorithms.includes('RS256'));
    const keys = await admin.realms.getKeys({ realm });
    const issuer = keys.keys.find((k) => k.kid === keys.active.RS256).certificate;
    for (const format of provider ? ['JKS', 'BCFKS'] : ['JKS']) {
      const clientId = 'service-' + format.toLowerCase(),
        api = admin.clients;
      assert.ok(cryptoInfo.supportedKeystoreTypes.includes(format));
      const { id } = await api.create({
        clientId,
        clientAuthenticatorType: 'client-jwt',
        serviceAccountsEnabled: true,
      });
      const ref = { id, attr: 'jwt.credential' };
      const config = {
        format,
        storePassword: randomUUID(),
        keyPassword: randomUUID(),
        keyAlias: 'application',
        realmAlias: 'issuer',
        keySize: 2048,
        validity: 1,
      };
      const store = await api.generateAndDownloadKey(ref, config);
      const current = await api.getKeyInfo(ref);
      assert.ok(current.certificate && !current.privateKey);
      const cert = new X509Certificate(Buffer.from(current.certificate, 'base64'));
      assert.equal(cert.publicKey.asymmetricKeyDetails.modulusLength, 2048);
      const aud = admin.baseUrl + '/realms/' + realm;
      const iat = Math.floor(Date.now() / 1000);
      const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
      const input =
        part({ alg: 'RS256', typ: 'JWT' }) +
        '.' +
        part({ aud, iss: clientId, sub: clientId, iat, exp: iat + 60, jti: randomUUID() });
      const [application, trust, signature] = inspect(store, config, provider, input);
      assert.deepEqual([application, trust], [current.certificate, issuer]);
      const grant = await post(aud + '/protocol/openid-connect/token', {
        grant_type: 'client_credentials',
        client_id: clientId,
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: input + '.' + signature,
      });
      assert.equal(grant.status, 200);
      assert.ok((await grant.json()).access_token);
      const trusted = { format, storePassword: config.storePassword, realmCertificate: false };
      const pub = await api.downloadKey(ref, trusted);
      assert.deepEqual(inspect(pub, { ...trusted, keyAlias: clientId }, provider), [current.certificate]);
      const form = (bytes, alias, password = config.storePassword) =>
        uploadForm(format, bytes, { keyAlias: alias, storePassword: password });
      const uploaded = await api.uploadCertificate(ref, form(store, config.keyAlias));
      assert.equal(uploaded.certificate, current.certificate);
      assert.ok(!uploaded.privateKey);
      const uploadedPublic = await api.uploadCertificate(ref, form(pub, clientId));
      assert.equal(uploadedPublic.certificate, current.certificate);
      const response = await fetch(
        admin.baseUrl + '/admin/realms/' + realm + '/identity-provider/upload-certificate',
        {
          method: 'POST',
          headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) },
          body: form(store, config.keyAlias),
        },
      );
      assert.equal(response.status, 200);
      assert.deepEqual(await response.json(), {
        certificate: current.certificate,
        publicKey: cert.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
      });
      const other = source?.get(format);
      if (other) {
        const info = await api.uploadCertificate(ref, form(other.store, other.alias, other.password));
        assert.equal(info.certificate, other.certificate);
        assert.ok(!info.privateKey);
      }
      const client = await api.findOne({ id });
      assert.equal(
        client.attributes['jwt.credential.certificate'],
        other?.certificate ?? current.certificate,
      );
      assert.equal(client.attributes['jwt.credential.private.key'], undefined);
      const events = JSON.stringify(await admin.realms.findAdminEvents({ realm }));
      for (const secret of [config.keyPassword, config.storePassword]) assert.ok(!events.includes(secret));
      exports.set(format, {
        store,
        alias: config.keyAlias,
        password: config.storePassword,
        certificate: current.certificate,
      });
      console.log(
        format + ' signed service login, issuer entry, public-only download and certificate imports passed.',
      );
    }
    return exports;
  } finally {
    await admin.realms.del({ realm });
  }
}
