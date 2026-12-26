import assert from 'node:assert/strict';
import { createPrivateKey, randomUUID, X509Certificate } from 'node:crypto';
import { DOMParser } from '@xmldom/xmldom';
import { generate } from 'selfsigned';
import { masterAdmin, tenant } from './fixture.mjs';
import { submit } from './forms.mjs';
import { registrationRequest } from './registration-contract.mjs';
import { serviceProvider } from './saml-contract.mjs';

const enc = 'http://www.w3.org/2001/04/xmlenc#',
  enc11 = 'http://www.w3.org/2009/xmlenc11#',
  ds = 'http://www.w3.org/2000/09/xmldsig#',
  saml = 'urn:oasis:names:tc:SAML:2.0:assertion';
function parse(xml) {
  return new DOMParser().parseFromString(xml, 'application/xml').documentElement;
}
function one(node, ns, name) {
  const list = node.getElementsByTagNameNS(ns, name);
  assert.equal(list.length, 1, name);
  return list[0];
}

// Use Web Crypto as an independent recipient for Keycloak's XML Encryption 1.1 defaults.
async function receive(xml, privateKey, bits, digest) {
  const root = parse(xml);
  assert.equal(root.getElementsByTagNameNS(saml, 'Assertion').length, 0);
  assert.ok(!xml.includes('alice@example.org'));
  const data = one(one(root, saml, 'EncryptedAssertion'), enc, 'EncryptedData');
  assert.equal(data.getAttribute('Type'), enc + 'Element');
  const key = one(data, enc, 'EncryptedKey');
  const method = one(key, enc, 'EncryptionMethod');
  assert.equal(method.getAttribute('Algorithm'), enc11 + 'rsa-oaep');
  assert.equal(one(method, ds, 'DigestMethod').getAttribute('Algorithm'), enc + 'sha' + digest);
  assert.equal(one(method, enc11, 'MGF').getAttribute('Algorithm'), enc11 + 'mgf1sha' + digest);
  const bytes = (el) => Buffer.from(one(el, enc, 'CipherValue').textContent, 'base64');
  const wrapped = bytes(key);
  key.parentNode.removeChild(key);
  assert.equal(one(data, enc, 'EncryptionMethod').getAttribute('Algorithm'), enc11 + 'aes' + bits + '-gcm');
  const body = bytes(data);
  const rsa = await crypto.subtle.importKey(
    'pkcs8',
    privateKey,
    { name: 'RSA-OAEP', hash: 'SHA-' + digest },
    false,
    ['unwrapKey'],
  );
  const cek = await crypto.subtle.unwrapKey('raw', wrapped, rsa, 'RSA-OAEP', { name: 'AES-GCM' }, false, [
    'decrypt',
  ]);
  assert.equal(cek.algorithm.length, bits);
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: body.subarray(0, 12) },
    cek,
    body.subarray(12),
  );
  const item = parse(new TextDecoder().decode(plain));
  assert.equal(item.localName, 'Assertion');
  assert.equal(one(item, saml, 'NameID').textContent, 'alice@example.org');
  assert.equal(one(item, ds, 'Reference').getAttribute('URI'), '#' + item.getAttribute('ID'));
  return wrapped;
}

export async function samlEncryptionContract(base, username, password) {
  const admin = await masterAdmin(base, username, password);
  const realm = 'saml-enc-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const issuer = base + '/realms/' + realm,
      api = base + '/admin/realms/' + realm;
    const recipient = await generate([{ name: 'commonName', value: 'recipient' }], {
      algorithm: 'sha256',
      keySize: 2048,
    });
    const cert = new X509Certificate(recipient.cert).raw.toString('base64');
    const privateKey = createPrivateKey(recipient.private).export({ format: 'der', type: 'pkcs8' });
    const config = serviceProvider('https://example.org/sp', 'https://example.org/acs');
    Object.assign(config.attributes, { 'saml.encrypt': 'true', 'saml.encryption.certificate': cert });
    const app = await admin.clients.create(config);
    const read = async (path) => {
      const response = await fetch(api + '/clients/' + app.id + '/' + path, {
        headers: { authorization: 'Bearer ' + (await admin.getAccessToken()) },
      });
      assert.equal(response.status, 200);
      return response;
    };
    const descriptor = await (await read('installation/providers/saml-sp-descriptor')).text();
    const key = one(parse(descriptor), 'urn:oasis:names:tc:SAML:2.0:metadata', 'KeyDescriptor');
    assert.equal(key.getAttribute('use'), 'encryption');
    assert.equal(one(key, ds, 'X509Certificate').textContent.replace(/\s/g, ''), cert);
    const converted = await registrationRequest(
      'POST',
      api + '/client-description-converter',
      await admin.getAccessToken(),
      descriptor,
      'text/plain',
    );
    assert.equal(converted.status, 200);
    assert.equal(converted.data.attributes['saml.encrypt'], 'true');
    assert.equal(converted.data.attributes['saml.encryption.certificate'], cert);
    const preview = await (
      await read('evaluate-scopes/generate-example-saml-response?userId=' + alice.id)
    ).json();
    assert.ok(preview.includes('alice@example.org') && !preview.includes('EncryptedAssertion'));
    assert.equal((await admin.users.listSessions({ id: alice.id })).length, 0);
    const login = async (bits, digest) => {
      const page = await fetch(issuer + '/protocol/saml/clients/portal');
      const result = await submit(page, { username: 'alice', password: alice.password });
      assert.equal(result.status, 200);
      const value = (await result.text()).match(/name="SAMLResponse" value="([^"]+)"/)?.[1];
      assert.ok(value);
      return receive(Buffer.from(value, 'base64').toString(), privateKey, bits, digest);
    };
    const first = await login(256, 256);
    await admin.clients.update(app, {
      ...config,
      attributes: {
        ...config.attributes,
        'saml.encryption.algorithm': enc11 + 'aes128-gcm',
        'saml.encryption.keyAlgorithm': enc11 + 'rsa-oaep',
        'saml.encryption.digestMethod': enc + 'sha512',
        'saml.encryption.maskGenerationFunction': enc11 + 'mgf1sha512',
      },
    });
    assert.ok(!first.equals(await login(128, 512)));
    return 'SAML encryption metadata, preview, AES-256/128-GCM and RSA-OAEP SHA-256/512 passed';
  } finally {
    await admin.realms.del({ realm });
  }
}
