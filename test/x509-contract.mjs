import { revocationProperties, revocationContract } from './x509-revocation.mjs';
import assert from 'node:assert/strict';
import { randomUUID, X509Certificate } from 'node:crypto';
import { decodeJwt } from 'jose';
import { tenant } from './fixture.mjs';
import { tlsRequest } from './mtls-fixture.mjs';
import { execution } from './post-broker-contract.mjs';
import { methodMapper } from './role-method-contract.mjs';

export async function certificateGrantContract(admin, base, certs) {
  const realm = 'cert-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const api = admin.authenticationManagement;
    const providerId = 'direct-grant-auth-x509-username';
    const desc = await api.getConfigDescription({ providerId });
    const key = 'x509-cert-auth.';
    assert.equal(desc.name, 'X509/Validate Username');
    revocationProperties(desc);
    const sources = desc.properties.find((p) => p.name === key + 'mapping-source-selection').options;
    assert.equal(sources.length, 10);
    const profile = await admin.users.getProfile();
    await admin.users.updateProfile({ ...profile, unmanagedAttributePolicy: 'ADMIN_EDIT' });
    const flow = 'Certificate sign-in';
    const { id } = await api.createFlow({
      alias: flow,
      providerId: 'basic-flow',
      topLevel: true,
      builtIn: false,
    });
    const defaults = {
      [key + 'mapping-source-selection']: "Subject's Common Name",
      [key + 'mapper-selection']: 'Username or Email',
      [key + 'casubjectdn']: 'CN=Test CA,O=Example',
      'default.reference.value': 'x509',
      'default.reference.maxAge': '3600',
    };
    await execution(admin, flow, providerId, 'REQUIRED', defaults);
    const [step] = await api.getExecutions({ flow });
    assert.deepEqual(step.requirementChoices, ['REQUIRED']);
    const settings = await api.getConfig({ id: step.authenticationConfig });
    const configure = async (overrides) =>
      api.updateConfig({
        ...settings,
        config: {
          ...defaults,
          ...Object.fromEntries(
            Object.entries(overrides).map(([k, v]) => [k.startsWith('x509-cert-auth-') ? k : key + k, v]),
          ),
        },
      });
    const client_id = 'cert-app';
    const app = await admin.clients.create({
      clientId: client_id,
      publicClient: true,
      directAccessGrantsEnabled: true,
      authenticationFlowBindingOverrides: { direct_grant: id },
      protocolMappers: [methodMapper],
    });
    const grant = (identity, extra = {}) =>
      tlsRequest(certs.ca, base + '/realms/' + realm + '/protocol/openid-connect/token', identity, {
        client_id,
        grant_type: 'password',
        scope: 'openid',
        ...extra,
      });
    const rejects = async (identity, status, description, extra) => {
      const result = await grant(identity, extra);
      assert.equal(result.status, status);
      assert.equal(result.json().error, status === 401 ? 'invalid_request' : 'invalid_grant');
      assert.equal(result.json().error_description, description);
    };
    const ok = async (identity, account, extra = {}, amr = ['x509']) => {
      const result = await grant(identity, extra);
      const data = result.json();
      assert.equal(result.status, 200, data.error_description);
      assert.equal(decodeJwt(data.id_token).sub, account.id);
      assert.deepEqual(decodeJwt(data.access_token).amr, amr);
      return data;
    };
    const invalid = 'Invalid user credentials';
    const form = { username: 'alice', password: alice.password };
    await rejects(undefined, 401, 'X509 client certificate is missing.', form);
    await rejects(certs.other, 400, invalid, form);
    const worker = await admin.users.create({
      username: 'worker',
      firstName: 'Worker',
      lastName: 'Example',
      email: 'worker@example.org',
      enabled: true,
    });
    await ok(certs.client, worker, form);
    await ok(certs.chain, worker);
    await revocationContract(certs, configure, grant, ok, worker);
    await admin.users.update(worker, { enabled: false });
    await rejects(certs.client, 400, 'Account disabled');
    await admin.users.update(worker, { enabled: true });
    await configure({ casubjectdn: 'CN=Another CA,O=Example' });
    await rejects(certs.client, 401, 'Invalid trust anchor for the certificate');
    await configure({ casubjectdn: 'CN=Another CA,O=Example##CN=Test CA,O=Example' });
    await ok(certs.chain, worker);
    for (const source of [
      "Subject's e-mail",
      "Subject's Alternative Name otherName (UPN)",
      "Subject's Alternative Name E-mail",
    ]) {
      await configure({ 'mapping-source-selection': source });
      await ok(certs.alice, alice);
      await rejects(certs.client, 401, 'Unable to extract user identity from specified certificate');
    }
    await configure({ keyusage: 'keyEncipherment' });
    await rejects(certs.client, 401, "Key Usage bit 'keyEncipherment' is not set.");
    await configure({ extendedkeyusage: '1.3.6.1.5.5.7.3.1' });
    await rejects(certs.client, 401, "Extended Key Usage '1.3.6.1.5.5.7.3.1' is missing.");
    await configure({
      keyusage: 'digitalSignature',
      extendedkeyusage: '1.3.6.1.5.5.7.3.2',
      'certificate-policy': '1.2.3.4,1.2.3.6',
      'certificate-policy-mode': 'Any',
    });
    await ok(certs.alice, worker);
    await configure({ 'certificate-policy': '1.2.3.4,1.2.3.6' });
    await rejects(
      certs.alice,
      401,
      "Certificate Policy check failed: mode = ALL, certificate policy '1.2.3.6' is missing.",
    );
    await rejects(
      certs.client,
      401,
      'Certificate Policy validation was expected, but no certificate policy extensions were found',
    );
    await configure({
      'mapping-source-selection': 'Match SubjectDN using regular expression',
      'regular-expression': 'cn=([^,]+), OU=Services',
    });
    await ok(certs.client, worker);
    await configure({
      'mapping-source-selection': 'Match SubjectDN using regular expression',
      'regular-expression': 'cn=([^,]+),ou=services',
      'canonical-dn-enabled': 'true',
    });
    await ok(certs.client, worker);
    const leaf = new X509Certificate(certs.client.cert);
    const serial = BigInt('0x' + leaf.serialNumber).toString();
    const hex =
      (Number.parseInt(leaf.serialNumber.slice(0, 2), 16) >= 128 ? '00' : '') +
      leaf.serialNumber.toLowerCase();
    const saved = await admin.users.findOne(worker);
    await admin.users.update(worker, { ...saved, attributes: { code: ['Lee, Kim'] } });
    await configure({
      'mapping-source-selection': 'Match SubjectDN using regular expression',
      'regular-expression': 'CN="([^"]+)", O=Example',
      'mapper-selection': 'Custom Attribute Mapper',
      'mapper-selection.user-attribute-name': 'code',
    });
    await ok(certs.escaped, worker);
    await configure({
      'mapping-source-selection': 'Match SubjectDN using regular expression',
      'regular-expression': 'EMAILADDRESS=([^,]+)',
    });
    await ok(certs.alice, alice);
    for (const [source, value, options = {}] of [
      ['Certificate Serial Number', serial],
      ['Certificate Serial Number', hex, { 'serialnumber-hex-enabled': 'true' }],
      ['SHA-256 Thumbprint', leaf.fingerprint256.replaceAll(':', '').toLowerCase()],
      ['Certificate Serial Number and IssuerDN', serial],
      ['Full Certificate in PEM format', leaf.raw.toString('base64')],
      ['Match IssuerDN using regular expression', 'Test CA', { 'regular-expression': 'CN=([^,]+)' }],
    ]) {
      await admin.users.update(worker, {
        ...saved,
        attributes: { code: [value], issuer: ['CN=Test CA, O=Example'] },
      });
      await configure({
        'mapping-source-selection': source,
        'mapper-selection': 'Custom Attribute Mapper',
        'mapper-selection.user-attribute-name': source.includes(' and ') ? 'code##issuer' : 'code',
        ...options,
      });
      await ok(certs.client, worker);
      if (!source.startsWith('Match')) await rejects(certs.renewed, 400, invalid);
    }
    await configure({ 'mapping-source-selection': "Subject's Alternative Name E-mail" });
    await execution(admin, flow, 'direct-grant-validate-password', 'REQUIRED', {
      'default.reference.value': 'pwd',
      'default.reference.maxAge': '3600',
    });
    await rejects(certs.alice, 400, invalid);
    await rejects(certs.alice, 400, invalid, { password: randomUUID() });
    await ok(certs.alice, alice, { password: alice.password }, ['x509', 'pwd']);
    await admin.clients.update(app, { authenticationFlowBindingOverrides: { direct_grant: '' } });
    assert.equal((await grant(undefined, form)).status, 200);
    await rejects(certs.alice, 401, 'Missing parameter: username');
  } finally {
    await admin.realms.del({ realm });
  }
}
